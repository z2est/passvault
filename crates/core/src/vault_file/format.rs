//! `vault.passvault`의 JSON과 포맷 버전.
//!
//! 읽기는 두 단계입니다. 먼저 `format`과 `version`만 느슨하게 읽어(다른 필드는 무시) 새 포맷이면
//! `UnsupportedFormat`을 내고, 그다음 그 버전의 구조체로 엄격하게 다시 읽습니다(알 수 없는 필드,
//! 중복 키, 타입이 다른 값, 실수·음수·범위 밖 정수를 거부).

use std::fmt;

use passvault_types::limits::{MAX_BODY_PLAINTEXT, NONCE_LEN, TAG_LEN};
use passvault_types::{Epoch, Generation, KeyId, VaultId};
use serde::de::{self, Deserializer, IgnoredAny, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

use super::{SealedBody, VaultFile};
use crate::header::{KeyHeader, Wrapped};
use crate::json::{
    ObjectOnly, Text, b64_decode_max, b64_len, deserialize_b64_exact, serialize_b64,
};
use crate::kdf::KdfParams;
use crate::limits::{
    KDF_ALG, Limit, MAC_LEN, MAX_PREV_KEY_IDS, MAX_VAULT_FILE, SALT_LEN, WRAP_CT_LEN,
};
use crate::{CoreError, SecretBytes};

/// 평문 `format`의 값.
const FORMAT_NAME: &str = "passvault";

/// 이 앱이 쓰는 포맷 버전. 바이트 구성을 바꾸면 올립니다.
pub(crate) const CURRENT_VERSION: u32 = 1;

/// 이 앱이 읽는 포맷 버전, 오름차순. 옛 버전을 읽는 경로를 지우지 않고, 버전마다
/// `crates/core/tests/fixtures/v<버전>.passvault`에 고정 테스트 파일을 둡니다.
///
/// 포맷 버전을 올릴 때: 이 목록과 [`CURRENT_VERSION`]에 새 버전을 더하고, [`parse`]에
/// 그 버전의 엄격한 구조체를, [`migrate_body`]에 옛 버전 본문을 다음 버전 본문으로 바꾸는 단계를
/// 더합니다. 바이트 구성을 바꾸면 쓰기([`write`])와 봉인은 새 버전만 합니다.
pub(crate) const SUPPORTED_VERSIONS: [u32; 1] = [CURRENT_VERSION];

/// 파일에서 본문 암호문 밖(헤더, 필드 이름)에 넉넉히 잡는 바이트. `prev_key_ids` 16개를 넣어도
/// 2KiB 아래입니다.
const HEADER_JSON_RESERVE: usize = 4096;

/// salt 문자열을 디코딩할 때의 상한. 32바이트가 아닌 길이는 디코딩한 뒤 `KdfOutOfRange`로
/// 거부하므로 넉넉히 둡니다.
const MAX_SALT_DECODE: usize = 1024;

/// 파일의 KDF 범위 규칙.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KdfRule {
    /// 허용 범위만(앱).
    File,
    /// 허용 범위와 `KdfParams::INSECURE_TEST_COST`(`test-params` 기능의 테스트 왕복).
    #[cfg(any(test, feature = "test-params"))]
    AllowTestCost,
}

impl KdfRule {
    /// 파일에서 읽은 KDF를 이 규칙의 범위로 확인합니다. 밖이면 `KdfOutOfRange`입니다.
    fn check(self, kdf: &KdfParams) -> Result<(), CoreError> {
        match self {
            Self::File => kdf.cost().validate(),
            #[cfg(any(test, feature = "test-params"))]
            Self::AllowTestCost => kdf.validate(),
        }
    }
}

/// 볼트 파일 바이트를 해석합니다.
pub(crate) fn parse(bytes: &[u8], rule: KdfRule) -> Result<VaultFile, CoreError> {
    if bytes.len() > MAX_VAULT_FILE {
        return Err(CoreError::TooLarge {
            limit: MAX_VAULT_FILE as u64,
        });
    }
    match read_version(bytes)? {
        1 => parse_v1(bytes, rule),
        found => Err(CoreError::UnsupportedFormat {
            found: found.into(),
        }),
    }
}

/// 잠금 해제 때 연 옛 포맷 버전의 본문 평문을 지금 버전의 본문으로 바꿉니다.
/// 버전 1이 첫 버전이라 지금은 바꿀 것이 없습니다.
///
/// 본문은 연 버전의 AAD로 열고, 다시 저장할 때 [`crate::Unlocked::seal_file`]이 언제나 지금 버전으로
/// 봉인합니다. wrap AAD에 `version`이 없으므로 비밀번호 없이 볼트 키만으로 옮겨집니다.
///
/// # Security
///
/// 바꾸는 단계가 생기면 새 본문도 정확한 크기의 비밀 버퍼에 만들고, 옛 본문은 `Drop`에서 지웁니다.
pub(crate) fn migrate_body(version: u32, body: SecretBytes) -> Result<SecretBytes, CoreError> {
    match version {
        CURRENT_VERSION => Ok(body),
        found => Err(CoreError::UnsupportedFormat {
            found: found.into(),
        }),
    }
}

/// 이 앱이 읽는 버전이면 그대로, 아니면 `UnsupportedFormat`입니다.
pub(crate) fn check_supported(version: u32) -> Result<(), CoreError> {
    if SUPPORTED_VERSIONS.contains(&version) {
        Ok(())
    } else {
        Err(CoreError::UnsupportedFormat {
            found: version.into(),
        })
    }
}

/// 느슨한 바깥 읽기. `format`과 `version` 밖의 필드는 무시합니다.
#[derive(Deserialize)]
struct Outer<'a> {
    #[serde(borrow, default)]
    format: Option<Text<'a>>,
    #[serde(default)]
    version: Option<u64>,
}

fn read_version(bytes: &[u8]) -> Result<u32, CoreError> {
    let ObjectOnly(outer): ObjectOnly<Outer<'_>> =
        serde_json::from_slice(bytes).map_err(|_| CoreError::Malformed("vault_file"))?;
    if outer.format.as_ref().map(|f| f.0.as_ref()) != Some(FORMAT_NAME) {
        return Err(CoreError::Malformed("vault_file.format"));
    }
    let version = outer
        .version
        .ok_or(CoreError::Malformed("vault_file.version"))?;
    match u32::try_from(version) {
        Ok(v) if SUPPORTED_VERSIONS.contains(&v) => Ok(v),
        _ => Err(CoreError::UnsupportedFormat { found: version }),
    }
}

// ---- 버전 1 ---------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileV1<'a> {
    // 값은 느슨한 바깥 읽기(read_version)가 이미 확인했습니다.
    #[serde(rename = "format")]
    _format: IgnoredAny,
    #[serde(rename = "version")]
    _version: IgnoredAny,
    vault_id: VaultId,
    #[serde(borrow)]
    key_header: ObjectOnly<HeaderV1<'a>>,
    #[serde(borrow)]
    data: ObjectOnly<DataV1<'a>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeaderV1<'a> {
    generation: Generation,
    epoch: Epoch,
    key_id: KeyId,
    prev_key_ids: PrevKeyIds,
    #[serde(borrow)]
    kdf: ObjectOnly<KdfV1<'a>>,
    #[serde(deserialize_with = "deserialize_b64_exact")]
    recovery_salt: [u8; SALT_LEN],
    wrapped_by_password: ObjectOnly<WrapV1>,
    wrapped_by_recovery: ObjectOnly<WrapV1>,
    #[serde(deserialize_with = "deserialize_b64_exact")]
    mac: [u8; MAC_LEN],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KdfV1<'a> {
    #[serde(borrow)]
    alg: Text<'a>,
    m_kib: u64,
    t: u64,
    p: u64,
    #[serde(borrow)]
    salt: Text<'a>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WrapV1 {
    #[serde(deserialize_with = "deserialize_b64_exact")]
    nonce: [u8; NONCE_LEN],
    #[serde(deserialize_with = "deserialize_b64_exact")]
    ct: [u8; WRAP_CT_LEN],
}

impl From<WrapV1> for Wrapped {
    fn from(w: WrapV1) -> Self {
        Self {
            nonce: w.nonce,
            ct: w.ct,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DataV1<'a> {
    #[serde(deserialize_with = "deserialize_b64_exact")]
    nonce: [u8; NONCE_LEN],
    #[serde(borrow)]
    ct: Text<'a>,
}

/// `prev_key_ids`. 16개를 넘으면 그 자리에서 거부해 길이를 확인하기 전에 메모리를 잡지 않습니다.
struct PrevKeyIds(Vec<KeyId>);

impl<'de> Deserialize<'de> for PrevKeyIds {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Vec<KeyId>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("prev_key_ids")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<KeyId>, A::Error> {
                let mut out = Vec::new();
                while let Some(id) = seq.next_element::<KeyId>()? {
                    if out.len() == MAX_PREV_KEY_IDS {
                        return Err(de::Error::custom("too many"));
                    }
                    out.push(id);
                }
                Ok(out)
            }
        }
        d.deserialize_seq(V).map(Self)
    }
}

/// 버전 1의 엄격한 읽기. [`read_version`]이 `format`과 `version`을 확인한 뒤에만
/// 부릅니다.
fn parse_v1(bytes: &[u8], rule: KdfRule) -> Result<VaultFile, CoreError> {
    let ObjectOnly(file): ObjectOnly<FileV1<'_>> =
        serde_json::from_slice(bytes).map_err(|_| CoreError::Malformed("vault_file"))?;
    let ObjectOnly(h) = file.key_header;
    let ObjectOnly(k) = h.kdf;
    let salt =
        b64_decode_max(&k.salt.0, MAX_SALT_DECODE).ok_or(CoreError::Malformed("kdf.salt"))?;
    let kdf = KdfParams::from_file_unchecked(&k.alg.0, k.m_kib, k.t, k.p, &salt)?;
    rule.check(&kdf)?;
    let header = KeyHeader {
        generation: h.generation,
        epoch: h.epoch,
        key_id: h.key_id,
        prev_key_ids: h.prev_key_ids.0,
        kdf,
        recovery_salt: h.recovery_salt,
        wrapped_by_password: h.wrapped_by_password.0.into(),
        wrapped_by_recovery: h.wrapped_by_recovery.0.into(),
        mac: h.mac,
    };
    header.check_structure()?;
    let ObjectOnly(data) = file.data;
    let ct = b64_decode_max(&data.ct.0, MAX_BODY_PLAINTEXT + TAG_LEN)
        .filter(|ct| ct.len() >= TAG_LEN)
        .ok_or(CoreError::Malformed("data.ct"))?;
    Ok(VaultFile {
        format_version: 1,
        vault_id: file.vault_id,
        header,
        body: SealedBody {
            nonce: data.nonce,
            ct,
        },
    })
}

// ---- 쓰기 -----------------------------------------------------------------------------------

#[derive(Serialize)]
struct FileOut<'a> {
    format: &'static str,
    version: u32,
    vault_id: &'a VaultId,
    key_header: HeaderOut<'a>,
    data: BytesPair<'a>,
}

#[derive(Serialize)]
struct HeaderOut<'a> {
    generation: Generation,
    epoch: Epoch,
    key_id: &'a KeyId,
    prev_key_ids: &'a [KeyId],
    kdf: KdfOut<'a>,
    #[serde(serialize_with = "serialize_b64")]
    recovery_salt: &'a [u8; SALT_LEN],
    wrapped_by_password: BytesPair<'a>,
    wrapped_by_recovery: BytesPair<'a>,
    #[serde(serialize_with = "serialize_b64")]
    mac: &'a [u8; MAC_LEN],
}

#[derive(Serialize)]
struct KdfOut<'a> {
    alg: &'static str,
    m_kib: u32,
    t: u32,
    p: u32,
    #[serde(serialize_with = "serialize_b64")]
    salt: &'a [u8; SALT_LEN],
}

/// `{ "nonce": base64, "ct": base64 }`.
#[derive(Serialize)]
struct BytesPair<'a> {
    #[serde(serialize_with = "serialize_b64")]
    nonce: &'a [u8; NONCE_LEN],
    #[serde(serialize_with = "serialize_b64")]
    ct: &'a [u8],
}

impl<'a> From<&'a Wrapped> for BytesPair<'a> {
    fn from(w: &'a Wrapped) -> Self {
        Self {
            nonce: &w.nonce,
            ct: &w.ct,
        }
    }
}

/// 현재 포맷 버전의 파일 바이트를 만듭니다(공백 없는 JSON).
///
/// 결과가 64MiB를 넘으면 `LimitExceeded(VaultFile)`이고 돌려주지 않습니다.
pub(crate) fn write(
    vault_id: &VaultId,
    header: &KeyHeader,
    nonce: &[u8; NONCE_LEN],
    ct: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let cost = header.kdf.cost();
    // 본문 암호문의 base64가 거의 전부이므로 한 번에 잡아 다시 할당하지 않습니다.
    let mut out = Vec::new();
    out.try_reserve_exact(b64_len(ct.len()) + HEADER_JSON_RESERVE)
        .map_err(|_| CoreError::OutOfMemory)?;
    serde_json::to_writer(
        &mut out,
        &FileOut {
            format: FORMAT_NAME,
            version: CURRENT_VERSION,
            vault_id,
            key_header: HeaderOut {
                generation: header.generation,
                epoch: header.epoch,
                key_id: &header.key_id,
                prev_key_ids: &header.prev_key_ids,
                kdf: KdfOut {
                    alg: KDF_ALG,
                    m_kib: cost.m_kib,
                    t: cost.t,
                    p: cost.p,
                    salt: header.kdf.salt(),
                },
                recovery_salt: &header.recovery_salt,
                wrapped_by_password: (&header.wrapped_by_password).into(),
                wrapped_by_recovery: (&header.wrapped_by_recovery).into(),
                mac: &header.mac,
            },
            data: BytesPair { nonce, ct },
        },
    )
    .map_err(|_| CoreError::Malformed("vault_file"))?;
    check_written_size(out.len())?;
    Ok(out)
}

/// 만든 파일 크기가 읽기 상한 안인지 봅니다.
pub(crate) fn check_written_size(len: usize) -> Result<(), CoreError> {
    if len > MAX_VAULT_FILE {
        return Err(CoreError::LimitExceeded(Limit::VaultFile));
    }
    Ok(())
}
