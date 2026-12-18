//! 비밀 칸 봉인과 볼트 본문 봉인.
//!
//! 비밀 칸 값은 하나마다 따로 봉인하고, 봉인할 때 평문으로 내용 해시를 함께 계산합니다.
//! 열 때는 평문으로 내용 해시를 다시 계산해 `crdt`가 들고 있던 해시와 비교합니다.

use passvault_types::canon::{self, Value};
use passvault_types::limits::{
    Limit as SharedLimit, MAX_BODY_PLAINTEXT, MAX_SECRET_FIELD_PLAINTEXT, NONCE_LEN, check_counter,
};
use passvault_types::{BlobId, ContentHash, EntryId, FieldPath, InstallId, Location, Sealed};
use subtle::ConstantTimeEq;

use crate::crypto::CanonBytes;
use crate::hash::content_hash;
use crate::header::HeaderDigest;
use crate::keys::{Purpose, VaultKeys};
use crate::limits::{Limit, MAX_BLOB_PLAINTEXT};
use crate::secret::Writer;
use crate::{CoreError, SecretBytes, SecretString};

/// 비밀 칸 봉인의 문맥. AAD가 됩니다.
///
/// AAD는 `LIST[TEXT "passvault/v1/aad", TEXT "field", BYTES vault_id, UINT epoch, BYTES key_id,
/// BYTES entry_id, LIST path, BYTES dot_install, UINT dot_counter]`이고, 볼트 ID와 키 세대는
/// 봉인하는 [`VaultKeys`]의 것입니다.
#[derive(Debug, Clone, Copy)]
pub struct FieldContext<'a> {
    /// 항목 ID.
    pub entry_id: &'a EntryId,
    /// 칸 경로. 예: `["password"]`, `["env", "API_KEY"]`.
    pub path: &'a FieldPath,
    /// 이 값을 쓴 도트의 설치 ID.
    pub dot_install: &'a InstallId,
    /// 이 값을 쓴 도트의 카운터. 1 ~ `2^53 - 1`.
    pub dot_counter: u64,
}

impl FieldContext<'_> {
    /// `field` AAD. 도트 카운터가 범위 밖이면 `LimitExceeded`입니다.
    pub(crate) fn aad(&self, keys: &VaultKeys) -> Result<CanonBytes, CoreError> {
        check_counter(self.dot_counter)?;
        keys.aad(
            "field",
            &[
                Value::Bytes(self.entry_id.as_bytes()),
                self.path.to_canon(),
                Value::Bytes(self.dot_install.as_bytes()),
                Value::Uint(self.dot_counter),
            ],
        )
    }

    /// 내용 해시의 자리 `LIST[TEXT "field", BYTES entry_id, LIST path]`.
    pub(crate) fn location(&self) -> Location {
        Location::Field {
            entry: *self.entry_id,
            path: self.path.clone(),
        }
    }
}

/// 비밀 칸 값(`file`).
///
/// # Security
///
/// `Secret`의 평문은 [`SecretString`]에 있습니다. `Debug`, `Clone`, `Serialize`가 없습니다.
pub enum FieldValue {
    /// 비밀 칸 평문(비밀번호, 환경변수 값, 메모, 추가 비밀 칸).
    Secret(SecretString),
    /// 파일 항목의 블롭 참조. `size`는 첨부 평문 길이입니다.
    File {
        /// 블롭 ID.
        blob_id: BlobId,
        /// 첨부 평문 길이(바이트).
        size: u64,
    },
}

// 봉인 평문 `canon(value)`의 바이트 틀. 비밀 평문을 `Vec`에 만들지 않고 비밀
// 버퍼에 바로 쓰려고, 고정된 앞부분을 상수로 둡니다. `Value::encode`와 같은지는 `src/kat_seal.rs`가
// 확인합니다.

/// `LIST(2) ‖ TEXT "secret" ‖ 0x03`(두 번째 원소의 TEXT 태그). 뒤에 `u32be(len) ‖ UTF-8`이 옵니다.
const SECRET_PREFIX: [u8; 17] = [
    0x04, 0, 0, 0, 2, // LIST, 원소 2개
    0x03, 0, 0, 0, 6, b's', b'e', b'c', b'r', b'e', b't', // TEXT "secret"
    0x03, // TEXT
];
/// `LIST(2) ‖ TEXT "file" ‖ MAP(2) ‖ TEXT "blob_id" ‖ BYTES 머리(16)`. 뒤에 블롭 ID 16바이트.
const FILE_PREFIX: [u8; 36] = [
    0x04, 0, 0, 0, 2, // LIST, 원소 2개
    0x03, 0, 0, 0, 4, b'f', b'i', b'l', b'e', // TEXT "file"
    0x05, 0, 0, 0, 2, // MAP, 키 2개
    0x03, 0, 0, 0, 7, b'b', b'l', b'o', b'b', b'_', b'i', b'd', // TEXT "blob_id"
    0x02, 0, 0, 0, 16, // BYTES, 16바이트
];
/// `TEXT "size" ‖ 0x01`(UINT 태그). 뒤에 `u64be(size)`.
const FILE_MID: [u8; 10] = [0x03, 0, 0, 0, 4, b's', b'i', b'z', b'e', 0x01];
/// 파일 참조 평문 전체 길이: 36 + 16 + 10 + 8.
const FILE_LEN: usize = FILE_PREFIX.len() + 16 + FILE_MID.len() + 8;

/// 비밀 칸 값의 봉인 평문 `canon(value)`를 정확한 크기의 비밀 버퍼에 씁니다.
///
/// `canon(value)`가 1MiB를 넘으면 `LimitExceeded(SecretFieldPlaintext)`, 파일 참조의 `size`가 첨부
/// 상한(20MiB)을 넘으면 `LimitExceeded(BlobPlaintext)`입니다.
pub(crate) fn field_plaintext(v: &FieldValue) -> Result<SecretBytes, CoreError> {
    let too_long = CoreError::LimitExceeded(Limit::SecretFieldPlaintext);
    match v {
        FieldValue::Secret(s) => s.expose(|text| {
            let n = u32::try_from(text.len()).map_err(|_| too_long)?;
            if SECRET_PREFIX.len() + 4 + text.len() > MAX_SECRET_FIELD_PLAINTEXT {
                return Err(too_long);
            }
            write_exact(&[&SECRET_PREFIX, &n.to_be_bytes(), text.as_bytes()]).ok_or(too_long)
        }),
        FieldValue::File { blob_id, size } => {
            if *size > MAX_BLOB_PLAINTEXT as u64 {
                return Err(CoreError::LimitExceeded(Limit::BlobPlaintext));
            }
            let parts: [&[u8]; 4] = [
                &FILE_PREFIX,
                blob_id.as_bytes(),
                &FILE_MID,
                &size.to_be_bytes(),
            ];
            write_exact(&parts).ok_or(CoreError::Malformed("field.file"))
        }
    }
}

/// 조각들을 이어 정확한 크기의 비밀 버퍼에 씁니다.
fn write_exact(parts: &[&[u8]]) -> Option<SecretBytes> {
    let mut out = SecretBytes::zeroed(parts.iter().map(|p| p.len()).sum());
    out.expose_mut(|buf| {
        let mut w = Writer::new(buf);
        parts.iter().try_for_each(|p| w.push(p))
    })?;
    Some(out)
}

/// 연 평문을 해석합니다. 정확히 `LIST[TEXT "secret", TEXT]` 또는
/// `LIST[TEXT "file", MAP{"blob_id": BYTES(16), "size": UINT}]`가 아니면 `None`입니다. 파일
/// 참조의 `size`가 첨부 상한(20MiB)을 넘어도 `None`입니다. 봉인할 때와 같은 상한이라, 연 값은
/// 언제나 다시 봉인할 수 있습니다([`crate::Rekeyer`]가 상한 초과로 멈추지 않음).
///
/// # Security
///
/// 먼저 바이트 틀(위 상수)로 두 모양의 고정 부분을 확인한 뒤에만 엄격 디코더에 넘깁니다. 그래서
/// 디코더가 SET을 만나지 않고, SET의 다시 인코딩 확인이 원소를 지우지 않는 임시 버퍼에 복사하는
/// 경로를 평문이 지나지 않습니다. 디코딩 결과는 평문 버퍼를 빌려 가리키고, 비밀
/// 문자열만 정확한 크기의 비밀 버퍼로 옮깁니다.
pub(crate) fn parse_plaintext(pt: &[u8]) -> Option<FieldValue> {
    let mid = FILE_PREFIX.len() + 16;
    let is_file = pt.len() == FILE_LEN
        && pt.starts_with(&FILE_PREFIX)
        && pt.get(mid..mid + FILE_MID.len()) == Some(&FILE_MID[..]);
    if !is_file && !pt.starts_with(&SECRET_PREFIX) {
        return None;
    }
    let Value::List(items) = canon::decode(pt).ok()? else {
        return None;
    };
    match items.as_slice() {
        [Value::Text("secret"), Value::Text(text)] => {
            SecretString::from_utf8(SecretBytes::copy_from_slice(text.as_bytes()))
                .map(FieldValue::Secret)
        }
        [Value::Text("file"), Value::Map(entries)] => match entries.as_slice() {
            [("blob_id", Value::Bytes(id)), ("size", Value::Uint(size))]
                if *size <= MAX_BLOB_PLAINTEXT as u64 =>
            {
                Some(FieldValue::File {
                    blob_id: BlobId::from_bytes((*id).try_into().ok()?),
                    size: *size,
                })
            }
            _ => None,
        },
        _ => None,
    }
}

impl VaultKeys {
    /// 비밀 칸 값 하나를 봉인하고 그 내용 해시를 계산합니다.
    ///
    /// 키는 항목 키(`field`), nonce는 새 난수, AAD는 [`FieldContext`]입니다. 내용 해시의 자리는
    /// `LIST[TEXT "field", BYTES entry_id, LIST path]`입니다.
    ///
    /// # Security
    ///
    /// 평문 `canon(value)`는 정확한 크기의 비밀 버퍼에만 만들고, 암호문 버퍼에서 제자리
    /// 암호화합니다. 비밀 값의 내용 해시는 이 함수와 [`crate::Rekeyer`] 안에서만 계산합니다.
    pub fn seal_field(
        &self,
        ctx: &FieldContext<'_>,
        v: &FieldValue,
    ) -> Result<(Sealed, ContentHash), CoreError> {
        let aad = ctx.aad(self)?;
        let pt = field_plaintext(v)?;
        let (nonce, ct) = pt.expose(|p| self.seal_with(Purpose::Field, &aad, p))?;
        let sealed = Sealed::from_parts(nonce, ct)?;
        let hash = pt.expose(|p| content_hash(self, &ctx.location(), p));
        Ok((sealed, hash))
    }

    /// 봉인된 비밀 칸 값을 엽니다.
    ///
    /// 열지 못하거나(다른 문맥, 다른 키, 변조), 연 평문으로 다시 계산한 내용 해시가 `expected`와
    /// 다르거나, 평문이 두 모양 중 하나가 아니거나, 파일 참조의 `size`가 20MiB를 넘으면 모두
    /// `SealAuth`입니다. 도트 카운터가 범위 밖이면
    /// `LimitExceeded`입니다.
    ///
    /// # Security
    ///
    /// 평문은 미리 크기를 정한 비밀 버퍼 안에서 제자리 복호화합니다. 내용 해시는 상수 시간으로
    /// 비교합니다.
    pub fn open_field(
        &self,
        ctx: &FieldContext<'_>,
        expected: &ContentHash,
        s: &Sealed,
    ) -> Result<FieldValue, CoreError> {
        let aad = ctx.aad(self)?;
        let pt = self
            .open_with(Purpose::Field, s.nonce(), &aad, s.ciphertext())
            .ok_or(CoreError::SealAuth)?;
        let hash = pt.expose(|p| content_hash(self, &ctx.location(), p));
        if !bool::from(hash.as_bytes().ct_eq(expected.as_bytes())) {
            return Err(CoreError::SealAuth);
        }
        pt.expose(parse_plaintext).ok_or(CoreError::SealAuth)
    }

    /// 볼트 본문을 봉인합니다. 결과는 `(nonce, 암호문 ‖ 태그)`입니다.
    ///
    /// AAD는 `body`, `vault_id`, `epoch`, `key_id`, `format_version`, `header_digest`입니다. 본문이
    /// 47MiB를 넘으면 `LimitExceeded`입니다.
    pub(crate) fn seal_body(
        &self,
        format_version: u32,
        header_digest: &HeaderDigest,
        body: &SecretBytes,
    ) -> Result<([u8; NONCE_LEN], Vec<u8>), CoreError> {
        if body.len() > MAX_BODY_PLAINTEXT {
            return Err(CoreError::LimitExceeded(Limit::Shared(
                SharedLimit::BodyPlaintext,
            )));
        }
        let aad = self.body_aad(format_version, header_digest)?;
        body.expose(|p| self.seal_with(Purpose::Body, &aad, p))
    }

    /// 볼트 본문을 엽니다. 열지 못하면(헤더와 본문 짝이 맞지 않는 경우 포함) `BodyAuth`
    /// 입니다.
    pub(crate) fn open_body(
        &self,
        format_version: u32,
        header_digest: &HeaderDigest,
        nonce: &[u8; NONCE_LEN],
        ct: &[u8],
    ) -> Result<SecretBytes, CoreError> {
        let aad = self.body_aad(format_version, header_digest)?;
        self.open_with(Purpose::Body, nonce, &aad, ct)
            .ok_or(CoreError::BodyAuth)
    }

    pub(crate) fn body_aad(
        &self,
        format_version: u32,
        header_digest: &HeaderDigest,
    ) -> Result<CanonBytes, CoreError> {
        self.aad(
            "body",
            &[
                Value::Uint(format_version.into()),
                Value::Bytes(header_digest.as_bytes()),
            ],
        )
    }
}
