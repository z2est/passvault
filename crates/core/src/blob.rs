//! 첨부 블롭 파일 `blobs/<blob_id>.enc`.
//!
//! JSON이 아닌 바이너리입니다.
//!
//! ```text
//! magic   8바이트  50 56 42 4c 4f 42 00 01   ("PVBLOB", 0x00, 포맷 1)
//! epoch   8바이트  u64be
//! key_id 16바이트
//! nonce  24바이트
//! ct      나머지   첨부 바이트의 암호문 ‖ 태그 16
//! ```

use std::fmt;

use passvault_types::canon::Value;
use passvault_types::limits::{NONCE_LEN, TAG_LEN};
use passvault_types::{BlobId, Epoch, KeyId, KeyRef};

use crate::crypto::{CanonBytes, aead_seal, random_nonce};
use crate::keys::{Purpose, VaultKeys};
use crate::limits::{BLOB_HEADER_LEN, Limit, MAX_BLOB_FILE, MAX_BLOB_PLAINTEXT};
use crate::{CoreError, SecretBytes};

/// 블롭 파일 머리의 magic: `"PVBLOB"`, `0x00`, 포맷 1.
const MAGIC: [u8; 8] = *b"PVBLOB\x00\x01";
/// `blob` AAD의 `blob_format`.
const BLOB_FORMAT: u64 = 1;

/// 머리에서 `epoch` 칸이 시작하는 위치(magic 뒤). 그 뒤로 `epoch` 8, `key_id` 16, nonce 24바이트.
const EPOCH_AT: usize = 8;

/// 검증한 블롭 파일 바이트.
///
/// 만드는 길은 [`BlobFile::parse`](파일에서 읽음)와 [`VaultKeys::seal_blob`]뿐이고, 둘 다 머리
/// 모양과 크기 상한을 지킵니다. 여는 것은 [`VaultKeys::open_blob`]입니다.
///
/// # Security
///
/// 봉인된 바이트라 비밀이 아닙니다. 머리의 `epoch`·`key_id`는 어느 키 세대로 열지 고르는 데만 쓰고,
/// 같은 값이 AAD에 들어가므로 바꾸면 열리지 않습니다. AAD의 `blob_id`는 파일 이름이 아니라 본문의
/// 참조에서 받습니다.
#[derive(Clone, PartialEq, Eq)]
pub struct BlobFile {
    /// 머리의 `epoch`, `key_id`.
    key: KeyRef,
    /// 머리의 nonce.
    nonce: [u8; NONCE_LEN],
    /// 파일 전체. 길이는 언제나 머리 56 + 태그 16 이상입니다.
    bytes: Vec<u8>,
}

impl BlobFile {
    /// 파일 바이트를 검사합니다.
    ///
    /// - [`MAX_BLOB_FILE`](20MiB + 72)을 넘으면 `TooLarge`.
    /// - 머리 56바이트와 태그 16바이트보다 짧으면 `Malformed("blob.length")`, magic이 다르면
    ///   `Malformed("blob.magic")`.
    /// - `epoch`가 1 ~ `2^53 - 1` 밖이면 `LimitExceeded`.
    pub fn parse(bytes: Vec<u8>) -> Result<Self, CoreError> {
        if bytes.len() > MAX_BLOB_FILE {
            return Err(CoreError::TooLarge {
                limit: MAX_BLOB_FILE as u64,
            });
        }
        if bytes.len() < BLOB_HEADER_LEN + TAG_LEN {
            return Err(CoreError::Malformed("blob.length"));
        }
        let (key, nonce) = parse_head(&bytes)?;
        Ok(Self { key, nonce, bytes })
    }

    /// 파일 앞부분(머리 56바이트 이상)에서 봉인한 키 세대만 읽습니다. 블롭 전체를 읽지 않고 키
    /// 세대를 고를 때 씁니다(볼트 폴더 저장의 블롭 다시 봉인). 짧으면 `Malformed("blob.length")`,
    /// magic이 다르면 `Malformed("blob.magic")`, `epoch`가 범위 밖이면 `LimitExceeded`입니다.
    pub(crate) fn head_key_ref(head: &[u8]) -> Result<KeyRef, CoreError> {
        parse_head(head).map(|(key, _)| key)
    }

    /// 첨부 평문 길이(암호문 ‖ 태그 길이 − 16).
    pub(crate) fn plain_len(&self) -> u64 {
        (self.ciphertext().len() - TAG_LEN) as u64
    }

    /// 파일 바이트. 저장할 때 씁니다.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// 파일 바이트를 넘겨받습니다.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// 이 블롭을 봉인한 키 세대(머리의 `epoch`, `key_id`).
    pub fn key_ref(&self) -> KeyRef {
        self.key
    }

    /// 암호문 ‖ 태그.
    fn ciphertext(&self) -> &[u8] {
        &self.bytes[BLOB_HEADER_LEN..]
    }
}

impl fmt::Debug for BlobFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobFile")
            .field("key", &self.key)
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// 머리 56바이트의 magic, `epoch`·`key_id`, nonce.
fn parse_head(bytes: &[u8]) -> Result<(KeyRef, [u8; NONCE_LEN]), CoreError> {
    let (header, _) = bytes
        .split_first_chunk::<BLOB_HEADER_LEN>()
        .ok_or(CoreError::Malformed("blob.length"))?;
    if !header.starts_with(&MAGIC) {
        return Err(CoreError::Malformed("blob.magic"));
    }
    let (_, rest) = header.split_at(EPOCH_AT);
    let (epoch, rest) = rest.split_at(8);
    let (key_id, nonce) = rest.split_at(16);
    let key = KeyRef {
        epoch: Epoch::new(u64::from_be_bytes(epoch.try_into().unwrap_or_default()))?,
        key_id: KeyId::from_bytes(key_id.try_into().unwrap_or_default()),
    };
    Ok((key, nonce.try_into().unwrap_or_default()))
}

/// `blob` AAD: `vault_id`, `epoch`, `key_id`, `UINT blob_format(=1)`, `blob_id`.
fn blob_aad(keys: &VaultKeys, blob_id: &BlobId) -> Result<CanonBytes, CoreError> {
    keys.aad(
        "blob",
        &[Value::Uint(BLOB_FORMAT), Value::Bytes(blob_id.as_bytes())],
    )
}

impl VaultKeys {
    /// 첨부를 블롭 키로 봉인해 파일 바이트를 만듭니다. 한 번의 AEAD 호출입니다.
    ///
    /// 첨부가 20MiB를 넘으면 `LimitExceeded(BlobPlaintext)`입니다.
    ///
    /// # Security
    ///
    /// 파일 버퍼를 결과 크기로 한 번만 잡고, 평문을 복사한 자리에서 바로 암호화합니다. 암호화에
    /// 실패하면 버퍼를 지웁니다.
    pub fn seal_blob(&self, blob_id: &BlobId, plain: &SecretBytes) -> Result<BlobFile, CoreError> {
        if plain.len() > MAX_BLOB_PLAINTEXT {
            return Err(CoreError::LimitExceeded(Limit::BlobPlaintext));
        }
        let aad = blob_aad(self, blob_id)?;
        let nonce = random_nonce()?;
        let key = self.key_ref();
        let mut header = [0u8; BLOB_HEADER_LEN];
        let (magic, rest) = header.split_at_mut(EPOCH_AT);
        let (epoch, rest) = rest.split_at_mut(8);
        let (key_id, nonce_at) = rest.split_at_mut(16);
        magic.copy_from_slice(&MAGIC);
        epoch.copy_from_slice(&key.epoch.get().to_be_bytes());
        key_id.copy_from_slice(key.key_id.as_bytes());
        nonce_at.copy_from_slice(&nonce);
        let bytes = plain.expose(|p| {
            self.key(Purpose::Blob)
                .expose(|k| aead_seal(&header, k, &nonce, &aad, p))
        })?;
        Ok(BlobFile { key, nonce, bytes })
    }

    /// 블롭 파일을 엽니다.
    ///
    /// - 파일 머리의 키 세대가 이 묶음의 것이 아니면 `UnknownKey`(옛 키 세대 블롭은 옛 키로 엶).
    /// - 평문 길이가 파일 참조의 `expected_size`와 다르면 `BlobSize`.
    /// - 열지 못하면(다른 `blob_id`, 머리 변조, 내용 변조) `SealAuth`.
    ///
    /// `blob_id`는 파일 이름이 아니라 본문의 봉인된 파일 참조에서 받은 값을 넘깁니다.
    ///
    /// # Security
    ///
    /// 평문은 미리 크기를 정한 비밀 버퍼 안에서 제자리 복호화합니다.
    pub fn open_blob(
        &self,
        blob_id: &BlobId,
        expected_size: u64,
        file: &BlobFile,
    ) -> Result<SecretBytes, CoreError> {
        if file.key != self.key_ref() {
            return Err(CoreError::UnknownKey);
        }
        if file.plain_len() != expected_size {
            return Err(CoreError::BlobSize);
        }
        let aad = blob_aad(self, blob_id)?;
        self.open_with(Purpose::Blob, &file.nonce, &aad, file.ciphertext())
            .ok_or(CoreError::SealAuth)
    }
}
