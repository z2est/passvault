//! 키 헤더: wrap, 헤더 MAC, 헤더 다이제스트, 헤더 순서와 동시
//! 변경.
//!
//! 헤더 JSON 해석과 볼트 파일 흐름(생성, 잠금 해제, 비밀번호 변경, 키 교체)은 볼트 파일 모듈이
//! 이 모듈의 부품으로 만듭니다.

use std::cmp::Ordering;
use std::fmt;

use hmac::{Hmac, Mac};
use passvault_types::canon::Value;
use passvault_types::limits::NONCE_LEN;
use passvault_types::{Epoch, Generation, KeyId, KeyRef, VaultId};
use sha2::{Digest, Sha256};

use crate::crypto::{CanonBytes, aad, aead_open, aead_seal, hmac_key32, random_nonce};
use crate::kdf::{KdfParams, password_kek};
use crate::keys::{Purpose, VaultKeys};
use crate::limits::{MAC_LEN, MAX_PREV_KEY_IDS, SALT_LEN, WRAP_CT_LEN};
use crate::{CoreError, MasterPassword, RecoveryPhrase, SecretBytes};

/// 헤더 MAC 입력의 첫 원소.
const MAC_LABEL: &str = "passvault/v1/header-mac";
/// 헤더 다이제스트 입력의 첫 원소.
const DIGEST_LABEL: &str = "passvault/v1/header-digest";

/// 볼트 키 32바이트를 KEK로 감싼 값.
///
/// `ct`는 암호문 32바이트 ‖ 태그 16바이트입니다. JSON에서는 `{ "nonce": base64, "ct": base64 }`
/// 이고, 헤더 MAC 입력에서는 `MAP{"ct": BYTES, "nonce": BYTES}`입니다.
///
/// # Security
///
/// 감싼 값은 비밀이 아니므로 `Clone`, `Copy`, `Eq`를 구현합니다. 푸는 것은 KEK를 가진 크레이트
/// 안의 잠금 해제 경로만 합니다.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Wrapped {
    /// nonce 24바이트.
    pub nonce: [u8; NONCE_LEN],
    /// 암호문 ‖ 태그 48바이트.
    pub ct: [u8; WRAP_CT_LEN],
}

impl Wrapped {
    /// 파일에서 읽은 바이트로 만듭니다. nonce가 정확히 24바이트, `ct`가 정확히 48바이트가 아니면
    /// `Malformed("wrap.nonce")`, `Malformed("wrap.ct")`입니다.
    pub fn from_slices(nonce: &[u8], ct: &[u8]) -> Result<Self, CoreError> {
        Ok(Self {
            nonce: nonce
                .try_into()
                .map_err(|_| CoreError::Malformed("wrap.nonce"))?,
            ct: ct.try_into().map_err(|_| CoreError::Malformed("wrap.ct"))?,
        })
    }

    /// 새 nonce로 `key`(32바이트)를 감쌉니다.
    pub(crate) fn seal(kek: &[u8], aad: &[u8], key: &[u8]) -> Result<Self, CoreError> {
        let nonce = random_nonce()?;
        Self::from_slices(&nonce, &aead_seal(&[], kek, &nonce, aad, key)?)
    }

    /// 풉니다. 실패하면 `None`입니다.
    pub(crate) fn open(&self, kek: &[u8], aad: &[u8]) -> Option<SecretBytes> {
        aead_open(kek, &self.nonce, aad, &self.ct)
    }

    /// 헤더 MAC 입력의 `MAP{"ct": BYTES, "nonce": BYTES}`.
    pub(crate) fn as_canon(&self) -> Value<'_> {
        Value::Map(vec![
            ("ct", Value::Bytes(&self.ct)),
            ("nonce", Value::Bytes(&self.nonce)),
        ])
    }
}

impl fmt::Debug for Wrapped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Wrapped(")?;
        write_hex(f, &self.nonce)?;
        f.write_str(", ")?;
        write_hex(f, &self.ct)?;
        f.write_str(")")
    }
}

/// 비밀이 아닌 바이트를 소문자 hex로 씁니다(`Debug` 출력).
fn write_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    bytes.iter().try_for_each(|b| write!(f, "{b:02x}"))
}

/// 볼트 파일의 키 헤더.
///
/// 모든 필드가 공개입니다. 볼트 파일 해석이 값을 채운 뒤 [`KeyHeader::check_structure`]로 KDF
/// 전에 구조를 확인하고, 잠금 해제 경로가 wrap을 풀고 [`VaultKeys`]로 MAC을 검증합니다.
///
/// # Security
///
/// 헤더는 파일에 평문으로 있는 값이라 비밀이 아닙니다. MAC을 검증하기 전의 헤더는 신뢰하지
/// 않습니다. [`KeyHeader::winner`]와 [`KeyHeader::change_for_loser`]는 키 없이 계산하므로, 받은
/// 헤더는 MAC을 검증한 뒤에만 후보로 씁니다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyHeader {
    /// 헤더를 다시 쓸 때마다 올리는 번호.
    pub generation: Generation,
    /// 볼트 키 세대 번호.
    pub epoch: Epoch,
    /// 볼트 키 ID. 같은 `epoch`의 서로 다른 볼트 키를 가립니다.
    pub key_id: KeyId,
    /// 키 계보: 교체 전 키 세대들의 `key_id`, 가장 최근 것부터. 길이는 정확히
    /// `min(epoch − 1, 16)`입니다.
    pub prev_key_ids: Vec<KeyId>,
    /// 비밀번호 KEK의 KDF 설정.
    pub kdf: KdfParams,
    /// 복구 KEK의 HKDF salt 32바이트.
    pub recovery_salt: [u8; SALT_LEN],
    /// 비밀번호 KEK로 감싼 볼트 키.
    pub wrapped_by_password: Wrapped,
    /// 복구 KEK로 감싼 볼트 키.
    pub wrapped_by_recovery: Wrapped,
    /// 헤더 MAC.
    pub mac: [u8; MAC_LEN],
}

/// 키 헤더 다이제스트 `SHA256(canon(LIST[TEXT "passvault/v1/header-digest", …, BYTES mac]))`.
///
/// 본문 AAD, 상태 해시, 헤더 순서에 씁니다. 비밀이 아니므로 일반 비교로 충분합니다.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HeaderDigest([u8; 32]);

impl HeaderDigest {
    /// 바이트를 빌려 줍니다.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for HeaderDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HeaderDigest(")?;
        write_hex(f, &self.0)?;
        f.write_str(")")
    }
}

/// 동기화에서 내 헤더가 졌을 때 무엇이 사라졌는지.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderChange {
    /// 1번: 바뀐 것 없음(`generation`만 다름).
    None,
    /// 2번: 같은 키 세대의 동시 비밀번호 변경·복구 키로 재설정. 이 기기에서 바꾼 비밀번호는 쓰이지
    /// 않습니다.
    PasswordReplaced,
    /// 5번: 진 기기의 키 세대가 이긴 헤더의 계보에 없습니다. 진 기기의 키 교체와 그때 만든 복구
    /// 키가 사라졌습니다.
    RotationReplaced,
    /// 4번: 이긴 헤더의 계보가 잘려 판단할 수 없습니다.
    RotationUnknown,
    /// 3번: 이긴 헤더가 진 기기의 키 세대에서 이어진 교체입니다.
    Rotated,
}

impl KeyHeader {
    /// 이 헤더의 키 세대 `(epoch, key_id)`.
    pub fn key_ref(&self) -> KeyRef {
        KeyRef {
            epoch: self.epoch,
            key_id: self.key_id,
        }
    }

    /// KDF를 돌리기 전에 하는 구조 검사.
    ///
    /// `prev_key_ids`의 길이가 정확히 `min(epoch − 1, 16)`이 아니거나, 원소끼리 중복되거나, 어느
    /// 원소가 `key_id`와 같으면 `Malformed("key_header.prev_key_ids")`입니다. KDF 설정이 허용 범위
    /// 밖이면 `KdfOutOfRange`입니다. 내용 변조는 MAC이 잡습니다(`HeaderAuth`).
    pub fn check_structure(&self) -> Result<(), CoreError> {
        const LOC: &str = "key_header.prev_key_ids";
        let expected = self
            .epoch
            .get()
            .saturating_sub(1)
            .min(MAX_PREV_KEY_IDS as u64);
        if self.prev_key_ids.len() as u64 != expected {
            return Err(CoreError::Malformed(LOC));
        }
        for (i, id) in self.prev_key_ids.iter().enumerate() {
            if *id == self.key_id || self.prev_key_ids[..i].contains(id) {
                return Err(CoreError::Malformed(LOC));
            }
        }
        self.kdf.validate()
    }

    /// 헤더 다이제스트. 키 없이 계산합니다.
    pub fn digest(&self, vault_id: &VaultId) -> HeaderDigest {
        let mut items = Vec::with_capacity(11);
        items.push(Value::Text(DIGEST_LABEL));
        items.extend(self.mac_fields(vault_id));
        items.push(Value::Bytes(&self.mac));
        // 길이·개수가 2^32 - 1을 넘어야 실패합니다(prev_key_ids 원소 2^32개). 그런 헤더는 구조
        // 검사에서 거부되고, 여기서는 빈 입력의 해시로 둡니다.
        let input = Value::List(items).encode().unwrap_or_default();
        HeaderDigest(Sha256::digest(&input).into())
    }

    /// 두 헤더의 순서: `(epoch, generation, header_digest)`를 사전순으로 비교합니다.
    /// 다이제스트까지 같으면 같은 헤더입니다.
    pub fn order(a: &Self, b: &Self, vault_id: &VaultId) -> Ordering {
        // 다이제스트는 epoch와 generation이 같을 때만 계산합니다.
        (a.epoch, a.generation)
            .cmp(&(b.epoch, b.generation))
            .then_with(|| a.digest(vault_id).cmp(&b.digest(vault_id)))
    }

    /// 이기는 헤더를 고릅니다. 같은 헤더면 `a`입니다. 키 없이 계산합니다.
    ///
    /// # Security
    ///
    /// MAC을 검증하지 않습니다. 받은 헤더는 MAC을 검증한 뒤에만 넘깁니다.
    pub fn winner<'a>(a: &'a Self, b: &'a Self, vault_id: &VaultId) -> &'a Self {
        if Self::order(a, b, vault_id) == Ordering::Less {
            b
        } else {
            a
        }
    }

    /// 내 헤더(`local`)가 `winner`에게 졌을 때 무엇이 사라졌는지 키 계보로 분류합니다([`HeaderChange`]의
    /// 1번부터 차례로 보아 처음 맞는 것). epoch 크기 비교에 기대지 않습니다.
    ///
    /// # Security
    ///
    /// `winner.prev_key_ids`는 MAC 입력에 들어가므로, `winner`의 MAC을 검증한 뒤에 부릅니다.
    pub fn change_for_loser(local: &Self, winner: &Self) -> HeaderChange {
        if winner.key_id == local.key_id {
            if winner.wrapped_by_password == local.wrapped_by_password {
                HeaderChange::None
            } else {
                HeaderChange::PasswordReplaced
            }
        } else if winner.prev_key_ids.contains(&local.key_id) {
            HeaderChange::Rotated
        } else if winner.prev_key_ids.len() >= MAX_PREV_KEY_IDS
            // L.epoch < W.epoch − 16
            && local.epoch.get().saturating_add(MAX_PREV_KEY_IDS as u64) < winner.epoch.get()
        {
            HeaderChange::RotationUnknown
        } else {
            HeaderChange::RotationReplaced
        }
    }

    /// 같은 키 세대 안의 불변식: 복구 키 재발급은 언제나 키 교체이므로 한 키 세대
    /// 안에서 `recovery_salt`와 `wrapped_by_recovery`는 바뀌지 않습니다.
    ///
    /// `current`는 이 기기가 검증해 들고 있는 헤더, `received`는 새로 읽거나 받아
    /// [`VaultKeys::verify_header`]로 MAC을 검증한 헤더입니다. 두 헤더가 같은 키 세대인데 둘 중
    /// 하나라도 다르면 MAC이 맞아도 `HeaderInvariant`입니다. 키 세대가 다르면 이 불변식과 무관하므로
    /// 통과합니다.
    pub fn check_same_generation(current: &Self, received: &Self) -> Result<(), CoreError> {
        if current.key_ref() == received.key_ref()
            && (received.recovery_salt != current.recovery_salt
                || received.wrapped_by_recovery != current.wrapped_by_recovery)
        {
            return Err(CoreError::HeaderInvariant);
        }
        Ok(())
    }

    /// 헤더 MAC 입력 LIST의 2~10번째 원소. 다이제스트도 같은 원소를 씁니다.
    fn mac_fields<'a>(&'a self, vault_id: &'a VaultId) -> [Value<'a>; 9] {
        [
            Value::Bytes(vault_id.as_bytes()),
            Value::Uint(self.generation.get()),
            Value::Uint(self.epoch.get()),
            Value::Bytes(self.key_id.as_bytes()),
            Value::List(
                self.prev_key_ids
                    .iter()
                    .map(|id| Value::Bytes(id.as_bytes()))
                    .collect(),
            ),
            self.kdf.to_canon(),
            Value::Bytes(&self.recovery_salt),
            self.wrapped_by_password.as_canon(),
            self.wrapped_by_recovery.as_canon(),
        ]
    }

    /// `canon(LIST[TEXT "passvault/v1/header-mac", …])`.
    pub(crate) fn mac_input(&self, vault_id: &VaultId) -> Result<Vec<u8>, CoreError> {
        let mut items = Vec::with_capacity(10);
        items.push(Value::Text(MAC_LABEL));
        items.extend(self.mac_fields(vault_id));
        Ok(Value::List(items).encode()?)
    }

    /// 새 헤더를 만들고 `keys`로 MAC을 계산합니다. 키 세대는 `keys`의 것입니다.
    ///
    /// 구조 검사([`KeyHeader::check_structure`])를 통과하지 않으면 만들지 않습니다.
    pub(crate) fn new_signed(
        keys: &VaultKeys,
        generation: Generation,
        prev_key_ids: Vec<KeyId>,
        kdf: KdfParams,
        recovery_salt: [u8; SALT_LEN],
        wrapped_by_password: Wrapped,
        wrapped_by_recovery: Wrapped,
    ) -> Result<Self, CoreError> {
        let KeyRef { epoch, key_id } = keys.key_ref();
        let mut header = Self {
            generation,
            epoch,
            key_id,
            prev_key_ids,
            kdf,
            recovery_salt,
            wrapped_by_password,
            wrapped_by_recovery,
            mac: [0; MAC_LEN],
        };
        header.check_structure()?;
        header.mac = keys.header_mac(&header)?;
        Ok(header)
    }

    /// 비밀번호로 볼트 키를 풀고 헤더 MAC을 검증합니다.
    ///
    /// 순서: 구조 검사(`Malformed`, `KdfOutOfRange`) → 비밀번호 KEK → `wrap-password` 풀기
    /// (`UnlockFailed`) → 헤더 MAC(`HeaderAuth`). 실패하면 그 뒤를 하지 않고, 이미 만든 KEK와 키는
    /// `Drop`에서 지워집니다.
    ///
    /// # Security
    ///
    /// 무거운 KDF 확인(`KdfGate`)은 하지 않습니다. 볼트 파일의 잠금 해제가 이
    /// 함수 앞에서 합니다. 그래서 크레이트 밖에 공개하지 않습니다.
    pub(crate) fn open_with_password(
        &self,
        vault_id: &VaultId,
        pw: &MasterPassword,
    ) -> Result<VaultKeys, CoreError> {
        self.check_structure()?;
        let kek = password_kek(pw, &self.kdf)?;
        let aad = wrap_password_aad(vault_id, self.key_ref(), &self.kdf)?;
        self.open_wrap(vault_id, &kek, &aad, &self.wrapped_by_password)
    }

    /// 복구 키로 볼트 키를 풀고 헤더 MAC을 검증합니다. 순서와 오류는
    /// [`KeyHeader::open_with_password`]와 같고 KEK만 복구 KEK입니다.
    pub(crate) fn open_with_recovery(
        &self,
        vault_id: &VaultId,
        rk: &RecoveryPhrase,
    ) -> Result<VaultKeys, CoreError> {
        self.check_structure()?;
        let kek = rk.kek(&self.recovery_salt, vault_id, self.key_ref())?;
        let aad = wrap_recovery_aad(vault_id, self.key_ref(), &self.recovery_salt)?;
        self.open_wrap(vault_id, &kek, &aad, &self.wrapped_by_recovery)
    }

    fn open_wrap(
        &self,
        vault_id: &VaultId,
        kek: &SecretBytes,
        aad: &[u8],
        wrapped: &Wrapped,
    ) -> Result<VaultKeys, CoreError> {
        let vault_key = kek
            .expose(|k| wrapped.open(k, aad))
            .ok_or(CoreError::UnlockFailed)?;
        let keys = VaultKeys::from_vault_key(*vault_id, self.key_ref(), &vault_key)?;
        keys.verify_header(self)?;
        Ok(keys)
    }
}

/// `wrap-password` AAD: `vault_id`, `epoch`, `key_id`, `MAP kdf`.
pub(crate) fn wrap_password_aad(
    vault_id: &VaultId,
    key: KeyRef,
    kdf: &KdfParams,
) -> Result<CanonBytes, CoreError> {
    aad("wrap-password", vault_id, key, &[kdf.to_canon()])
}

/// `wrap-recovery` AAD: `vault_id`, `epoch`, `key_id`, `recovery_salt`.
pub(crate) fn wrap_recovery_aad(
    vault_id: &VaultId,
    key: KeyRef,
    recovery_salt: &[u8; SALT_LEN],
) -> Result<CanonBytes, CoreError> {
    aad(
        "wrap-recovery",
        vault_id,
        key,
        &[Value::Bytes(recovery_salt)],
    )
}

impl VaultKeys {
    /// 같은 키 세대의 헤더를 KDF 없이 검증합니다(외부 변경, 동기화).
    ///
    /// 헤더가 이 묶음의 키 세대가 아니면 `UnknownKey`, 구조 검사
    /// 실패는 `Malformed`·`KdfOutOfRange`, MAC이 맞지 않으면 `HeaderAuth`입니다.
    ///
    /// # Security
    ///
    /// 같은 키 세대 안의 복구 wrap 불변식은 지금 헤더가 있어야 볼 수 있으므로
    /// 호출한 쪽이 이어서 [`KeyHeader::check_same_generation`]을 부릅니다.
    pub fn verify_header(&self, h: &KeyHeader) -> Result<(), CoreError> {
        h.check_structure()?;
        self.header_hmac(h)?
            .verify_slice(&h.mac)
            .map_err(|_| CoreError::HeaderAuth)
    }

    /// 헤더 MAC `HMAC(K_header-mac[E,K], canon(…))`.
    pub(crate) fn header_mac(&self, h: &KeyHeader) -> Result<[u8; MAC_LEN], CoreError> {
        Ok(self.header_hmac(h)?.finalize().into_bytes().into())
    }

    /// 헤더 MAC 입력을 넣은 HMAC 상태. 헤더의 키 세대가 이 묶음과 다르면 `UnknownKey`입니다.
    fn header_hmac(&self, h: &KeyHeader) -> Result<Hmac<Sha256>, CoreError> {
        if h.key_ref() != self.key_ref() {
            return Err(CoreError::UnknownKey);
        }
        let input = h.mac_input(self.vault_id())?;
        let mut mac = self.key(Purpose::HeaderMac).expose(hmac_key32);
        mac.update(&input);
        Ok(mac)
    }

    /// 비밀번호 KEK로 이 묶음의 볼트 키를 감쌉니다(`wrap-password`).
    pub(crate) fn wrap_password(
        &self,
        pw: &MasterPassword,
        kdf: &KdfParams,
    ) -> Result<Wrapped, CoreError> {
        let kek = password_kek(pw, kdf)?;
        let aad = wrap_password_aad(self.vault_id(), self.key_ref(), kdf)?;
        self.wrap_with(&kek, &aad)
    }

    /// 복구 KEK로 이 묶음의 볼트 키를 감쌉니다(`wrap-recovery`).
    pub(crate) fn wrap_recovery(
        &self,
        rk: &RecoveryPhrase,
        recovery_salt: &[u8; SALT_LEN],
    ) -> Result<Wrapped, CoreError> {
        let kek = rk.kek(recovery_salt, self.vault_id(), self.key_ref())?;
        let aad = wrap_recovery_aad(self.vault_id(), self.key_ref(), recovery_salt)?;
        self.wrap_with(&kek, &aad)
    }

    fn wrap_with(&self, kek: &SecretBytes, aad: &[u8]) -> Result<Wrapped, CoreError> {
        kek.expose(|kek| self.vault_key().expose(|vk| Wrapped::seal(kek, aad, vk)))
    }
}
