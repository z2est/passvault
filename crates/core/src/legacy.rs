//! 옛 키 보관.
//!
//! 볼트 키를 교체한 기기는 유예 기간 동안 옛 볼트 키를 본문의 `legacy_keys`에 둡니다. 옛 키는
//! 현재 키 세대의 옛 키 보관 키(`legacy-key`)로 봉인한 채 메모리에 있고, 쓸 때만 엽니다. 본문
//! JSON 해석(`rotation_clock` 포함)과 유예 관리(넣기, 지우기)는 볼트 파일 모듈이 합니다.

use passvault_types::canon::Value;
use passvault_types::{KeyRef, Sealed};

use crate::CoreError;
use crate::crypto::CanonBytes;
use crate::header::Wrapped;
use crate::keys::{Purpose, VaultKeys};
use crate::limits::{Limit, MAX_LEGACY_KEYS};

/// 봉인된 옛 볼트 키 하나.
///
/// `sealed`는 옛 볼트 키 32바이트를 현재 키 세대의 옛 키 보관 키로 봉인한 nonce와 암호문 ‖
/// 태그입니다. AAD는 `legacy-key`, `vault_id`, 현재 `epoch`·`key_id`, 옛 `epoch`·`key_id`입니다.
///
/// # Security
///
/// 봉인된 값이라 비밀이 아닙니다. 여는 것은 현재 키 세대의 [`VaultKeys`]만 합니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LegacyKey {
    /// 옛 키 세대.
    pub key: KeyRef,
    /// 봉인된 옛 볼트 키.
    pub sealed: Wrapped,
}

impl LegacyKey {
    /// `crdt`의 `legacy_keys` 값이 쓰는 봉인 모양(`nonce`, `ct`)으로 바꿉니다.
    pub fn to_sealed(&self) -> Result<Sealed, CoreError> {
        Ok(Sealed::from_parts(
            self.sealed.nonce,
            self.sealed.ct.to_vec(),
        )?)
    }

    /// `crdt`의 `legacy_keys` 값(옛 키 세대와 봉인)에서 만듭니다. 암호문이 정확히 48바이트가
    /// 아니면 `Malformed("wrap.ct")`입니다.
    pub fn from_sealed(key: KeyRef, sealed: &Sealed) -> Result<Self, CoreError> {
        Ok(Self {
            key,
            sealed: Wrapped::from_slices(sealed.nonce(), sealed.ciphertext())?,
        })
    }
}

/// 본문의 `legacy_keys` 전체. 최대 4개이고 옛 `key_id`가 겹치지 않습니다.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LegacyKeys {
    items: Vec<LegacyKey>,
}

impl LegacyKeys {
    /// 개수와 중복을 확인하고 만듭니다. 4개를 넘으면 `LimitExceeded(LegacyKeys)`, 옛 `key_id`가
    /// 겹치면 `Malformed("legacy_keys")`입니다.
    pub fn new(items: Vec<LegacyKey>) -> Result<Self, CoreError> {
        if items.len() > MAX_LEGACY_KEYS {
            return Err(CoreError::LimitExceeded(Limit::LegacyKeys));
        }
        for (i, item) in items.iter().enumerate() {
            if items[..i].iter().any(|o| o.key.key_id == item.key.key_id) {
                return Err(CoreError::Malformed("legacy_keys"));
            }
        }
        Ok(Self { items })
    }

    /// 보관한 옛 키들.
    pub fn as_slice(&self) -> &[LegacyKey] {
        &self.items
    }

    /// 키 세대 `key`의 봉인된 옛 키.
    pub fn get(&self, key: KeyRef) -> Option<&LegacyKey> {
        self.items.iter().find(|item| item.key == key)
    }

    /// 키 세대 `key`의 옛 키를 현재 키 세대 `current`로 엽니다.
    ///
    /// 보관한 옛 키가 없으면(유예 종료, 모르는 키 세대) `UnknownKey`, 열지 못하면 `SealAuth`입니다.
    pub fn open(&self, current: &VaultKeys, key: KeyRef) -> Result<VaultKeys, CoreError> {
        let item = self.get(key).ok_or(CoreError::UnknownKey)?;
        current.open_legacy(item)
    }
}

/// `legacy-key` AAD.
fn legacy_aad(current: &VaultKeys, old: KeyRef) -> Result<CanonBytes, CoreError> {
    current.aad(
        "legacy-key",
        &[
            Value::Uint(old.epoch.get()),
            Value::Bytes(old.key_id.as_bytes()),
        ],
    )
}

impl VaultKeys {
    /// 옛 키 세대 `old`의 볼트 키를 이 키 세대의 옛 키 보관 키로 봉인합니다.
    ///
    /// 다른 볼트의 키면 `VaultMismatch`, 같은 키 세대면 `Malformed("legacy_key")`입니다.
    pub(crate) fn seal_legacy(&self, old: &VaultKeys) -> Result<LegacyKey, CoreError> {
        self.check_other_generation(old.vault_id(), old.key_ref(), "legacy_key")?;
        let aad = legacy_aad(self, old.key_ref())?;
        let (nonce, ct) = old
            .vault_key()
            .expose(|vk| self.seal_with(Purpose::LegacyKey, &aad, vk))?;
        Ok(LegacyKey {
            key: old.key_ref(),
            sealed: Wrapped::from_slices(&nonce, &ct)?,
        })
    }

    /// 봉인된 옛 키를 열어 그 키 세대의 묶음을 만듭니다. 열지 못하면 `SealAuth`, 같은 키 세대면
    /// `Malformed("legacy_key")`입니다.
    pub(crate) fn open_legacy(&self, item: &LegacyKey) -> Result<VaultKeys, CoreError> {
        self.check_other_generation(self.vault_id(), item.key, "legacy_key")?;
        let aad = legacy_aad(self, item.key)?;
        let vault_key = self
            .open_with(
                Purpose::LegacyKey,
                &item.sealed.nonce,
                &aad,
                &item.sealed.ct,
            )
            .ok_or(CoreError::SealAuth)?;
        VaultKeys::from_vault_key(*self.vault_id(), item.key, &vault_key)
    }
}
