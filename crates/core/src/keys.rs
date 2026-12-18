//! 한 키 세대의 볼트 키와 파생 키 묶음 [`VaultKeys`], 볼트 키에서 용도별 키를 파생하는 HKDF.
//!
//! 키 바이트는 이 모듈의 보관 타입 `KeyBox`에만 둡니다. 다른 모듈은 `KeyBox::expose`의 클로저로만
//! 키를 빌려 씁니다. `KeyBox`는 키를 보호 메모리(`crate::protected`)에
//! 둡니다.

use passvault_types::canon::Value;
use passvault_types::limits::NONCE_LEN;
use passvault_types::{KeyRef, VaultId};

use crate::crypto::{
    self, CanonBytes, aead_open, aead_seal, hkdf_sha256, labeled_list, random_nonce,
};
use crate::limits::KEY_LEN;
use crate::protected::ProtectedKey;
use crate::{CoreError, SecretBytes};

/// 키 32바이트 하나를 담는 보관 자리.
///
/// 키는 보호 메모리([`ProtectedKey`], 배치와 이중 보호는 `crate::protected` 문서)에 둡니다. 만드는
/// 길([`KeyBox::copy_from`])과 꺼내는 길([`KeyBox::expose`])의 서명은 그대로라 이 모듈 밖은 바뀌지
/// 않습니다.
pub(crate) struct KeyBox(ProtectedKey);

impl KeyBox {
    /// 비밀 버퍼에서 정확히 32바이트를 보호 메모리에 봉인합니다. 길이가 다르면 `Malformed`입니다.
    /// 보호 메모리를 만들지 못하면 `OutOfMemory`, OS 난수를 얻지 못하면 `Rng`입니다.
    pub(crate) fn copy_from(src: &SecretBytes) -> Result<Self, CoreError> {
        src.expose(|b| {
            let b =
                <&[u8; KEY_LEN]>::try_from(b).map_err(|_| CoreError::Malformed("key.length"))?;
            ProtectedKey::new(b).map(Self)
        })
    }

    /// 같은 키를 담은 새 보관 자리(독립된 슬롯). 보호 메모리를 더 잡지 못하면 `OutOfMemory`입니다.
    fn duplicate(&self) -> Result<Self, CoreError> {
        self.0.duplicate().map(Self)
    }

    /// 키 바이트를 클로저에 빌려 줍니다.
    ///
    /// # Security
    ///
    /// 클로저 안에서 키를 `Vec`이나 배열로 복사해 두지 않습니다. 암호 함수에 참조로만 넘깁니다.
    /// 빌려 준 평문은 클로저가 끝나면(패닉 포함) 지워집니다.
    pub(crate) fn expose<R>(&self, f: impl FnOnce(&[u8; KEY_LEN]) -> R) -> R {
        self.0.expose(f)
    }
}

/// 한 키 세대 `(epoch, key_id)`의 볼트 키와 파생 키 8개.
///
/// 공개 생성자가 없고 `Clone`, `Debug`, `Serialize`가 없습니다. 만드는 길은 키 헤더의 wrap을
/// 푸는 것(잠금 해제), 옛 키 보관([`crate::LegacyKey`])을 여는 것, 크레이트 안의 키 생성(볼트
/// 생성·키 교체)뿐이고, `test-params` 기능에서만 `VaultKeys::insecure_from_parts`가 있습니다.
///
/// 봉인([`VaultKeys::seal_field`], [`VaultKeys::seal_blob`]), 해시 핸들
/// ([`VaultKeys::content_hasher`], [`VaultKeys::state_hasher`]), 헤더 검증
/// ([`VaultKeys::verify_header`])을 이 타입의 메서드로 합니다.
///
/// # Security
///
/// - 키 바이트를 돌려주는 메서드가 없습니다. 해시와 봉인은 이 타입 안에서 계산하고 결과만 내줍니다.
/// - 키는 `KeyBox`(보호 메모리)에 있고 `Drop`에서 지워집니다. 이 값을 버리면(잠금) 키가 사라지고, 이 값을
///   빌린 핸들([`crate::ContentHasher`])도 함께 쓸 수 없게 됩니다.
/// - 파생 키는 만들 때 한 번에 모두 계산합니다. HKDF가 남기는 사본은 크레이트 문서의 목록에 있습니다.
pub struct VaultKeys {
    vault_id: VaultId,
    key_ref: KeyRef,
    vault_key: KeyBox,
    /// [`Purpose::ALL`] 순서.
    derived: [KeyBox; 8],
}

impl VaultKeys {
    /// 볼트 키(32바이트)에서 파생 키를 모두 계산해 묶습니다.
    pub(crate) fn from_vault_key(
        vault_id: VaultId,
        key_ref: KeyRef,
        vault_key: &SecretBytes,
    ) -> Result<Self, CoreError> {
        let mut derived = Vec::with_capacity(Purpose::ALL.len());
        for purpose in Purpose::ALL {
            derived.push(KeyBox::copy_from(&derive_key(
                vault_key, &vault_id, key_ref, purpose,
            )?)?);
        }
        let derived = <[KeyBox; 8]>::try_from(derived).map_err(|_| CoreError::Malformed("keys"))?;
        Ok(Self {
            vault_id,
            key_ref,
            vault_key: KeyBox::copy_from(vault_key)?,
            derived,
        })
    }

    /// OS 난수로 새 볼트 키를 만듭니다(볼트 생성, 키 교체).
    pub(crate) fn generate(vault_id: VaultId, key_ref: KeyRef) -> Result<Self, CoreError> {
        Self::from_vault_key(vault_id, key_ref, &SecretBytes::random(KEY_LEN)?)
    }

    /// 같은 키를 담은 새 묶음. 키 교체 변환기([`crate::Rekeyer`])가 두 키 세대를 함께 들 때 씁니다.
    /// 키를 다시 파생하지 않고 보관 자리끼리 복사합니다. 보호 메모리를 더 잡지 못하면
    /// `OutOfMemory`입니다.
    pub(crate) fn duplicate(&self) -> Result<Self, CoreError> {
        let derived = self
            .derived
            .iter()
            .map(KeyBox::duplicate)
            .collect::<Result<Vec<_>, _>>()?;
        let derived = <[KeyBox; 8]>::try_from(derived).map_err(|_| CoreError::Malformed("keys"))?;
        Ok(Self {
            vault_id: self.vault_id,
            key_ref: self.key_ref,
            vault_key: self.vault_key.duplicate()?,
            derived,
        })
    }

    /// 테스트 전용: 볼트 키를 직접 넣어 만듭니다(`VK1`, `VK2`). `test-params`
    /// 기능에서만 있습니다.
    ///
    /// # Security
    ///
    /// 앱과 다른 크레이트의 일반 의존에서 이 기능을 켜지 않습니다(`scripts/check.sh`가 확인).
    #[cfg(any(test, feature = "test-params"))]
    pub fn insecure_from_parts(
        vault_id: VaultId,
        key_ref: KeyRef,
        vault_key: [u8; KEY_LEN],
    ) -> Result<Self, CoreError> {
        let mut vault_key = vault_key;
        Self::from_vault_key(vault_id, key_ref, &SecretBytes::take_from(&mut vault_key))
    }

    /// 볼트 ID.
    pub fn vault_id(&self) -> &VaultId {
        &self.vault_id
    }

    /// 이 묶음의 키 세대 `(epoch, key_id)`.
    pub fn key_ref(&self) -> KeyRef {
        self.key_ref
    }

    /// 볼트 키 자체. wrap과 옛 키 보관에만 씁니다.
    pub(crate) fn vault_key(&self) -> &KeyBox {
        &self.vault_key
    }

    /// 용도별 파생 키. 키 하나는 용도 하나에만 씁니다.
    pub(crate) fn key(&self, purpose: Purpose) -> &KeyBox {
        &self.derived[purpose as usize]
    }

    /// 다른 키 세대 `(vault_id, key)`를 이 묶음과 함께 쓸 수 있는지 봅니다. 다른 볼트면
    /// `VaultMismatch`, 같은 키 세대면 `Malformed(loc)`입니다(옛 키 보관, 키 교체 변환).
    pub(crate) fn check_other_generation(
        &self,
        vault_id: &VaultId,
        key: KeyRef,
        loc: &'static str,
    ) -> Result<(), CoreError> {
        if *vault_id != self.vault_id {
            return Err(CoreError::VaultMismatch);
        }
        if key == self.key_ref {
            return Err(CoreError::Malformed(loc));
        }
        Ok(())
    }

    /// 이 키 세대의 AAD `LIST[TEXT "passvault/v1/aad", TEXT label, vault_id, epoch, key_id, …rest]`.
    pub(crate) fn aad(&self, label: &str, rest: &[Value<'_>]) -> Result<CanonBytes, CoreError> {
        crypto::aad(label, &self.vault_id, self.key_ref, rest)
    }

    /// `purpose` 키와 새 nonce로 봉인합니다. 결과는 `(nonce, 암호문 ‖ 태그)`입니다.
    pub(crate) fn seal_with(
        &self,
        purpose: Purpose,
        aad: &[u8],
        plain: &[u8],
    ) -> Result<([u8; NONCE_LEN], Vec<u8>), CoreError> {
        let nonce = random_nonce()?;
        let ct = self
            .key(purpose)
            .expose(|k| aead_seal(&[], k, &nonce, aad, plain))?;
        Ok((nonce, ct))
    }

    /// `purpose` 키로 엽니다. 열지 못하면 `None`이고, 호출한 쪽이 자리에 맞는 오류로 바꿉니다.
    pub(crate) fn open_with(
        &self,
        purpose: Purpose,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        sealed: &[u8],
    ) -> Option<SecretBytes> {
        self.key(purpose)
            .expose(|k| aead_open(k, nonce, aad, sealed))
    }
}

/// HKDF `info`의 첫 원소.
const HKDF_LABEL: &str = "passvault/v1/hkdf";

/// 볼트 키에서 파생하는 키의 용도. 키 하나는 용도 하나에만 씁니다.
///
/// 판별값이 [`Purpose::ALL`]의 순서와 같아 [`VaultKeys`]의 키 배열 번호로 씁니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Purpose {
    /// 본문 키: 볼트 본문 `data` 봉인.
    Body,
    /// 항목 키: 비밀 칸 봉인. 볼트 전체에 하나입니다.
    Field,
    /// 블롭 키: 첨부 블롭 봉인.
    Blob,
    /// 옛 키 보관 키: 키 교체 유예 기간의 옛 볼트 키 봉인.
    LegacyKey,
    /// 도트 해시 키.
    ContentHash,
    /// 상태 해시 키.
    StateHash,
    /// 헤더 MAC 키.
    HeaderMac,
    /// 설정 HMAC 키.
    SettingsMac,
}

impl Purpose {
    /// 용도 8개의 고정 순서.
    pub(crate) const ALL: [Self; 8] = [
        Self::Body,
        Self::Field,
        Self::Blob,
        Self::LegacyKey,
        Self::ContentHash,
        Self::StateHash,
        Self::HeaderMac,
        Self::SettingsMac,
    ];

    /// HKDF `info`의 `purpose` 문자열. 기존 문자열을 다른 뜻으로 다시 쓰지 않습니다.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Body => "body",
            Self::Field => "field",
            Self::Blob => "blob",
            Self::LegacyKey => "legacy-key",
            Self::ContentHash => "content-hash",
            Self::StateHash => "state-hash",
            Self::HeaderMac => "header-mac",
            Self::SettingsMac => "settings-mac",
        }
    }
}

/// HKDF `info = canon(LIST[TEXT "passvault/v1/hkdf", TEXT label, …rest])`.
pub(crate) fn hkdf_info(label: &str, rest: &[Value<'_>]) -> Result<CanonBytes, CoreError> {
    labeled_list(HKDF_LABEL, label, rest)
}

/// `info = canon(LIST[TEXT "passvault/v1/hkdf", TEXT purpose, UINT epoch, BYTES key_id])`.
pub(crate) fn derive_info(purpose: Purpose, key: KeyRef) -> Result<CanonBytes, CoreError> {
    hkdf_info(
        purpose.label(),
        &[
            Value::Uint(key.epoch.get()),
            Value::Bytes(key.key_id.as_bytes()),
        ],
    )
}

/// `K_purpose[E,K] = HKDF(salt = vault_id, ikm = vault_key[E,K], info, L = 32)`.
///
/// # Security
///
/// `vault_key`는 `key`가 가리키는 키 세대의 볼트 키여야 합니다. 볼트 키가 바뀌면 `epoch`와
/// `key_id`가 `info`에 들어가므로 모든 파생 키가 바뀝니다.
pub(crate) fn derive_key(
    vault_key: &SecretBytes,
    vault_id: &VaultId,
    key: KeyRef,
    purpose: Purpose,
) -> Result<SecretBytes, CoreError> {
    let info = derive_info(purpose, key)?;
    vault_key.expose(|ikm| hkdf_sha256(vault_id.as_bytes(), ikm, &info, KEY_LEN))
}
