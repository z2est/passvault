//! 볼트 키 교체 때 칸 값을 옛 키 세대에서 새 키 세대로 옮기는 변환기.

use passvault_types::{
    ContentHash, FieldRekey, InstallId, KeyRef, Location, PublicValue, RekeyError, Sealed,
};

use crate::legacy::LegacyKey;
use crate::limits::Limit;
use crate::seal::FieldContext;
use crate::{CoreError, VaultKeys};

/// 옛 키 세대의 칸 값을 새 키 세대로 다시 봉인하고 모든 도트 해시를 새 키로 다시 계산합니다.
/// `types::FieldRekey`의 구현입니다.
///
/// # Security
///
/// - 두 키 세대의 키를 [`VaultKeys`]로 들고 있고, 키 바이트를 돌려주는 메서드, `Debug`, `Clone`,
///   `Serialize`가 없습니다. 다 쓰면 버려 두 키를 지웁니다.
/// - 비밀 칸 평문은 [`FieldRekey::reseal`] 안에서만 존재합니다. 열 때 옛 내용 해시를 확인합니다.
/// - 도트(설치 ID, 카운터)는 바꾸지 않습니다.
pub struct Rekeyer {
    from: VaultKeys,
    to: VaultKeys,
}

impl Rekeyer {
    /// `from` 키 세대에서 `to` 키 세대로 옮기는 변환기를 만듭니다. 두 묶음의 키를 복사해 둡니다.
    ///
    /// 다른 볼트의 키면 `VaultMismatch`, 같은 키 세대면 `Malformed("rekey")`입니다. 키를 복사할 보호
    /// 메모리를 잡지 못하면 `OutOfMemory`입니다.
    pub fn new(from: &VaultKeys, to: &VaultKeys) -> Result<Self, CoreError> {
        to.check_other_generation(from.vault_id(), from.key_ref(), "rekey")?;
        Ok(Self {
            from: from.duplicate()?,
            to: to.duplicate()?,
        })
    }
}

impl Rekeyer {
    /// 교체로 물러나는 옛 키 세대(`from`)의 볼트 키를 새 키 세대(`to`)의 옛 키 보관 키로 봉인합니다.
    /// 앱은 이 값을 교체한 순간의 `clock`과 함께 본문 `legacy_keys`에 넣습니다
    /// (`crdt`의 `record_rotation`).
    pub fn retired_key(&self) -> Result<LegacyKey, CoreError> {
        self.to.seal_legacy(&self.from)
    }

    /// `from` 키 세대가 보관하던 더 옛 키를 `to` 키 세대로 다시 봉인합니다. 키 교체 때 본문의
    /// `legacy_keys`를 새 키로 옮기는 데 씁니다(`crdt`의 `rekey`가 꺼낸 값). 열지 못하면 `SealAuth`,
    /// 그 키가 `to` 키 세대면 `Malformed("legacy_key")`입니다.
    pub fn reseal_legacy(&self, item: &LegacyKey) -> Result<LegacyKey, CoreError> {
        let old = self.from.open_legacy(item)?;
        self.to.seal_legacy(&old)
    }
}

/// `core`의 오류를 `RekeyError`로 바꿉니다. 값은 담지 않습니다.
fn rekey_error(e: CoreError) -> RekeyError {
    match e {
        CoreError::Rng => RekeyError::Rng,
        CoreError::LimitExceeded(Limit::Shared(l)) => RekeyError::LimitExceeded(l),
        _ => RekeyError::SealAuth,
    }
}

impl FieldRekey for Rekeyer {
    /// 옛 키 세대로 열고(옛 내용 해시 확인) 새 키 세대로 다시 봉인합니다. `loc`이 항목의 칸이
    /// 아니거나, 열지 못하거나, 내용 해시가 맞지 않으면 `SealAuth`입니다.
    fn reseal(
        &mut self,
        loc: &Location,
        dot: (InstallId, u64),
        expected: &ContentHash,
        s: &Sealed,
    ) -> Result<(Sealed, ContentHash), RekeyError> {
        let Location::Field { entry, path } = loc else {
            return Err(RekeyError::SealAuth);
        };
        let ctx = FieldContext {
            entry_id: entry,
            path,
            dot_install: &dot.0,
            dot_counter: dot.1,
        };
        let value = self
            .from
            .open_field(&ctx, expected, s)
            .map_err(rekey_error)?;
        self.to.seal_field(&ctx, &value).map_err(rekey_error)
    }

    fn rehash_public(&mut self, loc: &Location, v: &PublicValue<'_>) -> ContentHash {
        use passvault_types::ContentHashing as _;
        self.to.content_hasher().hash_public(loc, v)
    }

    fn from_key(&self) -> KeyRef {
        self.from.key_ref()
    }

    fn to_key(&self) -> KeyRef {
        self.to.key_ref()
    }
}
