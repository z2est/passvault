//! `core`가 구현하고 `crdt`가 쓰는 핸들 트레이트.
//!
//! # Security
//!
//! 이 크레이트는 트레이트를 선언만 합니다. 구현은 키를 가진 `core`에 있고, 구현에는 키
//! 바이트를 돌려주는 메서드, `Debug`, `Clone`, `Serialize`가 없습니다. `crdt`는
//! 이 트레이트로만 해시와 다시 봉인을 요청하므로 키와 비밀 평문에 닿지 않습니다.

use crate::RekeyError;
use crate::id::{InstallId, KeyRef};
use crate::location::{Location, PublicValue};
use crate::sealed::{ContentHash, Sealed, StateHash};

/// 공개 값의 내용 해시를 계산합니다.
///
/// # Security
///
/// [`PublicValue`]만 받으므로 비밀 값 종류의 해시를 계산할 수 없습니다.
pub trait ContentHashing {
    /// `location`에 놓인 공개 값 `v`의 내용 해시.
    fn hash_public(&self, loc: &Location, v: &PublicValue<'_>) -> ContentHash;
}

/// 상태 해시를 계산합니다.
///
/// `crdt`가 `canon`으로 만든 바이트를 넣습니다. 한 번에 넣든 나눠 넣든 바이트열이 같으면
/// 결과가 같습니다.
pub trait StateHashing {
    /// 바이트를 더 넣습니다.
    fn update(&mut self, canon_bytes: &[u8]);
    /// 해시를 끝내고 값을 돌려줍니다.
    fn finish(self: Box<Self>) -> StateHash;
}

/// 볼트 키 교체 때 칸 값을 옛 키 세대에서 새 키 세대로 옮깁니다.
///
/// # Security
///
/// 평문은 구현(`core`) 안에서만 존재하고, 이 트레이트는 봉인된 값과 해시만 주고받습니다.
pub trait FieldRekey {
    /// 옛 키 세대의 비밀 칸을 열고 새 키 세대로 다시 봉인합니다. 평문은 구현(core) 안에서만 존재합니다.
    /// `expected`는 crdt가 들고 있던 옛 내용 해시이며, 맞지 않으면 실패합니다.
    fn reseal(
        &mut self,
        loc: &Location,
        dot: (InstallId, u64),
        expected: &ContentHash,
        s: &Sealed,
    ) -> Result<(Sealed, ContentHash), RekeyError>;

    /// 공개 값의 내용 해시를 새 키 세대로 다시 계산합니다.
    fn rehash_public(&mut self, loc: &Location, v: &PublicValue<'_>) -> ContentHash;

    /// 옛 키 세대.
    #[expect(
        clippy::wrong_self_convention,
        reason = "from_key, to_key는 옛·새 키 세대를 뜻하는 이름입니다"
    )]
    fn from_key(&self) -> KeyRef;

    /// 새 키 세대.
    fn to_key(&self) -> KeyRef;
}
