//! 도트 해시(내용 해시)와 상태 해시의 핸들.
//!
//! `types`의 핸들 트레이트([`ContentHashing`], [`StateHashing`])를 구현합니다. `crdt`는 이
//! 트레이트로만 해시를 요청하므로 키에 닿지 않습니다.

use hmac::{Hmac, Mac};
use passvault_types::canon::Value;
use passvault_types::{
    ContentHash, ContentHashing, Location, PublicValue, StateHash, StateHashing,
};
use sha2::Sha256;

use crate::crypto::{CanonBytes, canon_list_header, hmac_key32};
use crate::keys::{Purpose, VaultKeys};

/// 내용 해시 입력의 첫 원소.
const CONTENT_HASH_LABEL: &str = "passvault/v1/content-hash";

/// 공개 값의 내용 해시 핸들. [`VaultKeys::content_hasher`]로 만듭니다.
///
/// # Security
///
/// - [`PublicValue`]만 받으므로 비밀 값 종류(`secret`, `file`)의 해시를 계산할 수 없습니다.
///   비밀 값의 해시는 [`VaultKeys::seal_field`]와 [`crate::Rekeyer`] 안에서만 계산합니다.
/// - [`VaultKeys`]를 빌리므로 키를 버린(잠근) 뒤에 남을 수 없습니다. 키 바이트를 돌려주는
///   메서드, `Debug`, `Clone`, `Serialize`가 없습니다.
pub struct ContentHasher<'k> {
    keys: &'k VaultKeys,
}

impl ContentHashing for ContentHasher<'_> {
    /// `HMAC(K_content-hash[E,K], canon(LIST[TEXT "passvault/v1/content-hash", BYTES vault_id,
    /// LIST location, LIST value]))`.
    ///
    /// 공개 값의 인코딩(평문)은 HMAC에 넣은 뒤 0으로 덮고 버립니다.
    fn hash_public(&self, loc: &Location, v: &PublicValue<'_>) -> ContentHash {
        // 공개 칸 값 상한은 본문 해석에서 확인하므로 인코딩은 실패하지 않습니다.
        let value = CanonBytes::encode(&v.to_canon()).unwrap_or_default();
        content_hash(self.keys, loc, &value)
    }
}

/// 내용 해시. `value`는 `canon(value)` 바이트입니다. 비밀 칸이면 봉인 평문
/// 그대로입니다.
///
/// # Security
///
/// 평문이 든 `canon` 전체를 `Vec`에 만들지 않도록, 앞의 세 원소(공개 값)만 인코딩하고 LIST 머리와
/// 함께 HMAC에 조각으로 넣은 뒤 `value`를 그대로 넣습니다. 앞의 세 원소는 길이가 상한(볼트 ID 16바이트,
/// 칸 경로 4 × 256바이트) 안이라 인코딩이 실패하지 않습니다. 자리의 인코딩에는 칸 경로(환경변수
/// 이름)가 들어 있으므로 원소마다 넣은 뒤 0으로 덮고 버립니다([`CanonBytes`]).
pub(crate) fn content_hash(keys: &VaultKeys, loc: &Location, value: &[u8]) -> ContentHash {
    let head = [
        Value::Text(CONTENT_HASH_LABEL),
        Value::Bytes(keys.vault_id().as_bytes()),
        loc.to_canon(),
    ];
    let mut mac = keys.key(Purpose::ContentHash).expose(hmac_key32);
    mac.update(&canon_list_header(4));
    head.iter()
        .for_each(|h| mac.update(&CanonBytes::encode(h).unwrap_or_default()));
    mac.update(value);
    ContentHash::from_bytes(mac.finalize().into_bytes().into())
}

/// 상태 해시 핸들 `HMAC(K_state-hash[E,K], …)`. [`VaultKeys::state_hasher`]로
/// 만듭니다.
///
/// `crdt`가 `canon`으로 만든 LIST 바이트를 넣습니다. 한 번에 넣든 나눠 넣든 바이트열이
/// 같으면 결과가 같습니다.
///
/// # Security
///
/// HMAC 상태만 들고 키를 들지 않습니다. 상태 안의 키 패드는 `hmac`의 `zeroize` 기능으로 `Drop`에서
/// 지워집니다. `Debug`, `Clone`, `Serialize`가 없습니다.
pub struct StateHasher {
    mac: Hmac<Sha256>,
}

impl StateHashing for StateHasher {
    fn update(&mut self, canon_bytes: &[u8]) {
        self.mac.update(canon_bytes);
    }

    fn finish(self: Box<Self>) -> StateHash {
        StateHash::from_bytes(self.mac.finalize().into_bytes().into())
    }
}

impl VaultKeys {
    /// 공개 값의 내용 해시 핸들.
    pub fn content_hasher(&self) -> ContentHasher<'_> {
        ContentHasher { keys: self }
    }

    /// 상태 해시 핸들.
    pub fn state_hasher(&self) -> StateHasher {
        StateHasher {
            mac: self.key(Purpose::StateHash).expose(hmac_key32),
        }
    }
}
