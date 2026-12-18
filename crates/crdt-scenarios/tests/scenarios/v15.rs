//! V15 상태 해시의 core·crdt 교차 계산.
//!
//! 고정하는 것:
//! - `crates/crdt/tests/vectors/v15-state-hash.json`의 세 사례(본문 그대로, 정리 사례, 대조 사례)마다 crdt
//!   `state_hash`에 core 실제 핸들(`VaultKeys::state_hasher`, VK1·VID·(1, KID1))을 넘긴 값이, core
//!   핸들에 그 파일의 canon 바이트를 직접 넣은 값(crdt 없이)과 같고, 저장소 밖 독립 계산(파이썬
//!   `hashlib`·`hmac`으로 HKDF와 HMAC을 그대로 옮김)으로 고정한 값(`state_hash`)과
//!   같습니다.
//! - 정리 사례는 `merge_sync`로 만든 상태, 대조 사례는 `merge`로 만든 상태이고 대조 사례의 해시는
//!   본문 그대로와 같습니다(파일 경로 병합은 `acks`를 올리지 않고 정리하지 않음).

use passvault_core::{
    Epoch, InstallId, KeyId, KeyRef, StateHash, StateHashing, VaultId, VaultKeys,
};
use passvault_crdt::{HashHeader, VaultBody};
use serde_json::Value as Json;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

struct V15 {
    json: Json,
    vault_id: VaultId,
    key: KeyRef,
    digest: [u8; 32],
}

impl V15 {
    fn load() -> Self {
        let json: Json = serde_json::from_str(include_str!(
            "../../../crdt/tests/vectors/v15-state-hash.json"
        ))
        .unwrap();
        let input = &json["inputs"];
        let s = |k: &str| input[k].as_str().unwrap().to_owned();
        Self {
            vault_id: VaultId::from_hex(&s("vault_id")).unwrap(),
            key: KeyRef {
                epoch: Epoch::new(input["epoch"].as_u64().unwrap()).unwrap(),
                key_id: KeyId::from_hex(&s("key_id")).unwrap(),
            },
            digest: hex(&s("header_digest")).try_into().unwrap(),
            json,
        }
    }

    fn install(&self, k: &str) -> InstallId {
        InstallId::from_hex(self.json["inputs"][k].as_str().unwrap()).unwrap()
    }

    /// VK1(00 01 … 1f) 볼트 키로 만든 core 키 묶음(`test-params`).
    fn keys(&self) -> VaultKeys {
        let vk: [u8; 32] = hex(self.json["state_hash"]["vault_key"].as_str().unwrap())
            .try_into()
            .unwrap();
        assert_eq!(vk, std::array::from_fn::<u8, 32, _>(|i| i as u8));
        VaultKeys::insecure_from_parts(self.vault_id, self.key, vk).unwrap()
    }

    fn canon(&self, case: &str) -> Vec<u8> {
        hex(self.json["canon"][case].as_str().unwrap())
    }

    fn expected(&self, case: &str) -> StateHash {
        StateHash::from_bytes(
            hex(self.json["state_hash"][case].as_str().unwrap())
                .try_into()
                .unwrap(),
        )
    }

    /// crdt 본문 + core 핸들.
    fn crdt_hash(&self, body: &VaultBody, keys: &VaultKeys) -> StateHash {
        let header = HashHeader {
            vault_id: &self.vault_id,
            key: self.key,
            header_digest: &self.digest,
        };
        body.state_hash(&header, Box::new(keys.state_hasher()))
            .unwrap()
    }
}

/// core 핸들에 canon 바이트를 직접 넣은 값(crdt 없이).
fn core_only(keys: &VaultKeys, canon: &[u8]) -> StateHash {
    let mut h = keys.state_hasher();
    h.update(canon);
    Box::new(h).finish()
}

#[test]
fn v15_final_hash_with_core_keys_matches_crdt_and_independent_value() {
    let v = V15::load();
    let keys = v.keys();
    let body = VaultBody::from_json(v.json["inputs"]["body"].as_str().unwrap().as_bytes()).unwrap();

    let mut collected = body.clone();
    collected
        .merge_sync(&body, v.install("install"), v.install("install2"))
        .unwrap();
    let mut by_file = body.clone();
    by_file.merge(&body).unwrap();

    for (case, state) in [
        ("base", &body),
        ("collected", &collected),
        ("file_merge", &by_file),
    ] {
        let expected = v.expected(case);
        assert_eq!(core_only(&keys, &v.canon(case)), expected, "{case}: core만");
        assert_eq!(
            v.crdt_hash(state, &keys),
            expected,
            "{case}: crdt + core 핸들"
        );
    }
    assert_eq!(v.expected("file_merge"), v.expected("base"));
    assert_ne!(v.expected("collected"), v.expected("base"));

    // 같은 입력이라도 다른 키 세대의 키(VK2, (2, KID2))로는 다른 값입니다.
    let other = VaultKeys::insecure_from_parts(
        v.vault_id,
        KeyRef {
            epoch: Epoch::new(2).unwrap(),
            key_id: KeyId::from_bytes(std::array::from_fn(|i| 0x80 + i as u8)),
        },
        std::array::from_fn(|i| 0x20 + i as u8),
    )
    .unwrap();
    assert_ne!(core_only(&other, &v.canon("base")), v.expected("base"));
}
