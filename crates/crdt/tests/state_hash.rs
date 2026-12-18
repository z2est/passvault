//! 상태 해시 입력.
//!
//! `vectors/v15-state-hash.json`의 기대값은 저장소 밖 파이썬 인코더로
//! 따로 계산했습니다. 내용 해시와 다이제스트는 고정 바이트입니다. core 실제 키로 계산한 최종 해시는
//! `crates/crdt-scenarios/tests/scenarios/v15.rs`가 같은 파일로 봅니다.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 코드"
)]

mod common;

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use common::Recorder;
use passvault_crdt::{HashHeader, VaultBody};
use passvault_types::{Epoch, InstallId, KeyId, KeyRef, StateHash, VaultId};
use serde_json::Value as Json;

struct Vector {
    vault_id: VaultId,
    key: KeyRef,
    digest: [u8; 32],
    install: InstallId,
    install2: InstallId,
    body: String,
    canon: Json,
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn vector() -> Vector {
    let text = include_str!("vectors/v15-state-hash.json");
    let v: Json = serde_json::from_str(text).unwrap();
    let input = &v["inputs"];
    let s = |k: &str| input[k].as_str().unwrap().to_owned();
    Vector {
        vault_id: VaultId::from_hex(&s("vault_id")).unwrap(),
        key: KeyRef {
            epoch: Epoch::new(input["epoch"].as_u64().unwrap()).unwrap(),
            key_id: KeyId::from_hex(&s("key_id")).unwrap(),
        },
        digest: hex(&s("header_digest")).try_into().unwrap(),
        install: InstallId::from_hex(&s("install")).unwrap(),
        install2: InstallId::from_hex(&s("install2")).unwrap(),
        body: s("body"),
        canon: v["canon"].clone(),
    }
}

/// 상태 해시에 넣은 바이트와 `update` 호출 수, 결과.
fn canon_of(body: &VaultBody, v: &Vector) -> (Vec<u8>, usize, StateHash) {
    let bytes = Rc::new(RefCell::new(Vec::new()));
    let chunks = Rc::new(Cell::new(0));
    let recorder = Recorder {
        bytes: Rc::clone(&bytes),
        chunks: Rc::clone(&chunks),
    };
    let header = HashHeader {
        vault_id: &v.vault_id,
        key: v.key,
        header_digest: &v.digest,
    };
    let hash = body.state_hash(&header, Box::new(recorder)).unwrap();
    let out = bytes.borrow().clone();
    (out, chunks.get(), hash)
}

fn expected(v: &Vector, case: &str) -> Vec<u8> {
    hex(v.canon[case].as_str().unwrap())
}

#[test]
fn v15_base_matches_independent_recomputation() {
    let v = vector();
    let body = VaultBody::from_json(v.body.as_bytes()).unwrap();
    let (bytes, chunks, hash) = canon_of(&body, &v);
    assert_eq!(bytes, expected(&v, "base"));
    // 나눠 넣었고, 해셔는 넣은 바이트 그대로를 받았습니다.
    assert!(chunks > 1);
    let whole = Recorder::default();
    let whole_bytes = Rc::clone(&whole.bytes);
    whole_bytes.borrow_mut().extend_from_slice(&bytes);
    assert_eq!(passvault_types::StateHashing::finish(Box::new(whole)), hash);
}

#[test]
fn v15_collected_after_sync_matches_and_file_merge_does_not_collect() {
    let v = vector();
    let body = VaultBody::from_json(v.body.as_bytes()).unwrap();

    // 정리 사례: 두 기기가 같은 상태로 동기화 병합. 두 기기가 같은 결과입니다.
    let mut at_first = body.clone();
    at_first.merge_sync(&body, v.install, v.install2).unwrap();
    let mut at_second = body.clone();
    at_second.merge_sync(&body, v.install2, v.install).unwrap();
    assert_eq!(at_first, at_second);
    assert_eq!(canon_of(&at_first, &v).0, expected(&v, "collected"));
    assert_eq!(at_first.tombstones().count(), 0);
    // 기준선은 정리한 도트를 덮는 만큼만 오릅니다(clock {IID:12, IID2:5}까지가 아님).
    assert_eq!(at_first.gc_baseline().get(&v.install), 11);
    assert_eq!(at_first.gc_baseline().get(&v.install2), 5);

    // 대조 사례: 파일 경로의 병합은 acks를 올리지 않고 정리하지 않습니다.
    let mut by_file = body.clone();
    by_file.merge(&body).unwrap();
    assert_eq!(by_file, body);
    assert_eq!(canon_of(&by_file, &v).0, expected(&v, "file_merge"));
    assert_eq!(expected(&v, "file_merge"), expected(&v, "base"));

    // 정리한 상태도 본문 JSON으로 그대로 오갑니다.
    common::round_trip(&at_first);
}

#[test]
fn record_and_key_order_does_not_change_the_input() {
    let v = vector();
    let body = VaultBody::from_json(v.body.as_bytes()).unwrap();
    // serde_json의 맵은 키 순으로 다시 쓰므로 키 순서가 원래 본문과 다릅니다. 레코드 배열도
    // 뒤집습니다.
    let mut json: Json = serde_json::from_str(&v.body).unwrap();
    fn reverse_arrays(j: &mut Json) {
        match j {
            Json::Array(items) => {
                if items.first().is_some_and(Json::is_object) {
                    items.reverse();
                }
                items.iter_mut().for_each(reverse_arrays);
            }
            Json::Object(map) => map.values_mut().for_each(reverse_arrays),
            _ => {}
        }
    }
    reverse_arrays(&mut json);
    let shuffled = serde_json::to_vec(&json).unwrap();
    assert_ne!(shuffled, v.body.as_bytes());
    let reordered = VaultBody::from_json(&shuffled).unwrap();
    assert_eq!(reordered, body);
    assert_eq!(canon_of(&reordered, &v).0, expected(&v, "base"));
}

#[test]
fn every_part_of_the_header_and_body_is_covered() {
    let v = vector();
    let body = VaultBody::from_json(v.body.as_bytes()).unwrap();
    let base = canon_of(&body, &v).0;
    let mut other = vector();
    other.digest[0] ^= 1;
    assert_ne!(canon_of(&body, &other).0, base);
    let mut other = vector();
    other.key.epoch = other.key.epoch.next().unwrap();
    assert_ne!(canon_of(&body, &other).0, base);
    // 본문 쪽: 레코드 하나, 확인 벡터, 최소 앱 버전.
    for (from, to) in [
        (r#""value":"dev""#, r#""value":"ops""#),
        (r#""updated_at":1765152000"#, r#""updated_at":1"#),
        (
            r#""min_app_version":"1.0.0""#,
            r#""min_app_version":"1.0.1""#,
        ),
    ] {
        assert!(v.body.contains(from));
        let changed = VaultBody::from_json(v.body.replacen(from, to, 1).as_bytes()).unwrap();
        let bytes = canon_of(&changed, &v).0;
        // 태그 값은 내용 해시로만 들어가고(해시는 고정 값이라 그대로), 표시용 시각은 빠집니다.
        if from.contains("min_app_version") {
            assert_ne!(bytes, base);
        } else {
            assert_eq!(bytes, base, "{from}");
        }
    }
}
