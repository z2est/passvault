//! 확인 벡터와 삭제 기록 정리, 기준선 이전 사본 거부, 옛 키 정리.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 코드"
)]

mod common;

use common::{
    FakeHasher, NOW, empty_body, entry_id, install, removed_dots, round_trip, sealed, sync, titled,
};
use passvault_crdt::{CrdtError, EntryKind, LegacyKey, Limit, MAX_REMOVED, VaultBody, paths};
use passvault_types::{EntryId, Epoch, InstallId, KeyId, Sealed};

fn has_tombstone(body: &VaultBody, e: &EntryId) -> bool {
    body.tombstones().any(|(id, _)| id == e)
}

#[test]
fn sync_raises_both_acks_and_collects_only_what_every_device_saw() {
    let (ia, ib, ic) = (install(1), install(2), install(3));
    let e = entry_id(1);
    let mut a = empty_body();
    titled(&mut a, ia, e, "Example");
    // 새 기기는 페어링으로 볼트 사본을 받아 시작합니다.
    let (mut b, mut c) = (a.clone(), a.clone());
    sync(&mut a, ia, &mut b, ib);
    sync(&mut a, ia, &mut c, ic);
    assert_eq!(a.acks().len(), 3);

    a.delete_entry(e, ia, &FakeHasher).unwrap();
    assert!(has_tombstone(&a, &e));
    let tombstone = *a.tombstones().next().unwrap().1.values().next().unwrap().0;
    assert!(removed_dots(&a) > 0);

    // 파일 경로의 병합은 확인 벡터를 올리지 않고 정리하지 않습니다.
    let mut b_file = b.clone();
    b_file.merge(&a).unwrap();
    assert!(has_tombstone(&b_file, &e));
    assert_eq!(b_file.acks().get(&ib), b.acks().get(&ib));
    assert_eq!(b_file.gc_baseline(), a.gc_baseline());

    // 각 기기의 확인은 그 기기가 보낸 상태의 clock입니다. b가 보낸 상태는 삭제 전입니다.
    let (a_sent, b_sent) = (a.clock().clone(), b.clock().clone());
    sync(&mut a, ia, &mut b, ib);
    assert_eq!(a.acks().get(&ia), Some(&a_sent));
    assert_eq!(a.acks().get(&ib), Some(&b_sent));
    // 지운 값들은 세 기기가 모두 본 값이라 그 기록(removed)은 이 정리에서 지워집니다. 삭제
    // 작업의 도트(삭제 기록)는 모든 기기가 삭제를 담은 상태를 보내기 전까지 남습니다.
    assert_eq!(removed_dots(&a), 0);
    assert!(has_tombstone(&a, &e));
    sync(&mut a, ia, &mut c, ic);
    assert!(has_tombstone(&a, &e), "c가 보낸 상태는 삭제 전");
    sync(&mut a, ia, &mut b, ib);
    assert!(
        has_tombstone(&a, &e),
        "c는 아직 삭제를 담은 상태를 보내지 않음"
    );

    // c가 삭제를 담은 상태를 보내면 정리됩니다. 항목 기록도 남지 않습니다.
    sync(&mut a, ia, &mut c, ic);
    assert!(!has_tombstone(&a, &e));
    assert_eq!(removed_dots(&a), 0);
    assert!(a.all_entries().next().is_none());
    // 기준선은 정리한 삭제 기록의 도트까지 오릅니다.
    assert!(a.gc_baseline().contains(&tombstone));
    assert!(a.clock().dominates(a.gc_baseline()));
    round_trip(&a);

    // b는 다음 동기화에서 같은 정리를 받습니다. 정리한 기록은 병합으로 돌아오지 않습니다.
    sync(&mut a, ia, &mut b, ib);
    assert!(!has_tombstone(&b, &e));
    round_trip(&b);
}

#[test]
fn copies_older_than_the_baseline_are_rejected() {
    let (ia, ib) = (install(1), install(2));
    let (e1, e2) = (entry_id(1), entry_id(2));
    let mut a = empty_body();
    titled(&mut a, ia, e1, "Example");
    titled(&mut a, ia, e2, "Other");
    let mut b = empty_body();
    sync(&mut a, ia, &mut b, ib);
    // 기준선 이전이 될 사본: 수정 없는 사본과, 아직 동기화하지 않은 수정을 담은 사본.
    let old_a = a.clone();
    let mut old_b = b.clone();
    let dot = old_b.next_dot(ib).unwrap();
    old_b
        .set_text(e2, &paths::url(), dot, "example.com", NOW, &FakeHasher)
        .unwrap();

    a.delete_entry(e1, ia, &FakeHasher).unwrap();
    // 두 번째 동기화에서 b가 보낸 상태가 삭제를 담으므로 정리됩니다.
    sync(&mut a, ia, &mut b, ib);
    sync(&mut a, ia, &mut b, ib);
    assert_eq!(a.tombstones().count(), 0, "두 기기 모두 확인해 정리됨");
    // 두 사본은 이제 기준선 이전입니다(사본의 clock이 기준선을 덮지 않음).
    assert!(!old_a.clock().dominates(a.gc_baseline()));
    assert!(!old_b.clock().dominates(a.gc_baseline()));

    // 파일 경로: 기준선 이전 사본은 거부하고 상태는 그대로입니다.
    let before = a.clone();
    for old in [&old_a, &old_b] {
        assert_eq!(a.merge(old), Err(CrdtError::BeforeBaseline));
        assert_eq!(a, before);
    }
    // 동기화: 오래 꺼져 있던 기기와는 두 기기 모두 거부합니다.
    let mut stale = old_b.clone();
    assert_eq!(
        a.merge_sync(&stale, ia, install(3)),
        Err(CrdtError::BeforeBaseline)
    );
    assert_eq!(
        stale.merge_sync(&a, install(3), ia),
        Err(CrdtError::BeforeBaseline)
    );
    assert_eq!(a, before);
    assert_eq!(stale, old_b);
    // 오래된 사본 쪽이 새 상태를 파일로 받는 것은 막지 않습니다(새 상태는 기준선 이전이 아님).
    stale.merge(&a).unwrap();
    assert!(stale.entry(&e1).is_none());
    round_trip(&stale);
}

#[test]
fn one_sided_sync_does_not_collect_what_the_peer_has_not_stored() {
    // A·B 동기화 뒤 B는 오프라인으로 항목을 만들고 A는 항목을 지움.
    // A만 B의 상태로 동기화 병합하고 B는 결과를 받지 못한 채 끊깁니다.
    let (ia, ib) = (install(1), install(2));
    let (e1, e2) = (entry_id(1), entry_id(2));
    let mut a = empty_body();
    titled(&mut a, ia, e1, "Example");
    let mut b = empty_body();
    sync(&mut a, ia, &mut b, ib);
    titled(&mut b, ib, e2, "Offline");
    a.delete_entry(e1, ia, &FakeHasher).unwrap();
    let b_sent = b.clone();
    a.merge_sync(&b_sent, ia, ib).unwrap();

    // B의 확인은 B가 보낸 상태의 clock이므로 A의 삭제를 덮지 않고, 삭제 기록이 남습니다.
    assert_eq!(a.acks().get(&ib), Some(b_sent.clock()));
    assert!(has_tombstone(&a, &e1));
    // 그래서 B는 기준선 이전 사본이 아니고, 다시 동기화할 수 있습니다.
    sync(&mut a, ia, &mut b, ib);
    assert!(b.entry(&e1).is_none());
    assert!(b.entry(&e2).is_some());
    // 이 동기화에서 B가 보낸 clock도 아직 삭제를 덮지 않으므로 정리는 한 번 늦습니다.
    assert!(has_tombstone(&a, &e1));
    sync(&mut a, ia, &mut b, ib);
    assert!(!has_tombstone(&a, &e1));
    round_trip(&a);
}

#[test]
fn merge_sync_with_own_install_id_is_rejected() {
    let me = install(1);
    let mut body = empty_body();
    titled(&mut body, me, entry_id(1), "Example");
    let before = body.clone();
    assert_eq!(
        body.merge_sync(&before, me, me),
        Err(CrdtError::InstallCloned)
    );
    assert_eq!(body, before);
}

const K1: KeyId = KeyId::from_bytes([0x91; 16]);
const K0: KeyId = KeyId::from_bytes([0x90; 16]);

#[test]
fn legacy_key_retires_after_every_device_saw_the_rotation_and_stays_retired() {
    let (ia, ib, ic) = (install(1), install(2), install(3));
    let mut a = empty_body();
    titled(&mut a, ia, entry_id(1), "Example");
    let (mut b, mut c) = (empty_body(), empty_body());
    sync(&mut a, ia, &mut b, ib);
    sync(&mut a, ia, &mut c, ic);
    let synced_clock = a.clock().clone();

    a.record_rotation(K1, Epoch::FIRST, sealed(1), ia).unwrap();
    let key = a.legacy_keys().get(&K1).unwrap().clone();
    // 교체도 clock에 남으므로, 교체 직전에 확인한 기기는 교체 뒤 상태를 본 것이 아닙니다.
    assert!(key.rotation_clock.dominates(&synced_clock));
    assert_ne!(&key.rotation_clock, &synced_clock);
    assert_eq!(
        a.record_rotation(K1, Epoch::FIRST, sealed(2), ia),
        Err(CrdtError::LegacyKeyConflict)
    );

    // b, c가 보낸 상태는 교체 전이므로 첫 동기화로는 지워지지 않습니다.
    sync(&mut a, ia, &mut b, ib);
    sync(&mut a, ia, &mut c, ic);
    assert!(
        a.legacy_keys().contains_key(&K1),
        "b, c가 보낸 상태는 교체 전"
    );
    sync(&mut a, ia, &mut b, ib);
    assert!(
        a.legacy_keys().contains_key(&K1),
        "c가 아직 교체 뒤 상태를 보내지 않음"
    );
    let with_key = a.clone();
    sync(&mut a, ia, &mut c, ic);
    assert!(
        a.legacy_keys().is_empty(),
        "모든 기기가 교체 뒤 상태를 확인"
    );
    round_trip(&a);

    // 유예 중이던 사본을 합쳐도 옛 키는 돌아오지 않습니다.
    a.merge(&with_key).unwrap();
    assert!(a.legacy_keys().is_empty());
    b.merge(&a).unwrap();
    assert!(b.legacy_keys().is_empty());
}

#[test]
fn legacy_key_conflicts_are_rejected_and_reinsertion_keeps_rotation_clock() {
    let me = install(1);
    let mut a = empty_body();
    titled(&mut a, me, entry_id(1), "Example");
    // 같은 키 ID에 다른 봉인 값(같은 rotation_clock): 병합하지 않고 상태는 그대로입니다.
    let mut tampered = a.clone();
    a.record_rotation(K1, Epoch::FIRST, sealed(1), me).unwrap();
    tampered
        .record_rotation(K1, Epoch::FIRST, sealed(9), me)
        .unwrap();
    let before = a.clone();
    assert_eq!(a.merge(&tampered), Err(CrdtError::LegacyKeyConflict));
    assert_eq!(a, before);

    // 키 교체 순회는 옛 키를 꺼내고, 다시 넣을 때 rotation_clock을 그대로 둡니다.
    let mut moved = a.clone();
    let taken = moved.rekey(&mut common::FakeRekeyer).unwrap();
    assert!(moved.legacy_keys().is_empty());
    let key = taken.get(&K1).unwrap().clone();
    moved.insert_legacy_key(K1, key.clone()).unwrap();
    assert_eq!(moved.legacy_keys().get(&K1), Some(&key));
    assert_eq!(
        moved.insert_legacy_key(K1, key.clone()),
        Err(CrdtError::LegacyKeyConflict)
    );
    // rotation_clock이 이 본문의 clock 밖이면 거부합니다.
    let mut ahead = moved.clone();
    titled(&mut ahead, me, entry_id(2), "Other");
    let future = LegacyKey {
        rotation_clock: ahead.clock().clone(),
        ..key
    };
    assert_eq!(
        moved.insert_legacy_key(K0, future),
        Err(CrdtError::InvalidValue)
    );
}

#[test]
fn legacy_keys_are_limited() {
    let me = install(1);
    let mut body = empty_body();
    for i in 0..4u8 {
        body.record_rotation(KeyId::from_bytes([i; 16]), Epoch::FIRST, sealed(i), me)
            .unwrap();
    }
    let before = body.clone();
    assert_eq!(
        body.record_rotation(KeyId::from_bytes([9; 16]), Epoch::FIRST, sealed(9), me),
        Err(CrdtError::LimitExceeded(Limit::LegacyKeys))
    );
    assert_eq!(body, before);
}

/// 지운 도트 `n`개만 담은 본문(항목마다 지운 존재 도트 하나).
fn removed_body(n: usize, me: InstallId) -> String {
    let entries = (0..n)
        .map(|i| {
            format!(
                r#""{:032x}":{{"removed":{{"kind":[["{}",{}]]}}}}"#,
                0xe000_0000_0000_0000_0000_0000_0000_0000u128 + i as u128,
                me.to_hex(),
                i + 1
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"{{"min_app_version":"1.0.0","clock":{{"{}":{}}},"entries":{{{entries}}}}}"#,
        me.to_hex(),
        n + 10
    )
}

#[test]
fn removed_dots_are_limited() {
    // 항목 기록 상한(40,000)보다 지운 도트 상한이 크므로, 지운 칸 도트를 여러 개 담은 항목으로
    // 채웁니다.
    let me = install(1);
    let per_entry = MAX_REMOVED / 20_000;
    let body = |extra: usize| {
        let mut counter = 0u64;
        let entries = (0..20_000)
            .map(|i| {
                let k = per_entry + usize::from(i < extra);
                let dots = (0..k)
                    .map(|_| {
                        counter += 1;
                        format!(r#"["{}",{counter}]"#, me.to_hex())
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                format!(
                    r#""{:032x}":{{"removed":{{"fields":{{"title":[{dots}]}}}}}}"#,
                    0xe000_0000_0000_0000_0000_0000_0000_0000u128 + i as u128
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        format!(
            r#"{{"min_app_version":"1.0.0","clock":{{"{}":{}}},"entries":{{{entries}}}}}"#,
            me.to_hex(),
            MAX_REMOVED + 100
        )
    };
    let mut full = VaultBody::from_json(body(0).as_bytes()).unwrap();
    assert_eq!(removed_dots(&full), MAX_REMOVED);
    assert_eq!(
        VaultBody::from_json(body(1).as_bytes()),
        Err(CrdtError::LimitExceeded(Limit::Removed))
    );
    // 상한에서는 지우기가 거부되고 상태는 그대로입니다.
    let other = install(2);
    let e = entry_id(1);
    full.create_entry(e, EntryKind::Login, other, NOW, &FakeHasher)
        .unwrap();
    let before = full.clone();
    assert_eq!(
        full.delete_entry(e, other, &FakeHasher),
        Err(CrdtError::LimitExceeded(Limit::Removed))
    );
    assert_eq!(full, before);
    // 병합 결과가 넘어도 거부합니다.
    let more = VaultBody::from_json(removed_body(1, install(3)).as_bytes()).unwrap();
    assert_eq!(
        full.merge(&more),
        Err(CrdtError::LimitExceeded(Limit::Removed))
    );
    assert_eq!(full, before);
    // 동기화로 정리하면 다시 지울 수 있습니다.
    full.merge_sync(&empty_body(), me, install(5)).unwrap();
    assert_eq!(removed_dots(&full), 0);
    full.delete_entry(e, other, &FakeHasher).unwrap();
}

#[test]
fn merge_that_would_exceed_body_size_is_rejected() {
    // 봉인 값 1MiB짜리 칸을 가진 항목들. 두 상태는 각각 저장할 수 있지만 합치면 47MiB를 넘습니다.
    let big = |me: InstallId, first: u8| {
        let mut body = empty_body();
        for n in first..first + 20 {
            let e = entry_id(n);
            body.create_entry(e, EntryKind::Note, me, NOW, &FakeHasher)
                .unwrap();
            let dot = body.next_dot(me).unwrap();
            let sealed = Sealed::from_parts([n; 24], vec![n; 1024 * 1024]).unwrap();
            let hash = passvault_types::ContentHash::from_bytes([n; 32]);
            body.set_sealed(e, &paths::notes(), dot, hash, sealed, NOW, &FakeHasher)
                .unwrap();
        }
        body
    };
    let mut a = big(install(1), 0);
    let b = big(install(2), 100);
    assert!(a.to_json().is_ok() && b.to_json().is_ok());
    let before = a.clone();
    assert_eq!(
        a.merge(&b),
        Err(CrdtError::LimitExceeded(Limit::BodyPlaintext))
    );
    assert_eq!(a, before);
}
