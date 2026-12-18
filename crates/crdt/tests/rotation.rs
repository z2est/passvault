//! 볼트 키 교체: 해시를 다시 계산하는 순회와 `rotation_clock` 판단.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 코드"
)]

mod common;

use common::{
    FakeHasher, FakeRekeyer, NOW, empty_body, entry_id, fake_open, fake_seal, install,
    rekeyed_hash, sealed, secret_value, set_secret, set_text, sync,
};
use passvault_crdt::{CrdtError, EntryKind, OldGeneration, VaultBody, paths};
use passvault_types::{ContentHash, Epoch, InstallId, KeyId, Location, PublicValue, RekeyError};

const K1: KeyId = KeyId::from_bytes([0x90; 16]);

/// 모든 종류의 레코드(공개·비밀 칸, 존재, 태그, 지운 도트, 삭제 기록)를 가진 상태.
fn rich(me: InstallId) -> VaultBody {
    let mut body = empty_body();
    let (e1, e2, e3) = (entry_id(1), entry_id(2), entry_id(3));
    body.create_entry(e1, EntryKind::Login, me, NOW, &FakeHasher)
        .unwrap();
    set_text(&mut body, me, e1, &paths::title(), "Example");
    set_secret(&mut body, me, e1, &paths::password(), "test-secret-0001");
    body.add_tag(e1, "work", me, NOW, &FakeHasher).unwrap();
    body.create_entry(e2, EntryKind::Env, me, NOW, &FakeHasher)
        .unwrap();
    set_secret(
        &mut body,
        me,
        e2,
        &paths::env("API_KEY").unwrap(),
        "test-secret-0002",
    );
    set_secret(
        &mut body,
        me,
        e2,
        &paths::env("OLD_KEY").unwrap(),
        "test-secret-0003",
    );
    body.remove_field(e2, &paths::env("OLD_KEY").unwrap(), me)
        .unwrap();
    body.create_entry(e3, EntryKind::Note, me, NOW, &FakeHasher)
        .unwrap();
    body.delete_entry(e3, me, &FakeHasher).unwrap();
    body
}

#[test]
fn rekey_recomputes_every_hash_and_keeps_dots() {
    let me = install(1);
    let mut body = rich(me);
    body.record_rotation(KeyId::from_bytes([0x70; 16]), Epoch::FIRST, sealed(7), me)
        .unwrap();
    let before = body.clone();
    let legacy = body.rekey(&mut FakeRekeyer).unwrap();
    assert_eq!(legacy.len(), 1);
    assert!(body.legacy_keys().is_empty());
    assert_eq!(body.clock(), before.clock());

    let mut checked = 0;
    for ((id, new), (_, old)) in body.all_entries().zip(before.all_entries()) {
        let loc = Location::Entry(*id);
        for ((d, v), (d0, _)) in new
            .kind_register()
            .values()
            .zip(old.kind_register().values())
        {
            assert_eq!(d, d0);
            let kind = PublicValue::Kind(v.value.kind.as_str());
            assert_eq!(v.hash, rekeyed_hash(&loc, kind.to_canon()));
            checked += 1;
        }
        for ((path, r), (_, r0)) in new.all_fields().zip(old.all_fields()) {
            let loc = Location::Field {
                entry: *id,
                path: path.clone(),
            };
            assert_eq!(
                r.removed().collect::<Vec<_>>(),
                r0.removed().collect::<Vec<_>>()
            );
            for ((d, v), (d0, v0)) in r.values().zip(r0.values()) {
                assert_eq!(d, d0);
                match (v.value.as_text(), v.value.as_sealed(), v0.value.as_sealed()) {
                    (Some(t), _, _) => {
                        assert_eq!(v.hash, rekeyed_hash(&loc, PublicValue::Text(t).to_canon()));
                    }
                    (None, Some(s), Some(s0)) => {
                        let flipped: Vec<u8> = s0.ciphertext().iter().map(|b| !b).collect();
                        assert_eq!(s.ciphertext(), flipped);
                        let value = secret_value(fake_open(s0));
                        assert_eq!(v.hash, rekeyed_hash(&loc, value));
                    }
                    _ => panic!("값 종류가 바뀜"),
                }
                checked += 1;
            }
        }
        for ((tag, dots), (_, dots0)) in new.tag_dots().zip(old.tag_dots()) {
            assert_eq!(
                dots.keys().collect::<Vec<_>>(),
                dots0.keys().collect::<Vec<_>>()
            );
            for v in dots.values() {
                let want = rekeyed_hash(&Location::Tag(*id), PublicValue::Tag(tag).to_canon());
                assert_eq!(v.hash, want);
                checked += 1;
            }
        }
    }
    for ((id, r), (_, r0)) in body.tombstones().zip(before.tombstones()) {
        for ((d, v), (d0, _)) in r.values().zip(r0.values()) {
            assert_eq!(d, d0);
            let want = rekeyed_hash(&Location::Tombstone(*id), PublicValue::Tombstone.to_canon());
            assert_eq!(v.hash, want);
            checked += 1;
        }
    }
    // 존재 2(지운 항목 제외), 칸 3(지운 변수 제외), 태그 1, 삭제 기록 1.
    assert_eq!(checked, 7);
    common::round_trip(&body);
}

#[test]
fn rekey_failure_leaves_state_unchanged() {
    let me = install(1);
    let mut body = rich(me);
    let e = entry_id(1);
    // 내용 해시가 봉인 평문과 맞지 않는 값(열 때 확인에 실패).
    let dot = body.next_dot(me).unwrap();
    let (sealed, _) = fake_seal(&e, &paths::notes(), dot, "test-secret-0004");
    body.set_sealed(
        e,
        &paths::notes(),
        dot,
        ContentHash::from_bytes([0; 32]),
        sealed,
        NOW,
        &FakeHasher,
    )
    .unwrap();
    let before = body.clone();
    assert_eq!(
        body.rekey(&mut FakeRekeyer),
        Err(CrdtError::Rekey(RekeyError::SealAuth))
    );
    assert_eq!(body, before);
}

/// 기기 R과 D가 동기화한 뒤 R이 키를 교체합니다. D는 옛 키 세대로 남습니다.
fn rotated() -> (VaultBody, VaultBody, InstallId, InstallId) {
    let (ir, id) = (install(1), install(2));
    let mut r = rich(ir);
    let mut d = empty_body();
    sync(&mut r, ir, &mut d, id);
    // 교체: 모든 해시를 새 키 세대로, 방금 교체한 키를 legacy_keys에.
    r.rekey(&mut FakeRekeyer).unwrap();
    r.record_rotation(K1, Epoch::FIRST, sealed(1), ir).unwrap();
    (r, d, ir, id)
}

#[test]
fn old_generation_within_rotation_clock_merges_without_confirmation() {
    let (mut r, d, ir, id) = rotated();
    // D는 교체 뒤에 아무것도 쓰지 않았습니다.
    assert_eq!(
        r.check_old_generation(&K1, &d),
        Ok(OldGeneration::AutoMerge)
    );
    // 새 키 세대로 바꾸면 R의 상태와 같은 해시가 되어 병합됩니다(바뀐 것 없음).
    let mut converted = d.clone();
    converted.rekey(&mut FakeRekeyer).unwrap();
    let before = r.clone();
    r.merge_sync(&converted, ir, id).unwrap();
    assert_eq!(r.entries().count(), before.entries().count());
}

#[test]
fn old_generation_with_later_writes_needs_confirmation() {
    // D가 교체 뒤 오프라인으로 쓴 도트(rotation_clock 밖).
    let (r, mut d, _, id) = rotated();
    set_text(&mut d, id, entry_id(1), &paths::url(), "example.com");
    assert_eq!(
        r.check_old_generation(&K1, &d),
        Ok(OldGeneration::NeedsConfirmation)
    );

    // 지우기만 한 연산도 clock을 올리므로 확인으로 보냅니다.
    let (r, mut d, _, id) = rotated();
    d.remove_tag(entry_id(1), "work", id).unwrap();
    assert_eq!(
        r.check_old_generation(&K1, &d),
        Ok(OldGeneration::NeedsConfirmation)
    );

    // 교체 전에 R이 보지 못한 다른 기기의 쓰기도 rotation_clock 밖입니다.
    let (r, mut d, _, _) = rotated();
    set_text(
        &mut d,
        install(3),
        entry_id(1),
        &paths::url(),
        "example.org",
    );
    assert_eq!(
        r.check_old_generation(&K1, &d),
        Ok(OldGeneration::NeedsConfirmation)
    );
}

#[test]
fn old_generation_without_legacy_key_is_unknown() {
    let (mut r, d, ir, id) = rotated();
    let other = KeyId::from_bytes([0x80; 16]);
    assert_eq!(
        r.check_old_generation(&other, &d),
        Err(CrdtError::UnknownKey)
    );
    // 유예가 끝나면(모든 참여 기기가 교체 뒤 상태를 확인) 옛 키가 없어 받을 수 없습니다.
    // 확인은 기기가 보낸 상태의 clock이므로, D가 교체 뒤 상태를 받고(첫 동기화) 그 상태를
    // 보낸(둘째 동기화) 뒤에야 유예가 끝납니다.
    let mut new_d = d.clone();
    new_d.rekey(&mut FakeRekeyer).unwrap();
    sync(&mut r, ir, &mut new_d, id);
    assert!(r.legacy_keys().contains_key(&K1), "D가 보낸 상태는 교체 전");
    sync(&mut r, ir, &mut new_d, id);
    assert!(r.legacy_keys().is_empty());
    assert_eq!(r.check_old_generation(&K1, &d), Err(CrdtError::UnknownKey));
}
