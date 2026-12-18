//! 혼자 쓰는 볼트의 정리(`collect_solo`).
//!
//! - 참여 기기가 이 설치 하나뿐이면(`acks`, `clock`, `device_settings`의 설치가 모두 이 설치) 저장해 둔
//!   상태의 `clock`까지 확인한 것으로 보고 지운 도트와 삭제 기록을 정리합니다. 다른 설치의 흔적이
//!   하나라도 있거나 키 교체 유예 중이면 정리하지 않습니다.
//! - 정리는 현재 값을 바꾸지 않고, 정리 전 사본(기준선 이전 사본)과의 병합은 `BeforeBaseline`입니다.
//! - 옛 키 버리기(`retire_legacy_solo`): 블롭을 모두 옮긴 뒤 지난 저장의 `clock`이 덮는
//!   옛 키를 정리 기준선으로 버리고 정리를 다시 시작합니다. 버린 옛 키는 병합으로 돌아오지 않고, 네 번
//!   교체한 뒤에도 다섯 번째 교체가 막히지 않습니다.
//! - 무작위 시나리오: 정리(옛 키 버리기 포함)한 볼트와 정리하지 않은 쌍둥이 볼트가 같은 현재 값을 갖고,
//!   다른 기기와의 첫 동기화(4단계, 옛 키 세대 사본은 옛 키로 바꾼 뒤)에서도 같은 결과가 되거나(사본이
//!   기준선을 덮음) 양쪽 모두 거부됩니다(덮지 않음, 옛 키를 버림). 그래서 정리가 잘못된 삭제나
//!   되살아남을 만들지 않고, 버린 옛 키가 돌아오지 않습니다.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 코드"
)]

mod common;

use std::collections::BTreeSet;

use common::{
    FakeHasher, FakeRekeyer, NOW, empty_body, entry_id, install, record, removed_dots, round_trip,
    sealed, sync, titled,
};
use passvault_crdt::{
    CrdtError, Dot, EntryKind, MAX_LEGACY_KEYS, OldGeneration, VaultBody, VersionVector, paths,
};
use passvault_types::{EntryId, Epoch, FieldPath, InstallId, KeyId};
use proptest::prelude::*;
use proptest::test_runner::FileFailurePersistence;

/// 무작위 시나리오 수. 보고에 적습니다.
const CASES: u32 = 2000;

/// 정리 대상인 기록(지운 도트, 삭제 기록의 도트)의 수.
fn gc_records(body: &VaultBody) -> usize {
    removed_dots(body)
        + body
            .tombstones()
            .map(|(_, r)| r.value_count())
            .sum::<usize>()
}

/// 삭제 기록을 뺀 현재 값(항목, 자리, 도트). 한 계보 안에서 도트가 값을 정합니다.
fn live(body: &VaultBody) -> BTreeSet<(EntryId, String, Dot)> {
    let mut out = BTreeSet::new();
    for (id, e) in body.entries() {
        out.extend(
            e.kind_register()
                .values()
                .map(|(d, _)| (*id, "kind".to_owned(), *d)),
        );
        for (path, register) in e.fields() {
            let site = path.parts().join("/");
            out.extend(register.values().map(|(d, _)| (*id, site.clone(), *d)));
        }
        for (tag, dots) in e.tag_dots() {
            out.extend(dots.keys().map(|d| (*id, format!("tag:{tag}"), *d)));
        }
    }
    out
}

/// 항목 둘(하나는 태그)을 만든 상태(지난 저장)와, 거기서 하나를 지우고 태그를 지운 상태.
fn deleted_once(me: InstallId) -> (VaultBody, VaultBody) {
    let mut saved = empty_body();
    titled(&mut saved, me, entry_id(1), "Old account");
    titled(&mut saved, me, entry_id(2), "Example");
    saved
        .add_tag(entry_id(2), "work", me, NOW, &FakeHasher)
        .unwrap();
    let mut body = saved.clone();
    body.delete_entry(entry_id(1), me, &FakeHasher).unwrap();
    body.remove_tag(entry_id(2), "work", me).unwrap();
    (saved, body)
}

/// 저장 두 번(지운 뒤 한 번, 새 항목을 쓰고 한 번)으로 모두 정리한 상태.
fn collected_twice(me: InstallId) -> (VaultBody, VaultBody) {
    let (saved, mut body) = deleted_once(me);
    assert_eq!(body.collect_solo(me, saved.clock()), Ok(true));
    let after_delete = body.clone();
    titled(&mut body, me, entry_id(3), "New");
    assert_eq!(body.collect_solo(me, after_delete.clock()), Ok(true));
    (after_delete, body)
}

#[test]
fn solo_vault_collects_one_save_behind() {
    let me = install(1);
    let (saved, mut body) = deleted_once(me);
    let records = gc_records(&body);
    assert!(records > 0);
    let before = body.clone();

    // 첫 정리: 지난 저장의 clock이 덮는 것(지운 값의 도트)만 정리하고, 이번에 쓴 삭제 기록은 남깁니다.
    assert_eq!(body.collect_solo(me, saved.clock()), Ok(true));
    assert_eq!(live(&body), live(&before));
    assert_eq!(body.acks().len(), 1);
    assert_eq!(&body.acks()[&me], saved.clock());
    assert!(!body.gc_baseline().is_empty());
    assert!(saved.clock().dominates(body.gc_baseline()));
    assert_eq!(body.tombstones().count(), 1);
    assert!(gc_records(&body) < records);
    round_trip(&body);

    // 다음 저장: 지난 저장의 clock이 삭제 기록을 덮어 모두 정리됩니다.
    let (_, body) = collected_twice(me);
    assert_eq!(gc_records(&body), 0);
    assert_eq!(body.tombstones().count(), 0);
    assert!(body.entry(&entry_id(1)).is_none());
    assert_eq!(body.all_entries().count(), 2);
    round_trip(&body);

    // 정리할 것이 없으면 확인 벡터도 바꾸지 않습니다.
    let mut quiet = body.clone();
    assert_eq!(quiet.collect_solo(me, body.clock()), Ok(false));
    assert_eq!(quiet, body);
}

#[test]
fn nothing_saved_yet_or_nothing_removed_keeps_the_body() {
    let me = install(1);
    let (_, mut body) = deleted_once(me);
    let before = body.clone();
    // 처음 저장(디스크에 없던 볼트): 지난 저장이 없어 확인한 것이 없습니다.
    assert_eq!(body.collect_solo(me, &VersionVector::new()), Ok(false));
    assert_eq!(body, before);

    let mut fresh = empty_body();
    titled(&mut fresh, me, entry_id(1), "Example");
    let before = fresh.clone();
    assert_eq!(fresh.collect_solo(me, before.clock()), Ok(false));
    assert_eq!(fresh, before);
    assert!(fresh.acks().is_empty());
}

#[test]
fn saved_clock_must_be_inside_the_body() {
    let me = install(1);
    let (_, mut body) = deleted_once(me);
    let mut ahead = body.clone();
    titled(&mut ahead, me, entry_id(9), "Not seen");
    let before = body.clone();
    assert_eq!(
        body.collect_solo(me, ahead.clock()),
        Err(CrdtError::InvalidValue)
    );
    assert_eq!(body, before);
}

#[test]
fn any_trace_of_another_install_stops_solo_collection() {
    let (me, other) = (install(1), install(2));
    let (saved, base) = deleted_once(me);
    let unchanged = |mut body: VaultBody, saved: &VersionVector| {
        let before = body.clone();
        assert_eq!(body.collect_solo(me, saved), Ok(false));
        assert_eq!(body, before);
    };

    // device_settings에 다른 설치의 기록(이 볼트를 열어 저장한 다른 기기).
    let mut with_settings = base.clone();
    with_settings.record_settings(other, record(1, 1)).unwrap();
    unchanged(with_settings, saved.clock());

    // clock에 다른 설치(그 기기가 쓴 것을 파일로 받음).
    let mut theirs = saved.clone();
    titled(&mut theirs, other, entry_id(7), "From another device");
    let mut with_clock = base.clone();
    with_clock.merge(&theirs).unwrap();
    unchanged(with_clock, saved.clock());

    // acks에 다른 기기(동기화한 적 있음). 그 뒤의 정리는 동기화 병합이 합니다.
    let (mut a, mut b) = (base.clone(), base.clone());
    sync(&mut a, me, &mut b, other);
    a.delete_entry(entry_id(2), me, &FakeHasher).unwrap();
    let clock = a.clock().clone();
    unchanged(a, &clock);

    // 이 설치 자신의 기록은 혼자 쓰는 것을 막지 않습니다.
    let mut own = base.clone();
    own.record_settings(me, record(1, 1)).unwrap();
    assert_eq!(own.collect_solo(me, saved.clock()), Ok(true));
}

#[test]
fn legacy_key_grace_period_stops_solo_collection() {
    let me = install(1);
    let (saved, mut body) = deleted_once(me);
    body.record_rotation(KeyId::from_bytes([0xc0; 16]), Epoch::FIRST, sealed(3), me)
        .unwrap();
    let before = body.clone();
    // 정리하면 확인 벡터가 곧 rotation_clock을 덮어, 블롭을 옮기기 전에 옛 키를 버리게 됩니다.
    assert_eq!(body.collect_solo(me, saved.clock()), Ok(false));
    assert_eq!(body, before);
    assert_eq!(body.legacy_keys().len(), 1);
}

// ---- 옛 키 버리기 ----

/// `generation`번째 키 세대의 키 ID. 바이트 순서가 세대 순서입니다.
fn kid(generation: u8) -> KeyId {
    KeyId::from_bytes([0x10 + generation; 16])
}

/// 자기 키 교체: `rekey` → 꺼낸 옛 키를 다시 넣음 → 물러난 키 기록.
/// `generation`은 물러나는 키 세대입니다. `make_room`이면 옛 키가 4개일 때 가장 옛 키를 버려 자리를 만듭니다
/// (정리하지 않는 쌍둥이만 씀).
fn rotate(
    body: &mut VaultBody,
    me: InstallId,
    generation: u8,
    make_room: bool,
) -> Result<(), CrdtError> {
    let mut carried = body.rekey(&mut FakeRekeyer)?;
    while make_room && carried.len() >= MAX_LEGACY_KEYS {
        carried.pop_first();
    }
    for (key_id, key) in carried {
        body.insert_legacy_key(key_id, key)?;
    }
    body.record_rotation(kid(generation), Epoch::FIRST, sealed(generation), me)
}

/// 옛 키 세대 상태를 지금 키 세대로 바꿉니다. 들고 온 옛 키는 버립니다.
fn converted(old: &VaultBody) -> VaultBody {
    let mut out = old.clone();
    out.rekey(&mut FakeRekeyer).unwrap();
    out
}

/// 지운 뒤 한 번 저장하고 키를 교체해 교체를 담은 파일까지 저장한 상태: (교체 전 마지막 저장, 교체를 담은
/// 저장, 지금 본문). 지금 본문은 교체를 담은 저장 뒤 새 항목을 하나 더 썼습니다.
fn rotated(me: InstallId) -> (VaultBody, VaultBody, VaultBody) {
    let (saved, mut body) = deleted_once(me);
    assert_eq!(body.collect_solo(me, saved.clock()), Ok(true));
    let before_rotation = body.clone();
    rotate(&mut body, me, 0, false).unwrap();
    // 교체 직후 저장: 옛 키가 있으므로 collect_solo는 정리하지 않습니다.
    assert_eq!(body.collect_solo(me, before_rotation.clock()), Ok(false));
    let rotated_save = body.clone();
    titled(&mut body, me, entry_id(3), "After rotation");
    (before_rotation, rotated_save, body)
}

#[test]
fn retire_drops_legacy_keys_one_save_behind_and_collection_resumes() {
    let me = install(1);
    let (before_rotation, rotated_save, mut body) = rotated(me);
    let key = rotated_save.legacy_keys()[&kid(0)].clone();
    assert_eq!(body.tombstones().count(), 1);

    // 교체를 담은 저장이 아직 디스크의 지난 파일이 아니면(지난 저장의 clock이 rotation_clock을 덮지 않음)
    // 옛 키를 버리지 않습니다. 그 clock이 덮는 삭제 기록은 정리합니다.
    let mut early = body.clone();
    assert_eq!(
        early.retire_legacy_solo(me, before_rotation.clock()),
        Ok(true)
    );
    assert!(early.legacy_keys().contains_key(&kid(0)));
    assert_eq!(early.tombstones().count(), 0);
    assert!(!early.gc_baseline().dominates(&key.rotation_clock));

    // 교체를 담은 저장 다음 저장: 옛 키를 버리고 기준선이 rotation_clock을 덮습니다.
    let before = body.clone();
    assert_eq!(body.retire_legacy_solo(me, rotated_save.clock()), Ok(true));
    assert!(body.legacy_keys().is_empty());
    assert!(body.gc_baseline().dominates(&key.rotation_clock));
    assert!(rotated_save.clock().dominates(body.gc_baseline()));
    assert_eq!(&body.acks()[&me], rotated_save.clock());
    assert_eq!(live(&body), live(&before));
    assert_eq!(gc_records(&body), 0);
    round_trip(&body);
    // 옛 키를 버린 뒤에는 옛 키 세대 상태를 바꾸지 않습니다(유예 종료와 같음).
    assert_eq!(
        body.check_old_generation(&kid(0), &before_rotation),
        Err(CrdtError::UnknownKey)
    );

    // 정리 재개: 옛 키가 없으므로 collect_solo가 다시 정리합니다. 교체 전에 쓴 값은 기준선 안이라 지우면
    // 지운 도트를 남기지 않고, 삭제 기록은 그 삭제를 담은 저장 다음 저장에서 정리됩니다.
    let saved = body.clone();
    body.delete_entry(entry_id(2), me, &FakeHasher).unwrap();
    assert_eq!(removed_dots(&body), 0);
    assert_eq!(body.tombstones().count(), 1);
    assert_eq!(body.collect_solo(me, saved.clock()), Ok(false));
    let deleted = body.clone();
    assert_eq!(body.collect_solo(me, deleted.clock()), Ok(true));
    assert_eq!(gc_records(&body), 0);
    round_trip(&body);
}

#[test]
fn retired_key_does_not_come_back_by_merge() {
    let me = install(1);
    let (_, rotated_save, mut body) = rotated(me);
    body.retire_legacy_solo(me, rotated_save.clock()).unwrap();
    let retired = body.clone();

    // 교체를 담은 저장(다음 저장 뒤의 .bak)은 기준선을 덮어 병합되고, 들고 온 옛 키는 4번이 버립니다.
    assert!(rotated_save.clock().dominates(retired.gc_baseline()));
    assert!(!rotated_save.legacy_keys().is_empty());
    body.merge(&rotated_save).unwrap();
    assert_eq!(body, retired);
    // 반대 방향(그 사본을 가진 쪽이 버린 본문을 받음)도 같습니다.
    let mut other = rotated_save.clone();
    other.merge(&retired).unwrap();
    assert!(other.legacy_keys().is_empty());
    assert_eq!(live(&other), live(&retired));

    // 버린 옛 키가 남은 본문은 해석이 거부합니다(쓰는 쪽은 언제나 정리한 상태를 씀).
    let json = |body: &VaultBody| -> serde_json::Value {
        serde_json::from_slice(&body.to_json().unwrap()).unwrap()
    };
    let mut forged = json(&retired);
    forged["legacy_keys"] = json(&rotated_save)["legacy_keys"].clone();
    assert_eq!(
        VaultBody::from_json(&serde_json::to_vec(&forged).unwrap()),
        Err(CrdtError::Malformed("body.gc_baseline"))
    );

    // 다시 넣기(insert_legacy_key)도 기준선이 덮는 옛 키는 넣지 않습니다.
    let mut again = retired.clone();
    again
        .insert_legacy_key(kid(0), rotated_save.legacy_keys()[&kid(0)].clone())
        .unwrap();
    assert_eq!(again, retired);
}

#[test]
fn retire_without_legacy_keys_is_collect_solo_and_needs_a_solo_vault() {
    let (me, other) = (install(1), install(2));
    let (saved, base) = deleted_once(me);
    let (mut a, mut b) = (base.clone(), base.clone());
    assert_eq!(a.collect_solo(me, saved.clock()), Ok(true));
    assert_eq!(b.retire_legacy_solo(me, saved.clock()), Ok(true));
    assert_eq!(a, b);

    // 다른 설치의 흔적이 있으면 옛 키를 버리지 않습니다(그 뒤의 정리는 동기화 병합이 함).
    let (_, rotated_save, body) = rotated(me);
    let mut with_settings = body.clone();
    with_settings.record_settings(other, record(1, 1)).unwrap();
    let before = with_settings.clone();
    assert_eq!(
        with_settings.retire_legacy_solo(me, rotated_save.clock()),
        Ok(false)
    );
    assert_eq!(with_settings, before);

    // saved가 본문 clock 밖이면 InvalidValue이고 상태는 그대로입니다.
    let mut ahead = body.clone();
    titled(&mut ahead, me, entry_id(9), "Not seen");
    let mut probe = body.clone();
    assert_eq!(
        probe.retire_legacy_solo(me, ahead.clock()),
        Err(CrdtError::InvalidValue)
    );
    assert_eq!(probe, body);
}

#[test]
fn fifth_rotation_is_not_blocked_after_retiring() {
    let me = install(1);
    let mut body = empty_body();
    titled(&mut body, me, entry_id(1), "Example");
    let mut saved = body.clone();
    for generation in 0..4 {
        rotate(&mut body, me, generation, false).unwrap();
        assert_eq!(body.collect_solo(me, saved.clock()), Ok(false));
        saved = body.clone();
    }
    assert_eq!(body.legacy_keys().len(), MAX_LEGACY_KEYS);
    let before = body.clone();
    assert_eq!(
        rotate(&mut body, me, 4, false),
        Err(CrdtError::LimitExceeded(passvault_crdt::Limit::LegacyKeys))
    );
    // 실패한 교체는 옛 키를 꺼낸 채로 남기지 않습니다(호출한 쪽은 교체 전 본문으로 돌아감).
    body = before;

    // 네 키의 rotation_clock을 모두 지난 저장이 덮으므로 한 번에 버리고, 다섯 번째 교체가 됩니다.
    assert_eq!(body.retire_legacy_solo(me, saved.clock()), Ok(true));
    assert!(body.legacy_keys().is_empty());
    round_trip(&body);
    rotate(&mut body, me, 4, false).unwrap();
    assert_eq!(body.legacy_keys().len(), 1);
    // 방금 한 교체의 옛 키는 그 교체를 담은 저장 전까지 버리지 않습니다.
    let saved = body.clone();
    assert_eq!(body.retire_legacy_solo(me, saved.clock()), Ok(true));
    assert!(body.legacy_keys().is_empty());
}

#[test]
fn old_generation_copy_still_converts_before_retiring() {
    let (a_id, b_id) = (install(1), install(2));
    let (before_rotation, rotated_save, a) = rotated(a_id);
    // 교체 전 사본을 가진 기기의 오프라인 수정: 옛 키가 남아 있으면 확인을 거쳐 병합합니다.
    let mut b = before_rotation.clone();
    titled(&mut b, b_id, entry_id(5), "Offline edit");
    assert_eq!(
        a.check_old_generation(&kid(0), &b),
        Ok(OldGeneration::NeedsConfirmation)
    );
    let (mut a1, mut b1) = (a.clone(), converted(&b));
    sync(&mut a1, a_id, &mut b1, b_id);
    assert!(a1.entry(&entry_id(5)).is_some());

    // 버린 뒤에는 UnknownKey이고, 기준선도 그 사본을 덮지 않아 바꿔도 병합되지 않습니다.
    let mut a2 = a.clone();
    a2.retire_legacy_solo(a_id, rotated_save.clock()).unwrap();
    assert_eq!(
        a2.check_old_generation(&kid(0), &b),
        Err(CrdtError::UnknownKey)
    );
    let before = a2.clone();
    assert_eq!(
        a2.merge_sync(&converted(&b), a_id, b_id),
        Err(CrdtError::BeforeBaseline)
    );
    assert_eq!(a2, before);
}

#[test]
fn copy_before_the_collection_is_rejected_and_later_copy_merges() {
    let me = install(1);
    let (backup, _) = deleted_once(me);
    let (after_delete, mut body) = collected_twice(me);
    assert_eq!(body.tombstones().count(), 0);

    // 지우기 전 백업: 기준선 이전 사본이라 병합하지 않고 상태는 그대로입니다("골라서 가져오기"로 안내).
    let before = body.clone();
    assert_eq!(body.merge(&backup), Err(CrdtError::BeforeBaseline));
    assert_eq!(body, before);
    assert!(body.entry(&entry_id(1)).is_none());

    // 직전 저장(.bak 자리)은 기준선을 덮어 받고, 정리한 기록은 돌아오지 않습니다.
    assert!(after_delete.clock().dominates(body.gc_baseline()));
    assert_eq!(after_delete.tombstones().count(), 1);
    body.merge(&after_delete).unwrap();
    assert_eq!(body, before);
}

#[test]
fn first_sync_after_solo_collection() {
    let (a_id, b_id) = (install(1), install(2));
    let (backup, _) = deleted_once(a_id);
    let (_, mut a) = collected_twice(a_id);

    // 정리 전에 볼트를 복사해 가 따로 고친 기기: 첫 동기화는 양쪽 모두 BeforeBaseline이고 아무것도
    // 바뀌지 않습니다(지운 항목이 되살아나지 않음).
    let mut early = backup.clone();
    titled(&mut early, b_id, entry_id(5), "Offline edit");
    let (a0, early0) = (a.clone(), early.clone());
    assert_eq!(
        a.merge_sync(&early0, a_id, b_id),
        Err(CrdtError::BeforeBaseline)
    );
    assert_eq!(
        early.merge_sync(&a0, b_id, a_id),
        Err(CrdtError::BeforeBaseline)
    );
    assert_eq!((&a, &early), (&a0, &early0));

    // 정리 뒤 볼트를 받은 기기: 동기화가 되고, 지운 항목은 돌아오지 않으며, 그 뒤 A는 혼자가 아닙니다.
    let mut b = a.clone();
    titled(&mut b, b_id, entry_id(4), "From B");
    sync(&mut a, a_id, &mut b, b_id);
    assert!(a.entry(&entry_id(1)).is_none());
    assert!(a.entry(&entry_id(4)).is_some());
    a.delete_entry(entry_id(3), a_id, &FakeHasher).unwrap();
    let before = a.clone();
    assert_eq!(a.collect_solo(a_id, before.clock()), Ok(false));
    assert_eq!(a, before);
}

// ---- 무작위 시나리오 ----

/// 기기 하나의 연산. 항목은 처음 만들 때만 새 ID를 씁니다(앱은 무작위 ID라 지운 ID를 다시 쓰지 않음).
#[derive(Debug, Clone)]
enum Op {
    Create,
    SetText(u8, u8, u8),
    RemoveField(u8, u8),
    AddTag(u8, u8),
    RemoveTag(u8, u8),
    Delete(u8),
    /// A만: 저장(`collect_solo`로 정리하고 사본을 남김).
    Save,
    /// A만: 블롭을 모두 옮긴 것을 확인한 저장(`retire_legacy_solo`로 정리하고 사본을 남김).
    Retire,
    /// A만: 키 교체와 교체를 담은 저장. 옛 키가 4개면 막힙니다(두 쌍둥이 모두 하지 않음).
    Rotate,
}

const PATHS: [fn() -> FieldPath; 3] = [paths::title, paths::username, paths::url];
const VALUES: [&str; 3] = ["alpha", "beta", "gamma"];
const TAGS: [&str; 2] = ["work", "home"];

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        2 => Just(Op::Create),
        4 => (any::<u8>(), 0..3u8, 0..3u8).prop_map(|(e, p, v)| Op::SetText(e, p, v)),
        2 => (any::<u8>(), 0..3u8).prop_map(|(e, p)| Op::RemoveField(e, p)),
        2 => (any::<u8>(), 0..2u8).prop_map(|(e, t)| Op::AddTag(e, t)),
        2 => (any::<u8>(), 0..2u8).prop_map(|(e, t)| Op::RemoveTag(e, t)),
        2 => any::<u8>().prop_map(Op::Delete),
        3 => Just(Op::Save),
        2 => Just(Op::Retire),
        2 => Just(Op::Rotate),
    ]
}

/// 한 기기의 두 쌍둥이 본문: 정리하는 것(`gc`)과 정리하지 않는 것(`plain`). 같은 연산을 함께 받습니다.
#[derive(Clone)]
struct Twins {
    me: InstallId,
    gc: VaultBody,
    plain: VaultBody,
    /// 만든 항목 ID(지운 것 포함). 새 ID는 `base + 순번`입니다.
    ids: Vec<EntryId>,
    base: u8,
    /// 지난 저장의 clock(정리하는 쪽).
    saved: VersionVector,
    /// 키 세대(교체한 횟수).
    generation: u8,
}

impl Twins {
    fn new(me: InstallId, base: u8) -> Self {
        Self {
            me,
            gc: empty_body(),
            plain: empty_body(),
            ids: Vec::new(),
            base,
            saved: VersionVector::new(),
            generation: 0,
        }
    }

    fn pick(&self, n: u8) -> Option<EntryId> {
        (!self.ids.is_empty()).then(|| self.ids[usize::from(n) % self.ids.len()])
    }

    /// 두 쌍둥이에 같은 연산을 하고 같은 결과(성공·실패)인지 봅니다.
    fn apply(&mut self, op: &Op) {
        let me = self.me;
        let run = |body: &mut VaultBody, id: Option<EntryId>| -> Result<(), CrdtError> {
            let Some(id) = id else { return Ok(()) };
            match op {
                Op::Create => body.create_entry(id, EntryKind::Login, me, NOW, &FakeHasher),
                Op::SetText(_, p, v) => {
                    let dot = body.next_dot(me)?;
                    body.set_text(
                        id,
                        &PATHS[usize::from(*p)](),
                        dot,
                        VALUES[usize::from(*v)],
                        NOW,
                        &FakeHasher,
                    )
                }
                Op::RemoveField(_, p) => body.remove_field(id, &PATHS[usize::from(*p)](), me),
                Op::AddTag(_, t) => body.add_tag(id, TAGS[usize::from(*t)], me, NOW, &FakeHasher),
                Op::RemoveTag(_, t) => body.remove_tag(id, TAGS[usize::from(*t)], me),
                Op::Delete(_) => body.delete_entry(id, me, &FakeHasher),
                Op::Save | Op::Retire | Op::Rotate => {
                    unreachable!("A의 저장·교체는 apply로 하지 않음")
                }
            }
        };
        let id = match op {
            Op::Create => {
                let n = u8::try_from(self.ids.len()).unwrap();
                let id = entry_id(self.base + n);
                self.ids.push(id);
                Some(id)
            }
            Op::SetText(e, ..)
            | Op::RemoveField(e, _)
            | Op::AddTag(e, _)
            | Op::RemoveTag(e, _)
            | Op::Delete(e) => self.pick(*e),
            Op::Save | Op::Retire | Op::Rotate => return,
        };
        let a = run(&mut self.gc, id);
        let b = run(&mut self.plain, id);
        assert_eq!(a, b, "정리한 쪽과 정리하지 않은 쪽의 결과가 다름: {op:?}");
        assert_eq!(live(&self.gc), live(&self.plain));
        assert_eq!(self.gc.clock(), self.plain.clock());
    }

    /// 저장: 정리하는 쪽만 지난 저장의 clock으로 정리하고(`retire`면 옛 키도 버림), 이번 clock을 다음 저장에
    /// 넘깁니다.
    fn save(&mut self, retire: bool) {
        let before = self.gc.clone();
        if retire {
            self.gc.retire_legacy_solo(self.me, &self.saved).unwrap();
        } else {
            self.gc.collect_solo(self.me, &self.saved).unwrap();
        }
        assert_eq!(live(&self.gc), live(&before), "정리가 현재 값을 바꿈");
        for (_, e) in self.gc.all_entries() {
            for (_, r) in e.all_fields() {
                assert!(r.removed().all(|d| !self.gc.gc_baseline().contains(d)));
            }
        }
        assert!(self.saved.dominates(self.gc.gc_baseline()));
        let baseline = self.gc.gc_baseline();
        for (key_id, key) in before.legacy_keys() {
            // 버리기는 지난 저장이 덮는 옛 키만, 기준선을 그 rotation_clock까지 올려서 합니다.
            let gone = !self.gc.legacy_keys().contains_key(key_id);
            assert_eq!(gone, retire && self.saved.dominates(&key.rotation_clock));
            assert_eq!(gone, baseline.dominates(&key.rotation_clock));
        }
        self.saved = self.gc.clock().clone();
    }

    /// 키 교체와 교체를 담은 저장(`save_rotated_vault`, 옛 키가 있으므로 정리하지 않음). 정리하는 쪽의 옛 키가
    /// 4개면 막히고(앱의 `desktop-reissue-blocked`) 두 쌍둥이 모두 하지 않습니다.
    /// 정리하지 않는 쪽은 옛 키를 기준선으로 버리지 않으므로, 자리가 없으면 가장 옛 키를 버려 정리하는 쪽과 같은
    /// 교체를 합니다(현재 값과 `clock`에는 영향이 없음). 그래서 정리하는 쪽의 옛 키는 언제나 정리하지 않는 쪽의
    /// 옛 키에 들어 있습니다.
    fn rotate(&mut self) -> bool {
        if self.gc.legacy_keys().len() == MAX_LEGACY_KEYS {
            return false;
        }
        rotate(&mut self.gc, self.me, self.generation, false).unwrap();
        rotate(&mut self.plain, self.me, self.generation, true).unwrap();
        assert_eq!(self.gc.clock(), self.plain.clock());
        assert!(
            self.gc
                .legacy_keys()
                .iter()
                .all(|(k, v)| self.plain.legacy_keys().get(k) == Some(v))
        );
        self.generation += 1;
        self.save(false);
        true
    }
}

fn config(cases: u32) -> ProptestConfig {
    ProptestConfig {
        cases,
        failure_persistence: Some(Box::new(FileFailurePersistence::Direct(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/proptest-regressions/solo.txt"
        )))),
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(config(CASES))]

    /// A가 혼자 쓰며 정리하고(키 교체와 옛 키 버리기 포함), B가 A의 어느 저장 사본을 받아 따로 고친 뒤
    /// 처음 동기화합니다.
    #[test]
    fn solo_collection_never_changes_what_sync_sees(
        a_ops in prop::collection::vec(op(), 1..40),
        b_ops in prop::collection::vec(op(), 0..12),
        copy_at in any::<prop::sample::Index>(),
    ) {
        let mut a = Twins::new(install(1), 0);
        // 저장마다 남긴 사본(정리한 쪽, 정리하지 않은 쪽, 항목 ID, 키 세대).
        let mut copies = vec![(a.gc.clone(), a.plain.clone(), a.ids.clone(), a.generation)];
        for op in &a_ops {
            let saved = match op {
                Op::Save | Op::Retire => {
                    a.save(matches!(op, Op::Retire));
                    true
                }
                Op::Rotate => a.rotate(),
                _ => {
                    a.apply(op);
                    false
                }
            };
            if saved {
                copies.push((a.gc.clone(), a.plain.clone(), a.ids.clone(), a.generation));
            }
        }
        a.save(false);
        round_trip(&a.gc);

        // 정리 전 사본과의 파일 병합: 기준선을 덮으면 정리하지 않은 쪽과 같은 현재 값이고 버린 옛 키가 돌아오지
        // 않으며, 아니면 거부. 옛 키 세대 사본은 파일 경로로 받지 않습니다(core `OldKeyFromFile`).
        for (gc_copy, plain_copy, _, generation) in &copies {
            if *generation != a.generation {
                continue;
            }
            let mut gc = a.gc.clone();
            let mut plain = a.plain.clone();
            plain.merge(plain_copy).unwrap();
            if gc_copy.clock().dominates(a.gc.gc_baseline()) {
                gc.merge(gc_copy).unwrap();
                prop_assert_eq!(live(&gc), live(&plain));
                prop_assert_eq!(gc.legacy_keys(), a.gc.legacy_keys());
            } else {
                prop_assert_eq!(gc.merge(gc_copy), Err(CrdtError::BeforeBaseline));
                prop_assert_eq!(&gc, &a.gc);
            }
        }

        // B: 고른 저장 사본에서 시작해 따로 고칩니다(새 항목 ID는 A와 겹치지 않음).
        let (gc_copy, plain_copy, ids, generation) = copies[copy_at.index(copies.len())].clone();
        let mut b = Twins::new(install(2), 0x80);
        b.gc = gc_copy;
        b.plain = plain_copy;
        b.ids = ids;
        for op in &b_ops {
            b.apply(op);
        }
        // B가 옛 키 세대면 A가 그 옛 키로 받은 상태를 바꾸고(사용자 확인 뒤), B도 새 키를 받은 뒤 자기 상태를
        // 바꿉니다. 옛 키가 없으면 UnknownKey입니다.
        let old = generation < a.generation;
        // 정리하는 쪽이 가진 옛 키는 정리하지 않는 쪽도 가집니다(`Twins::rotate`).
        let gc_held = !old || a.gc.check_old_generation(&kid(generation), &b.gc).is_ok();
        let (gb_in, pb_in) = if old {
            (converted(&b.gc), converted(&b.plain))
        } else {
            (b.gc, b.plain)
        };

        // 첫 동기화(4단계). 정리하지 않은 쌍둥이끼리는 옛 키가 있으면 언제나 됩니다.
        let (ga0, gb0) = (a.gc.clone(), gb_in.clone());
        let (mut ga, mut gb) = (a.gc.clone(), gb_in);
        if gc_held && gb0.clock().dominates(a.gc.gc_baseline()) {
            let (mut pa, mut pb) = (a.plain.clone(), pb_in);
            sync(&mut pa, a.me, &mut pb, b.me);
            sync(&mut ga, a.me, &mut gb, b.me);
            prop_assert_eq!(live(&ga), live(&pa));
            // 버린 옛 키는 돌아오지 않습니다(동기화 병합의 정리가 남은 옛 키를 더 버릴 수는 있음).
            prop_assert!(ga.legacy_keys().keys().all(|k| a.gc.legacy_keys().contains_key(k)));
            round_trip(&ga);
        } else {
            // 옛 키를 버렸으면 기준선이 그 rotation_clock을 덮으므로, 바꾼 상태도 기준선 이전 사본입니다.
            prop_assert_eq!(ga.merge_sync(&gb0, a.me, b.me), Err(CrdtError::BeforeBaseline));
            prop_assert_eq!(gb.merge_sync(&ga0, b.me, a.me), Err(CrdtError::BeforeBaseline));
            prop_assert_eq!((ga, gb), (ga0, gb0));
        }
    }
}
