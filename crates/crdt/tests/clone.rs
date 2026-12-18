//! 설치 ID 복제 감지.
//!
//! 앱 데이터를 통째로 복사하거나 백업에서 복원하면 두 기기가 같은 설치 ID로 같은 카운터의
//! 도트를 따로 씁니다. 두 상태에 같은 도트가 다른 자리나 다른 내용 해시로 있으면 복제로 보고
//! 병합하지 않습니다.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 코드"
)]

mod common;

use std::collections::BTreeSet;

use common::{FakeHasher, NOW, empty_body, entry_id, fake_seal, install, set_text};
use passvault_crdt::{CrdtError, EntryKind, VaultBody, paths};
use passvault_types::{EntryId, InstallId};

/// 기기 A가 항목 하나를 만든 상태와, 그 앱 데이터를 복사한 기기 A'(같은 설치 ID)의 상태.
fn original_and_clone() -> (VaultBody, VaultBody, InstallId, EntryId) {
    let me = install(1);
    let e = entry_id(1);
    let mut body = empty_body();
    body.create_entry(e, EntryKind::Login, me, NOW, &FakeHasher)
        .unwrap();
    set_text(&mut body, me, e, &paths::title(), "Example");
    (body.clone(), body, me, e)
}

/// 복제로 판단하고, 두 병합 모두 거부하며 상태를 바꾸지 않는지.
fn assert_cloned(a: &VaultBody, b: &VaultBody, me: InstallId) {
    assert_eq!(a.cloned_installs(b), BTreeSet::from([me]));
    assert_eq!(b.cloned_installs(a), BTreeSet::from([me]));
    let mut merged = a.clone();
    assert_eq!(merged.merge(b), Err(CrdtError::InstallCloned));
    assert_eq!(
        merged.merge_sync(b, me, install(9)),
        Err(CrdtError::InstallCloned)
    );
    assert_eq!(&merged, a);
}

#[test]
fn same_dot_with_different_content_at_the_same_field() {
    // 같은 도트에 다른 값의 해시.
    let (mut a, mut b, me, e) = original_and_clone();
    set_text(&mut a, me, e, &paths::url(), "example.com");
    set_text(&mut b, me, e, &paths::url(), "example.org");
    assert_cloned(&a, &b, me);
}

#[test]
fn same_dot_with_different_secret_hash() {
    // 비밀 칸. 해시는 봉인한 쪽(core)이 계산한 값입니다.
    let (mut a, mut b, me, e) = original_and_clone();
    for (body, secret) in [(&mut a, "test-secret-0001"), (&mut b, "test-secret-0002")] {
        let dot = body.next_dot(me).unwrap();
        let (sealed, hash) = fake_seal(&e, &paths::password(), dot, secret);
        body.set_sealed(e, &paths::password(), dot, hash, sealed, NOW, &FakeHasher)
            .unwrap();
    }
    assert_cloned(&a, &b, me);
}

#[test]
fn same_dot_on_different_tags() {
    // 복제된 설치 ID가 같은 도트로 서로 다른 태그를 더함. 예전에는 병합이
    // 두 태그를 모두 버렸습니다.
    let (mut a, mut b, me, e) = original_and_clone();
    a.add_tag(e, "work", me, NOW, &FakeHasher).unwrap();
    b.add_tag(e, "home", me, NOW, &FakeHasher).unwrap();
    assert_cloned(&a, &b, me);
}

#[test]
fn same_dot_at_different_fields_entries_or_kinds_of_record() {
    let (mut a, mut b, me, e) = original_and_clone();
    set_text(&mut a, me, e, &paths::url(), "example.com");
    set_text(&mut b, me, e, &paths::username(), "dev@example.com");
    assert_cloned(&a, &b, me);

    // 한쪽은 지우기(삭제 기록), 한쪽은 칸 쓰기.
    let (mut a, mut b, me, e) = original_and_clone();
    a.delete_entry(e, me, &FakeHasher).unwrap();
    set_text(&mut b, me, e, &paths::url(), "example.com");
    assert_cloned(&a, &b, me);

    // 한쪽은 쓴 뒤 지웠고(지운 도트), 한쪽은 같은 도트로 다른 칸에 씀.
    let (mut a, mut b, me, e) = original_and_clone();
    set_text(&mut a, me, e, &paths::url(), "example.com");
    a.remove_field(e, &paths::url(), me).unwrap();
    set_text(&mut b, me, e, &paths::username(), "dev@example.com");
    assert_cloned(&a, &b, me);

    // 서로 다른 항목을 만듦.
    let (mut a, mut b, me, _) = original_and_clone();
    a.create_entry(entry_id(2), EntryKind::Note, me, NOW, &FakeHasher)
        .unwrap();
    b.create_entry(entry_id(3), EntryKind::Note, me, NOW, &FakeHasher)
        .unwrap();
    assert_cloned(&a, &b, me);
}

#[test]
fn identical_writes_are_not_a_clone() {
    // 같은 자리에 같은 값을 같은 도트로 썼으면 내용이 같으므로 복제로 보지 않습니다. 존재
    // 레코드의 표시용 시각만 다르면 큰 쪽을 남깁니다.
    let (mut a, mut b, me, e) = original_and_clone();
    let dot = a.next_dot(me).unwrap();
    a.set_text(e, &paths::url(), dot, "example.com", NOW, &FakeHasher)
        .unwrap();
    b.set_text(e, &paths::url(), dot, "example.com", NOW + 5, &FakeHasher)
        .unwrap();
    assert!(a.cloned_installs(&b).is_empty());
    let mut ab = a.clone();
    ab.merge(&b).unwrap();
    let mut ba = b.clone();
    ba.merge(&a).unwrap();
    assert_eq!(ab, ba);
    assert_eq!(ab.entry(&e).unwrap().updated_at(), Some(NOW + 5));

    // 다른 설치의 도트는 복제와 무관합니다.
    let (mut a, mut b, me, e) = original_and_clone();
    set_text(&mut a, me, e, &paths::url(), "example.com");
    set_text(&mut b, install(2), e, &paths::url(), "example.org");
    assert!(a.cloned_installs(&b).is_empty());
    a.merge(&b).unwrap();
}

#[test]
fn overwritten_dots_cannot_be_compared() {
    // 알려진 한계: 원래 기기가 같은 도트의 값을 이미 덮어써서 기록이 없으면 비교할 수 없습니다.
    // 이 경우 복제 기기의 그 쓰기는 원래 기기의 clock이 덮으므로 병합에서 사라집니다.
    let (mut a, mut b, me, e) = original_and_clone();
    set_text(&mut a, me, e, &paths::url(), "example.com");
    set_text(&mut a, me, e, &paths::url(), "example.net");
    set_text(&mut b, me, e, &paths::username(), "dev@example.com");
    assert!(a.cloned_installs(&b).is_empty());
    a.merge(&b).unwrap();
    assert!(a.entry(&e).unwrap().field(&paths::username()).is_none());
}

#[test]
fn one_body_cannot_hold_the_same_dot_twice() {
    let a = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
    let e = "b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b1";
    let h = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let body = |url_dot: u64| {
        format!(
            r#"{{"min_app_version":"1.0.0","clock":{{"{a}":3}},"entries":{{"{e}":{{"kind":[{{"dot":["{a}",3,"{h}"],"value":"login","updated_at":0}}],"fields":{{"title":[{{"dot":["{a}",1,"{h}"],"value":"x"}}],"url":[{{"dot":["{a}",{url_dot},"{h}"],"value":"y"}}]}}}}}}}}"#
        )
    };
    VaultBody::from_json(body(2).as_bytes()).unwrap();
    assert_eq!(
        VaultBody::from_json(body(1).as_bytes()),
        Err(CrdtError::Malformed("body.dots"))
    );
}
