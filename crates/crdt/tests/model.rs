//! 볼트 본문 모델의 정해진 시나리오: 충돌 보관과 해결, 삭제와 동시 수정, 환경변수 맵, 태그,
//! 동시 값 상한, 연산 거부.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 코드"
)]

mod common;

use common::{
    FakeHasher, NOW, empty_body, entry_id, fake_ct as ct, fake_seal, install, set_secret, set_text,
};
use passvault_crdt::{CrdtError, EntryKind, FieldClass, Limit, VaultBody, paths};
use passvault_types::limits::MAX_CONCURRENT_VALUES;
use passvault_types::{
    ContentHash, ContentHashing, EntryId, FieldPath, InstallId, Location, PublicValue,
};

fn login(r: InstallId, e: EntryId) -> VaultBody {
    let mut body = empty_body();
    body.create_entry(e, EntryKind::Login, r, NOW, &FakeHasher)
        .unwrap();
    set_text(&mut body, r, e, &paths::title(), "Example");
    set_text(&mut body, r, e, &paths::url(), "example.com");
    set_secret(&mut body, r, e, &paths::password(), "test-secret-0001");
    body
}

fn secrets(body: &VaultBody, e: &EntryId, path: &FieldPath) -> Vec<Vec<u8>> {
    body.entry(e)
        .and_then(|entry| entry.field(path))
        .map(|r| {
            r.values()
                .map(|(_, v)| v.value.as_sealed().unwrap().ciphertext().to_vec())
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn concurrent_edits_are_kept_and_resolution_propagates() {
    let (mac, phone) = (install(1), install(2));
    let e = entry_id(1);
    let base = login(mac, e);
    let mut a = base.clone();
    let mut b = base.clone();
    set_secret(&mut a, mac, e, &paths::password(), "test-secret-0002");
    set_secret(&mut b, phone, e, &paths::password(), "test-secret-0003");

    let mut merged = a.clone();
    merged.merge(&b).unwrap();
    let entry = merged.entry(&e).unwrap();
    assert!(entry.has_conflict());
    assert_eq!(
        secrets(&merged, &e, &paths::password()),
        [ct("test-secret-0002"), ct("test-secret-0003")]
    );

    // 맥에서 폰의 값을 고르면 두 값을 모두 덮는 새 도트로 씁니다.
    set_secret(&mut merged, mac, e, &paths::password(), "test-secret-0003");
    assert!(!merged.entry(&e).unwrap().has_conflict());

    // 아직 충돌을 들고 있는 폰에도 해결이 전파됩니다.
    let mut phone_state = a.clone();
    phone_state.merge(&b).unwrap();
    phone_state.merge(&merged).unwrap();
    assert_eq!(
        secrets(&phone_state, &e, &paths::password()),
        [ct("test-secret-0003")]
    );

    // 해결을 보지 못한 세 번째 기기의 동시 수정은 해결된 값과 함께 남습니다.
    let mut third = a.clone();
    third.merge(&b).unwrap();
    set_secret(
        &mut third,
        install(3),
        e,
        &paths::password(),
        "test-secret-0001",
    );
    third.merge(&merged).unwrap();
    assert_eq!(secrets(&third, &e, &paths::password()).len(), 2);
}

#[test]
fn concurrent_delete_and_edit_keeps_the_edit() {
    let (mac, phone) = (install(1), install(2));
    let e = entry_id(1);
    let base = login(mac, e);
    let mut deleted = base.clone();
    deleted.delete_entry(e, mac, &FakeHasher).unwrap();
    assert!(deleted.entry(&e).is_none());
    let mut edited = base.clone();
    set_secret(
        &mut edited,
        phone,
        e,
        &paths::password(),
        "test-secret-0002",
    );

    for (x, y) in [(&deleted, &edited), (&edited, &deleted)] {
        let mut m = x.clone();
        m.merge(y).unwrap();
        let entry = m.entry(&e).expect("수정이 살아남습니다");
        assert_eq!(entry.kind(), Some(EntryKind::Login));
        assert_eq!(
            secrets(&m, &e, &paths::password()),
            [ct("test-secret-0002")]
        );
        // 삭제한 기기가 본 다른 칸은 지워진 채입니다.
        assert!(entry.field(&paths::title()).is_none());
        assert!(entry.field(&paths::url()).is_none());
        assert!(m.tombstones().any(|(id, _)| *id == e));
        // 지운 값의 도트는 removed로 남고 값은 남지 않습니다.
        let removed_title = entry
            .all_fields()
            .find(|(p, _)| **p == paths::title())
            .unwrap()
            .1;
        assert!(removed_title.is_unset());
        assert_eq!(removed_title.removed().count(), 1);
    }

    // 수정 없이 지우기만 하면 다른 기기의 옛 사본과 합쳐도 되살아나지 않습니다.
    let mut stale = base.clone();
    stale.merge(&deleted).unwrap();
    assert!(stale.entry(&e).is_none());
}

#[test]
fn concurrent_delete_beats_removal_only_edits() {
    let (mac, phone) = (install(1), install(2));
    let e = entry_id(1);
    let mut base = login(mac, e);
    base.add_tag(e, "work", mac, NOW, &FakeHasher).unwrap();
    let mut deleted = base.clone();
    deleted.delete_entry(e, mac, &FakeHasher).unwrap();

    // 다른 기기가 동시에 지우기만 한 경우(칸 지우기, 태그 지우기, 둘 다)
    let mut field_removed = base.clone();
    field_removed.remove_field(e, &paths::url(), phone).unwrap();
    let mut tag_removed = base.clone();
    tag_removed.remove_tag(e, "work", phone).unwrap();
    let mut both = field_removed.clone();
    both.remove_tag(e, "work", phone).unwrap();

    for removal in [&field_removed, &tag_removed, &both] {
        // 지우기만 해도 시계는 올라갑니다. 그래야 clock이 같은 두 상태가 같은 상태입니다.
        assert_eq!(
            removal.clock().causal_cmp(base.clock()),
            Some(std::cmp::Ordering::Greater)
        );
        for (x, y) in [(&deleted, removal), (removal, &deleted)] {
            let mut m = x.clone();
            m.merge(y).unwrap();
            assert!(m.entry(&e).is_none(), "삭제가 이깁니다");
            assert!(m.tombstones().any(|(id, _)| *id == e));
        }
    }

    // 값을 더한 연산(태그 더하기)과 동시이면 지금처럼 수정이 살아남습니다.
    let mut tag_added = base.clone();
    tag_added
        .add_tag(e, "home", phone, NOW, &FakeHasher)
        .unwrap();
    let mut m = deleted.clone();
    m.merge(&tag_added).unwrap();
    let entry = m.entry(&e).expect("태그를 더한 항목은 살아남습니다");
    assert_eq!(entry.tags().collect::<Vec<_>>(), ["home"]);
}

#[test]
fn env_vars_merge_per_name() {
    let (mac, phone) = (install(1), install(2));
    let e = entry_id(2);
    let mut base = empty_body();
    base.create_entry(e, EntryKind::Env, mac, NOW, &FakeHasher)
        .unwrap();
    set_secret(
        &mut base,
        mac,
        e,
        &paths::env("DB_URL").unwrap(),
        "test-secret-0001",
    );
    let mut a = base.clone();
    let mut b = base.clone();
    // 맥에서 API_KEY 추가, 폰에서 DB_URL 수정 → 둘 다 반영.
    set_secret(
        &mut a,
        mac,
        e,
        &paths::env("API_KEY").unwrap(),
        "test-secret-0002",
    );
    set_secret(
        &mut b,
        phone,
        e,
        &paths::env("DB_URL").unwrap(),
        "test-secret-0003",
    );
    a.merge(&b).unwrap();
    let entry = a.entry(&e).unwrap();
    assert!(!entry.has_conflict());
    let names: Vec<&str> = entry.fields().map(|(p, _)| p.parts()[1].as_str()).collect();
    assert_eq!(names, ["API_KEY", "DB_URL"]);
    assert_eq!(
        secrets(&a, &e, &paths::env("DB_URL").unwrap()),
        [ct("test-secret-0003")]
    );

    // 변수를 지우면 값 도트가 removed가 되고, 동시에 다른 기기가 바꾼 값은 남습니다.
    let mut removed = a.clone();
    removed
        .remove_field(e, &paths::env("API_KEY").unwrap(), mac)
        .unwrap();
    let mut changed = a.clone();
    set_secret(
        &mut changed,
        phone,
        e,
        &paths::env("API_KEY").unwrap(),
        "test-secret-0001",
    );
    removed.merge(&changed).unwrap();
    assert_eq!(
        secrets(&removed, &e, &paths::env("API_KEY").unwrap()),
        [ct("test-secret-0001")]
    );
}

#[test]
fn tags_are_add_wins() {
    let (mac, phone) = (install(1), install(2));
    let e = entry_id(3);
    let mut base = login(mac, e);
    base.add_tag(e, "work", mac, NOW, &FakeHasher).unwrap();
    let mut a = base.clone();
    let mut b = base.clone();
    a.remove_tag(e, "work", mac).unwrap();
    a.add_tag(e, "home", mac, NOW, &FakeHasher).unwrap();
    b.add_tag(e, "2fa", phone, NOW, &FakeHasher).unwrap();
    a.merge(&b).unwrap();
    let tags: Vec<&str> = a.entry(&e).unwrap().tags().collect();
    assert_eq!(tags, ["2fa", "home"]);
    assert_eq!(a.entry(&e).unwrap().removed_tag_dots().count(), 1);

    // 이미 있는 태그를 다시 더하는 것은 아무것도 바꾸지 않습니다.
    let before = a.clone();
    a.add_tag(e, "home", mac, NOW, &FakeHasher).unwrap();
    assert_eq!(a, before);
    assert_eq!(
        a.add_tag(e, "", mac, NOW, &FakeHasher),
        Err(CrdtError::InvalidValue)
    );
}

#[test]
fn concurrent_value_limit_rejects_merge_without_dropping() {
    let e = entry_id(4);
    let base = login(install(1), e);
    let replicas: Vec<VaultBody> = (0..=MAX_CONCURRENT_VALUES)
        .map(|i| {
            let mut bytes = [0x50u8; 16];
            bytes[15] = u8::try_from(i).unwrap();
            let r = InstallId::from_bytes(bytes);
            let mut s = base.clone();
            set_text(&mut s, r, e, &paths::username(), "user");
            s
        })
        .collect();
    let mut acc = replicas[0].clone();
    for s in &replicas[1..MAX_CONCURRENT_VALUES] {
        acc.merge(s).unwrap();
    }
    let count = |b: &VaultBody| {
        b.entry(&e)
            .unwrap()
            .field(&paths::username())
            .unwrap()
            .value_count()
    };
    assert_eq!(count(&acc), MAX_CONCURRENT_VALUES);
    let before = acc.clone();
    assert_eq!(
        acc.merge(&replicas[MAX_CONCURRENT_VALUES]),
        Err(CrdtError::LimitExceeded(Limit::ConcurrentValues))
    );
    assert_eq!(acc, before);
}

#[test]
fn public_hashes_come_from_the_handle_and_sealed_hashes_are_kept() {
    let r = install(1);
    let e = entry_id(5);
    let body = login(r, e);
    let entry = body.entry(&e).unwrap();
    let (dot, title) = entry
        .field(&paths::title())
        .unwrap()
        .values()
        .next()
        .unwrap();
    let expected = FakeHasher.hash_public(
        &Location::Field {
            entry: e,
            path: paths::title(),
        },
        &PublicValue::Text("Example"),
    );
    assert_eq!(title.hash, expected);
    assert_eq!(body.hash_of(&e, &paths::title(), dot), Some(expected));
    let (kind_dot, kind) = entry.kind_register().values().next().unwrap();
    assert_eq!(
        kind.hash,
        FakeHasher.hash_public(&Location::Entry(e), &PublicValue::Kind("login"))
    );
    assert_eq!(body.hash_of(&e, &paths::title(), kind_dot), None);

    let (pw_dot, pw) = entry
        .field(&paths::password())
        .unwrap()
        .values()
        .next()
        .unwrap();
    let (_, hash) = fake_seal(&e, &paths::password(), *pw_dot, "test-secret-0001");
    assert_eq!(pw.hash, hash);
}

#[test]
fn rejected_operations_leave_state_unchanged() {
    let r = install(1);
    let e = entry_id(6);
    let mut body = login(r, e);
    let before = body.clone();
    let h = &FakeHasher;
    let dot = body.next_dot(r).unwrap();
    let (sealed, hash) = fake_seal(&e, &paths::password(), dot, "test-secret-0001");

    let cases: Vec<(CrdtError, Result<(), CrdtError>)> = vec![
        (
            CrdtError::WrongClass,
            body.clone()
                .set_text(e, &paths::password(), dot, "x", NOW, h),
        ),
        (
            CrdtError::WrongClass,
            body.clone()
                .set_sealed(e, &paths::title(), dot, hash, sealed.clone(), NOW, h),
        ),
        (
            CrdtError::PathNotAllowed,
            body.clone().set_sealed(
                e,
                &paths::env("A").unwrap(),
                dot,
                hash,
                sealed.clone(),
                NOW,
                h,
            ),
        ),
        (
            CrdtError::PathNotAllowed,
            body.clone()
                .set_text(e, &paths::file_name(), dot, "x", NOW, h),
        ),
        (
            CrdtError::DotOutOfOrder,
            body.clone().set_text(
                e,
                &paths::title(),
                passvault_crdt::Dot::new(r, dot.counter() + 1).unwrap(),
                "x",
                NOW,
                h,
            ),
        ),
        (
            CrdtError::NoEntry,
            body.clone()
                .set_text(entry_id(99), &paths::title(), dot, "x", NOW, h),
        ),
        (
            CrdtError::EntryExists,
            body.clone().create_entry(e, EntryKind::Note, r, NOW, h),
        ),
        (
            CrdtError::NoField,
            body.clone().remove_field(e, &paths::username(), r),
        ),
        (
            CrdtError::LimitExceeded(Limit::Counter),
            body.clone()
                .set_text(e, &paths::title(), dot, "x", u64::MAX, h),
        ),
    ];
    for (expected, got) in cases {
        assert_eq!(got, Err(expected));
    }
    // 실패한 연산을 실제 상태에 해도 바뀌지 않습니다.
    assert!(
        body.set_text(e, &paths::password(), dot, "x", NOW, h)
            .is_err()
    );
    assert!(body.delete_entry(entry_id(99), r, h).is_err());
    assert_eq!(body, before);

    // 삭제한 항목은 고칠 수 없고, 같은 ID로 다시 만들 수 없습니다.
    body.delete_entry(e, r, h).unwrap();
    let dot = body.next_dot(r).unwrap();
    assert_eq!(
        body.set_text(e, &paths::title(), dot, "x", NOW, h),
        Err(CrdtError::NoEntry)
    );
    assert_eq!(
        body.create_entry(e, EntryKind::Login, r, NOW, h),
        Err(CrdtError::EntryExists)
    );
}

#[test]
fn kind_conflict_blocks_edits() {
    // 같은 ID에 다른 종류가 있는 두 상태(정상 사용에서는 생기지 않음)를 합치면 종류를 모릅니다.
    let e = entry_id(7);
    let mut a = empty_body();
    a.create_entry(e, EntryKind::Login, install(1), NOW, &FakeHasher)
        .unwrap();
    let mut b = empty_body();
    b.create_entry(e, EntryKind::Note, install(2), NOW, &FakeHasher)
        .unwrap();
    a.merge(&b).unwrap();
    assert_eq!(a.entry(&e).unwrap().kind(), None);
    let dot = a.next_dot(install(1)).unwrap();
    assert_eq!(
        a.set_text(e, &paths::title(), dot, "x", NOW, &FakeHasher),
        Err(CrdtError::KindUnknown)
    );
    // 지울 수는 있습니다.
    a.delete_entry(e, install(1), &FakeHasher).unwrap();
}

#[test]
fn path_list_classes() {
    let id = "00112233445566778899aabbccddeeff";
    assert_eq!(FieldClass::of(&paths::title()), Some(FieldClass::Text));
    assert_eq!(FieldClass::of(&paths::password()), Some(FieldClass::Secret));
    assert_eq!(FieldClass::of(&paths::file()), Some(FieldClass::File));
    assert_eq!(
        FieldClass::of(&paths::extra_name(id).unwrap()),
        Some(FieldClass::Secret)
    );
    assert_eq!(
        FieldClass::of(&paths::extra_value(id).unwrap()),
        Some(FieldClass::Secret)
    );
}

#[test]
fn min_app_version_only_rises() {
    use passvault_types::AppVersion;
    let mut a = empty_body();
    a.raise_min_app_version(AppVersion::new(0, 9, 0));
    assert_eq!(a.min_app_version(), AppVersion::new(1, 0, 0));
    let mut b = empty_body();
    b.raise_min_app_version(AppVersion::new(1, 2, 0));
    a.merge(&b).unwrap();
    assert_eq!(a.min_app_version(), AppVersion::new(1, 2, 0));
}

#[test]
fn hash_value_equality_is_not_used_for_ordering() {
    // 같은 값을 다시 써도 새 도트입니다(되돌린 수정도 새 수정).
    let r = install(1);
    let e = entry_id(8);
    let mut body = login(r, e);
    let first: Vec<_> = body
        .entry(&e)
        .unwrap()
        .field(&paths::title())
        .unwrap()
        .values()
        .map(|(d, v)| (*d, v.hash))
        .collect();
    set_text(&mut body, r, e, &paths::title(), "Example");
    let second: Vec<_> = body
        .entry(&e)
        .unwrap()
        .field(&paths::title())
        .unwrap()
        .values()
        .map(|(d, v)| (*d, v.hash))
        .collect();
    assert_ne!(first[0].0, second[0].0);
    assert_eq!(first[0].1, second[0].1);
    let _: ContentHash = second[0].1;
}

/// `["file_size"]`: 쓰기는 앞자리 0이 없는 10진수(`0` ~ `2^53 - 1`)만 받고, 본문 해석과 병합은
/// 값을 보지 않고 받습니다. 다른 공개 칸은 그대로 아무 글자나 받습니다.
#[test]
fn file_size_is_decimal_on_write_and_any_text_on_read() {
    let r = install(1);
    let e = entry_id(7);
    let mut body = empty_body();
    body.create_entry(e, EntryKind::File, r, NOW, &FakeHasher)
        .unwrap();
    let max = passvault_types::limits::MAX_SAFE_INTEGER.to_string();
    for ok in ["0", "7", "1048576", max.as_str()] {
        set_text(&mut body, r, e, &paths::file_size(), ok);
    }
    let over = (passvault_types::limits::MAX_SAFE_INTEGER + 1).to_string();
    let before = body.clone();
    for bad in [
        "", "01", "00", "-1", "+1", "1.0", "1e3", " 1", "1 ", "12 KB", "１", "0x10", &over,
    ] {
        let dot = body.next_dot(r).unwrap();
        assert_eq!(
            body.set_text(e, &paths::file_size(), dot, bad, NOW, &FakeHasher),
            Err(CrdtError::InvalidValue),
            "{bad:?}"
        );
        assert_eq!(body, before);
    }
    // 다른 공개 칸은 숫자 규칙을 보지 않습니다.
    set_text(&mut body, r, e, &paths::file_name(), "01");

    // 해석과 병합은 받습니다: 표시 칸 하나 때문에 본문 전체를 열지 못하게 하지 않습니다.
    let json = String::from_utf8(body.to_json().unwrap()).unwrap();
    let written = format!(r#""file_size":[{{"dot":["{}""#, r.to_hex());
    assert!(json.contains(&written));
    let odd = json.replacen(&format!(r#""value":"{max}""#), r#""value":"12 KB""#, 1);
    assert_ne!(odd, json);
    let read = VaultBody::from_json(odd.as_bytes()).unwrap();
    let value = read.entry(&e).unwrap().field(&paths::file_size()).unwrap();
    assert_eq!(
        value.values().next().unwrap().1.value.as_text(),
        Some("12 KB")
    );
    let mut other = empty_body();
    other.merge(&read).unwrap();
    assert_eq!(other, read);
}
