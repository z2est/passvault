//! 키 교체 중 오프라인 수정.
//!
//! 고정하는 것:
//! - **동기화 경로**: A가 키를 교체하는 동안 B가 옛 키
//!   세대로 고친 상태를 A가 받으면 `check_old_generation`이 `NeedsConfirmation`이고, 확인 요약(교체 뒤
//!   수정의 항목과 칸)을 공개 API로 만들 수 있습니다. 사용자가 확인하면 `legacy_keys`의 옛 키로 받은
//!   상태를 새 키 세대로 바꿔(`rekey`) 병합하고, B의 수정이 새 키로 열립니다. 교체 뒤 수정이 없으면
//!   `AutoMerge`, 옛 키가 없으면 `UnknownKey`입니다.
//! - **파일 경로**: 같은 옛 키 세대 파일이 볼트 폴더에 들어오면 `reopen`이 `OldKeyFromFile`이고
//!   자동 병합하지 않으며, 원래 파일은 다른 이름으로 그대로 남습니다.
//! - **동시 키 교체**: 진 기기는 사라진 자기 교체의 옛 키(`KID1`)를 다시 넣지 않고 이긴
//!   쪽 본문의 것을 병합으로 받습니다. 다시 넣으면 병합이 `LegacyKeyConflict`입니다.

use passvault_core::{CoreError, KeyHeader, LegacyKeys, Rekeyer, VaultDir, VaultFile, VaultStamp};
use passvault_crdt::{CrdtError, EntryKind, OldGeneration, paths};
use tempfile::TempDir;

use crate::support::{
    APP, Device, changes_after, convert_old_generation, entry, install, open_secrets,
    overwrite_vault, sync,
};

const E: u8 = 1;
const NEW_ENV: u8 = 2;

/// A·B가 같은 키 세대(KID1)에서 동기화한 상태. A의 볼트 폴더와 그 파일의 도장도 둡니다.
fn synced() -> (TempDir, VaultDir, VaultStamp, Device, Device) {
    let tmp = TempDir::new().unwrap();
    let dir = VaultDir::open(tmp.path().join("a")).unwrap();
    let mut a = Device::create(install(1));
    let e = entry(E);
    a.create_entry(e, EntryKind::Login);
    a.set_text(e, &paths::title(), "Example");
    a.set_text(e, &paths::url(), "https://example.com");
    a.set_secret(e, &paths::password(), "test-secret-0001");
    let stamp = a.save(&dir, None).unwrap();
    let mut b = Device::open(&dir.read_vault().unwrap().unwrap(), install(2));
    sync(&mut a, &mut b);
    let stamp = a.save(&dir, Some(stamp)).unwrap();
    (tmp, dir, stamp, a, b)
}

/// B가 오프라인으로 옛 키 세대에서 하는 수정: 비밀번호 바꾸기, 환경변수 항목 만들기, URL 지우기.
fn offline_edits(b: &mut Device) {
    let e = entry(E);
    b.set_secret(e, &paths::password(), "test-secret-0002");
    b.create_entry(entry(NEW_ENV), EntryKind::Env);
    b.set_text(entry(NEW_ENV), &paths::title(), "Service");
    b.set_secret(
        entry(NEW_ENV),
        &paths::env("API_KEY").unwrap(),
        "test-secret-0003",
    );
    b.body.remove_field(e, &paths::url(), b.install).unwrap();
}

#[test]
fn offline_edit_during_rotation_arrives_by_sync_and_needs_confirmation() {
    let (_tmp, dir, stamp, mut a, mut b) = synced();
    let kid1 = a.key_ref();
    let before_rotation = b.body.clone();

    let retired = a.rotate();
    assert_eq!(retired, kid1.key_id);
    assert_ne!(a.key_ref(), kid1);
    let stamp = a.save_rotated(&dir, Some(stamp)).unwrap();
    // 교체 뒤에도 A는 자기 비밀 칸을 새 키로 엽니다(다시 봉인됨).
    assert_eq!(
        a.secrets(entry(E), &paths::password()),
        ["test-secret-0001"]
    );

    offline_edits(&mut b);
    assert_eq!(b.key_ref(), kid1);

    // 교체 뒤 수정이 없는 옛 키 세대 상태는 확인 없이 받습니다.
    assert_eq!(
        a.body.check_old_generation(&kid1.key_id, &before_rotation),
        Ok(OldGeneration::AutoMerge)
    );
    // 교체 중 오프라인 수정은 확인으로 보냅니다.
    assert_eq!(
        a.body.check_old_generation(&kid1.key_id, &b.body),
        Ok(OldGeneration::NeedsConfirmation)
    );
    // 옛 키가 없는 키 세대는 병합하지 않습니다.
    let unknown = passvault_core::KeyId::from_bytes([0x77; 16]);
    assert_eq!(
        a.body.check_old_generation(&unknown, &b.body),
        Err(CrdtError::UnknownKey)
    );

    // 확인 화면의 요약: 교체 뒤에 옛 키로 쓴 항목과 칸.
    let rotation_clock = &a.body.legacy_keys()[&kid1.key_id].rotation_clock;
    let summary = changes_after(rotation_clock, &b.body);
    let expected = [
        (entry(E), None),
        (entry(E), Some(paths::password())),
        (entry(NEW_ENV), None),
        (entry(NEW_ENV), Some(paths::title())),
        (entry(NEW_ENV), Some(paths::env("API_KEY").unwrap())),
    ];
    assert_eq!(summary, expected.into_iter().collect());
    // URL 지우기는 값을 남기지 않아 요약에 없지만 `clock`이 올라 확인으로 갑니다(위 단언).

    // 사용자가 확인한 뒤: 옛 키로 새 키 세대로 바꾸고 동기화 병합합니다.
    let converted = convert_old_generation(&a, kid1, &b.body);
    assert!(converted.legacy_keys().is_empty());
    a.body.merge_sync(&converted, a.install, b.install).unwrap();
    assert_eq!(
        a.secrets(entry(E), &paths::password()),
        ["test-secret-0002"]
    );
    assert!(a.texts(entry(E), &paths::url()).is_empty());
    assert_eq!(
        a.secrets(entry(NEW_ENV), &paths::env("API_KEY").unwrap()),
        ["test-secret-0003"]
    );
    // 옛 키는 B가 교체 뒤 상태를 보낼 때까지 남습니다(유예 기간).
    assert!(a.body.legacy_keys().contains_key(&kid1.key_id));
    a.save(&dir, Some(stamp)).unwrap();
}

#[test]
fn offline_edit_arriving_as_a_file_is_not_merged() {
    let (tmp, dir, stamp, mut a, mut b) = synced();
    a.rotate();
    let stamp = a.save_rotated(&dir, Some(stamp)).unwrap();
    offline_edits(&mut b);
    // B의 옛 키 세대 파일이 A의 폴더로 들어옵니다(파일 동기화, 파일 전송, 백업 복원).
    let b_dir = VaultDir::open(tmp.path().join("b")).unwrap();
    b.save(&b_dir, None).unwrap();
    let incoming = b_dir.read_vault().unwrap().unwrap();
    overwrite_vault(&dir, &incoming);

    assert_eq!(a.save(&dir, Some(stamp)), Err(CoreError::VaultFileChanged));
    let file = VaultFile::insecure_parse_for_tests(&incoming).unwrap();
    // KDF 없는 헤더 확인은 같은 키 세대만 합니다.
    assert_eq!(
        a.keys().verify_header(&file.header),
        Err(CoreError::UnknownKey)
    );
    assert!(matches!(
        a.unlocked.reopen(&file, APP),
        Err(CoreError::OldKeyFromFile)
    ));

    // 원래 파일은 다른 이름으로 그대로 남고, A의 상태는 B의 수정 없이 저장됩니다.
    let kept = dir.set_aside_vault().unwrap().unwrap();
    assert_eq!(std::fs::read(&kept).unwrap(), incoming);
    a.save(&dir, None).unwrap();
    let reopened = Device::open(&dir.read_vault().unwrap().unwrap(), a.install);
    assert_eq!(
        reopened.secrets(entry(E), &paths::password()),
        ["test-secret-0001"]
    );
    assert!(reopened.body.entry(&entry(NEW_ENV)).is_none());
}

/// 동시 키 교체: A와 B가 같은 KID1에서 따로 교체합니다. 헤더 순서로 진 기기는
/// 이긴 키를 받은 뒤 자기 상태를 자기 키
/// 세대에서 이긴 키 세대로 바꿉니다. 이때 `rekey`가 꺼낸 옛 키(사라진 자기 교체의 KID1 포함)는
/// 버리고, 이긴 쪽 본문의 옛 키를 병합으로 받습니다.
#[test]
fn concurrent_rotation_loser_takes_the_winner_legacy_key() {
    let (_tmp, _dir, _stamp, mut a, mut b) = synced();
    let kid1 = a.key_ref();
    // KID1로 봉인된 비밀번호 하나를 남겨 두었다가, 이긴 쪽의 옛 키로 열리는지 봅니다.
    let pre_rotation = a.body.clone();

    a.rotate();
    b.rotate();
    assert_ne!(a.key_ref(), b.key_ref());
    let vault_id = *a.keys().vault_id();
    let a_wins = std::ptr::eq(
        KeyHeader::winner(&a.unlocked.header, &b.unlocked.header, &vault_id),
        &a.unlocked.header,
    );
    let (winner, mut loser) = if a_wins { (a, b) } else { (b, a) };

    // 진 기기가 이긴 키를 받음(흉내): 이긴 쪽 파일을 비밀번호로 엽니다.
    let received = Device::open(&winner.file_bytes(), loser.install);
    assert_eq!(received.key_ref(), winner.key_ref());

    // 자기 상태를 이긴 키 세대로 바꿉니다.
    let mut rekeyer = Rekeyer::new(loser.keys(), received.keys()).unwrap();
    let mut converted = loser.body.clone();
    let carried = converted.rekey(&mut rekeyer).unwrap();
    assert_eq!(carried.keys().collect::<Vec<_>>(), [&kid1.key_id]);

    // 잘못된 길: 꺼낸 KID1을 이긴 키로 다시 봉인해 넣으면, 같은 키 ID에 다른 내용이라 병합이
    // 거부됩니다(교체한 기기 한 곳에서만 만들어진다는 전제가 깨짐).
    let mut wrong = converted.clone();
    let mut item = carried[&kid1.key_id].clone();
    let core_item = passvault_core::LegacyKey::from_sealed(kid1, &item.sealed).unwrap();
    item.sealed = rekeyer
        .reseal_legacy(&core_item)
        .unwrap()
        .to_sealed()
        .unwrap();
    wrong.insert_legacy_key(kid1.key_id, item).unwrap();
    let mut probe = winner.body.clone();
    assert_eq!(
        probe.merge_sync(&wrong, winner.install, loser.install),
        Err(CrdtError::LegacyKeyConflict)
    );
    assert_eq!(probe, winner.body);
    let mut probe = winner.body.clone();
    assert_eq!(probe.merge(&wrong), Err(CrdtError::LegacyKeyConflict));

    // 맞는 길: 꺼낸 옛 키를 버리고 이긴 쪽 본문과 병합합니다.
    loser.unlocked = received.unlocked;
    loser.body = converted;
    let mut winner = winner;
    sync(&mut loser, &mut winner);
    assert_eq!(
        loser.body.legacy_keys()[&kid1.key_id],
        winner.body.legacy_keys()[&kid1.key_id]
    );
    assert_eq!(
        loser.secrets(entry(E), &paths::password()),
        ["test-secret-0001"]
    );

    // 받은 옛 키는 이긴 키로 열리고, 교체 전(KID1) 봉인 값을 엽니다.
    let item = &loser.body.legacy_keys()[&kid1.key_id];
    let old_keys = LegacyKeys::new(vec![
        passvault_core::LegacyKey::from_sealed(kid1, &item.sealed).unwrap(),
    ])
    .unwrap()
    .open(loser.keys(), kid1)
    .unwrap();
    assert_eq!(old_keys.key_ref(), kid1);
    assert_eq!(
        open_secrets(&pre_rotation, &old_keys, entry(E), &paths::password()),
        ["test-secret-0001"]
    );
}
