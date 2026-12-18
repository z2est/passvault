//! 버전 불일치. 동기화 통로가 없으므로 파일과
//! 상태 병합 수준에서 봅니다.
//!
//! 고정하는 것:
//! - `min_app_version`이 앱보다 높은 볼트는 낮은 앱이 잠금 해제(`unlock_with_password`)와 다시
//!   읽기(`reopen`) 모두에서 `AppTooOld`로 열지 않습니다. 그래서 낮은 앱은 그 파일을 병합하지 못합니다.
//! - 저장은 값을 내리지 않습니다: 새 본문의 값이 `max(지금 본문의 값, 앱 버전)`보다 낮으면
//!   `AppVersionLowered { required }`이고 쓰지 않습니다. crdt `raise_min_app_version`으로 올리면
//!   저장됩니다.
//! - 두 상태의 병합 결과는 큰 쪽이고(순서 무관), 상태 해시(core 실제 키)에 들어갑니다.
//! - 남는 것: 동기화 병합으로 받은 높은 값은 낮은 앱이 그대로 저장할 수 있고, 그 뒤 자기
//!   파일을 다시 열지 못합니다. 동기화 시작 때 상대 값이 자기 앱보다 크면 거부하는 것은 4단계입니다.

use passvault_core::{AppVersion, CoreError, VaultDir, VaultFile, VaultStamp};
use passvault_crdt::{EntryKind, HashHeader, VaultBody, paths};
use tempfile::TempDir;

use crate::support::{APP, Device, body_bytes, entry, install};

const V1_1: AppVersion = AppVersion::new(1, 1, 0);
const V1_2: AppVersion = AppVersion::new(1, 2, 0);
const V1_3: AppVersion = AppVersion::new(1, 3, 0);

/// 앱 1.2.0이 저장한 볼트(본문 `min_app_version` 1.2.0)와 그 폴더.
fn saved_by_1_2() -> (TempDir, VaultDir, VaultStamp, Device) {
    let tmp = TempDir::new().unwrap();
    let dir = VaultDir::open(tmp.path().join("vault")).unwrap();
    let mut a = Device::create(install(1));
    a.create_entry(entry(1), EntryKind::Login);
    a.set_secret(entry(1), &paths::password(), "test-secret-0001");
    a.body.raise_min_app_version(V1_2);
    let stamp = a.save_as(&dir, V1_2, None).unwrap();
    (tmp, dir, stamp, a)
}

#[test]
fn lower_app_does_not_open_or_reread_a_newer_vault() {
    // 1.0.0 볼트를 앱 1.1.0 기기 C가 열어 둡니다.
    let tmp = TempDir::new().unwrap();
    let dir = VaultDir::open(tmp.path().join("vault")).unwrap();
    let mut a = Device::create(install(1));
    let stamp = a.save(&dir, None).unwrap();
    let c = Device::open_as(&dir.read_vault().unwrap().unwrap(), install(3), V1_1).unwrap();

    // 앱 1.2.0인 A가 값을 올려 저장합니다.
    a.body.raise_min_app_version(V1_2);
    a.save_as(&dir, V1_2, Some(stamp)).unwrap();
    let bytes = dir.read_vault().unwrap().unwrap();

    // C는 바뀐 파일을 KDF 없이 다시 읽지도, 새로 잠금 해제하지도 못합니다. 병합할 본문이 없습니다.
    let file = VaultFile::insecure_parse_for_tests(&bytes).unwrap();
    assert!(matches!(
        c.unlocked.reopen(&file, V1_1),
        Err(CoreError::AppTooOld { required }) if required == V1_2
    ));
    assert!(matches!(
        Device::open_as(&bytes, install(3), V1_1),
        Err(CoreError::AppTooOld { required }) if required == V1_2
    ));
    assert!(Device::open_as(&bytes, install(3), V1_2).is_ok());
}

#[test]
fn saving_never_lowers_the_min_app_version() {
    let (_tmp, dir, stamp, mut a) = saved_by_1_2();
    // 지금 본문(1.2.0)보다 낮은 본문은 쓰지 않습니다.
    let lower = body_bytes(&VaultBody::new(APP));
    assert_eq!(
        dir.save_vault(&a.unlocked, &lower, V1_2, Some(stamp)),
        Err(CoreError::AppVersionLowered { required: V1_2 })
    );
    // 앱 1.3.0이 저장할 때는 1.3.0까지 올려야 합니다.
    assert_eq!(
        a.save_as(&dir, V1_3, Some(stamp)),
        Err(CoreError::AppVersionLowered { required: V1_3 })
    );
    assert_eq!(VaultStamp::of(&dir.read_vault().unwrap().unwrap()), stamp);
    a.body.raise_min_app_version(V1_3);
    a.save_as(&dir, V1_3, Some(stamp)).unwrap();
    assert!(matches!(
        Device::open_as(&dir.read_vault().unwrap().unwrap(), install(2), V1_2),
        Err(CoreError::AppTooOld { required }) if required == V1_3
    ));
}

#[test]
fn merge_keeps_the_higher_min_app_version_and_hashes_it() {
    let (_tmp, dir, _stamp, a) = saved_by_1_2();
    let low = {
        let mut b = Device::open_as(&dir.read_vault().unwrap().unwrap(), install(2), V1_2).unwrap();
        b.body = VaultBody::new(APP);
        b.create_entry(entry(2), EntryKind::Note);
        b
    };
    assert_eq!(low.body.min_app_version(), APP);
    let mut ab = a.body.clone();
    ab.merge(&low.body).unwrap();
    let mut ba = low.body.clone();
    ba.merge(&a.body).unwrap();
    assert_eq!(ab, ba);
    assert_eq!(ab.min_app_version(), V1_2);

    // 상태 해시(core 실제 키)에 들어갑니다: 값만 다른 두 상태는 해시가 다릅니다.
    let digest = a.unlocked.header.digest(a.keys().vault_id());
    let header = HashHeader {
        vault_id: a.keys().vault_id(),
        key: a.key_ref(),
        header_digest: digest.as_bytes(),
    };
    let mut higher = ab.clone();
    higher.raise_min_app_version(V1_3);
    let h = |b: &VaultBody| {
        b.state_hash(&header, Box::new(a.keys().state_hasher()))
            .unwrap()
    };
    assert_ne!(h(&ab), h(&higher));
    assert_eq!(h(&ab), h(&ba));

    // 4단계로 남는 것: 앱 1.1.0이 동기화 병합으로 1.2.0 상태를 받으면 저장은 되지만(값을 내리지
    // 않으므로) 그 뒤 자기 파일을 열지 못합니다. 동기화 시작 때 막는 것은 4단계입니다.
    let mut old_app =
        Device::open_as(&dir.read_vault().unwrap().unwrap(), install(5), V1_2).unwrap();
    old_app.body = ab;
    let written = old_app
        .unlocked
        .seal_file(&body_bytes(&old_app.body))
        .unwrap();
    assert!(matches!(
        Device::open_as(&written, install(5), V1_1),
        Err(CoreError::AppTooOld { .. })
    ));
}
