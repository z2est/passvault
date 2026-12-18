//! 설치 기록과 `device.json`의 저장 순서.
//!
//! 고정하는 것:
//! - 본문 기록(`record_settings`) → `save_vault` → `write_device` 순서로 쓴 파일은 다시 연 볼트에서
//!   `verify_settings`를 통과합니다.
//! - 본문을 저장한 뒤 `device.json`을 쓰기 전에 꺼지면 다음 잠금 해제는 되돌리기(`Rollback`)로 거부하고,
//!   거부 뒤 회복(`recovery_counter`로 기본값을 서명해 같은 순서로 씀)으로 다음 잠금 해제부터 통과합니다.
//! - 다른 기기의 본문 기록은 병합으로 받아도 이 설치의 확인에 영향이 없습니다.

use passvault_core::{
    CoreError, SettingValue, Settings, SettingsReject, SignedSettings, VaultDir, VaultStamp,
};
use tempfile::TempDir;

use crate::support::{Device, install};

const AUTO_LOCK: &str = "auto_lock_seconds";

fn settings(secs: u64) -> Settings {
    let mut s = Settings::new();
    s.insert(AUTO_LOCK, SettingValue::Uint(secs)).unwrap();
    s
}

/// 5.8 "바꿀 때 순서": 본문 기록을 먼저 저장하고 `device.json`을 씁니다.
fn write_in_order(
    device: &mut Device,
    dir: &VaultDir,
    expected: Option<VaultStamp>,
    signed: &SignedSettings,
) -> VaultStamp {
    device
        .body
        .record_settings(device.install, signed.record())
        .unwrap();
    let stamp = device.save(dir, expected).unwrap();
    dir.write_device(signed).unwrap();
    stamp
}

/// 볼트 폴더를 다시 열어 이 설치의 `device.json`을 확인합니다(잠금 해제 뒤).
fn verify(dir: &VaultDir, install: passvault_core::InstallId) -> Result<Settings, CoreError> {
    let reopened = Device::open(&dir.read_vault().unwrap().unwrap(), install);
    let signed = dir.read_device().unwrap().unwrap();
    assert_eq!(signed.install_id(), &install);
    let record = reopened.body.device_settings().get(&install);
    reopened
        .unlocked
        .verify_settings(signed.install_id(), &signed, record)
}

#[test]
fn record_first_then_device_file_is_accepted_after_reopen() {
    let tmp = TempDir::new().unwrap();
    let dir = VaultDir::open(tmp.path().join("vault")).unwrap();
    let mut a = Device::create(install(1));
    let signed = a
        .keys()
        .sign_settings(&a.install, 1, &settings(300))
        .unwrap();
    let stamp = write_in_order(&mut a, &dir, None, &signed);
    assert_eq!(verify(&dir, a.install), Ok(settings(300)));

    // 설정을 바꿈: 카운터를 1 올려 같은 순서로 씁니다.
    let changed = a
        .keys()
        .sign_settings(&a.install, 2, &settings(900))
        .unwrap();
    write_in_order(&mut a, &dir, Some(stamp), &changed);
    assert_eq!(verify(&dir, a.install), Ok(settings(900)));
}

#[test]
fn crash_between_body_and_device_file_is_caught_and_recovered() {
    let tmp = TempDir::new().unwrap();
    let dir = VaultDir::open(tmp.path().join("vault")).unwrap();
    let mut a = Device::create(install(1));
    let first = a
        .keys()
        .sign_settings(&a.install, 1, &settings(300))
        .unwrap();
    let stamp = write_in_order(&mut a, &dir, None, &first);

    // 본문 기록(카운터 2)을 저장한 뒤 device.json을 쓰기 전에 꺼짐.
    let lost = a
        .keys()
        .sign_settings(&a.install, 2, &settings(60))
        .unwrap();
    a.body.record_settings(a.install, lost.record()).unwrap();
    let stamp = a.save(&dir, Some(stamp)).unwrap();
    assert_eq!(
        verify(&dir, a.install),
        Err(CoreError::SettingsRejected(SettingsReject::Rollback))
    );

    // 거부 뒤 회복: max(기록, 파일) + 1로 기본값(빈 설정)을 서명해 같은 순서로 씁니다.
    let file = dir.read_device().unwrap().unwrap();
    let counter =
        SignedSettings::recovery_counter(Some(&file), a.body.device_settings().get(&a.install))
            .unwrap();
    assert_eq!(counter, 3);
    let recovered = a
        .keys()
        .sign_settings(&a.install, counter, &Settings::new())
        .unwrap();
    write_in_order(&mut a, &dir, Some(stamp), &recovered);
    assert_eq!(verify(&dir, a.install), Ok(Settings::new()));
}

#[test]
fn records_of_other_devices_do_not_touch_this_install() {
    let tmp = TempDir::new().unwrap();
    let dir = VaultDir::open(tmp.path().join("vault")).unwrap();
    let mut a = Device::create(install(1));
    let signed = a
        .keys()
        .sign_settings(&a.install, 1, &settings(300))
        .unwrap();
    let stamp = write_in_order(&mut a, &dir, None, &signed);

    // 다른 기기가 같은 볼트를 열어 자기 설정을 높은 카운터로 기록한 사본을 파일로 받음.
    let mut b = Device::open(&dir.read_vault().unwrap().unwrap(), install(2));
    let theirs = b
        .keys()
        .sign_settings(&b.install, 7, &settings(60))
        .unwrap();
    b.body.record_settings(b.install, theirs.record()).unwrap();
    a.body.merge(&b.body).unwrap();
    assert_eq!(a.body.device_settings().len(), 2);
    a.save(&dir, Some(stamp)).unwrap();
    assert_eq!(verify(&dir, a.install), Ok(settings(300)));
}
