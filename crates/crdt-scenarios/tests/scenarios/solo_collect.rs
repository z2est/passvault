//! 혼자 쓰는 볼트의 삭제 기록 정리(`collect_solo`).
//!
//! 고정하는 것:
//! - 동기화한 적 없는 볼트를 저장할 때마다 지난 저장의 `clock`까지 정리하면, 지운 항목의 기록이 다음
//!   저장에서 모두 사라집니다.
//! - 정리 전 백업을 볼트 폴더에 되돌리면 저장 전 확인이 `VaultFileChanged`이고, 다시 읽어 병합하면
//!   `BeforeBaseline`으로 거부되며 상태가 그대로입니다. 그 파일은 남겨 "항목을 골라서 가져오기"로 갑니다
//!   (받아들인 대가). 직전 저장(`vault.bak`)은 기준선을 덮어 병합됩니다.
//! - 4단계 첫 동기화: 정리 전 사본에서 따로 고친 기기는 양쪽 모두 `BeforeBaseline`이고 지운 항목이
//!   되살아나지 않습니다. 정리 뒤 사본을 받은 기기는 동기화되고, 그 뒤 이 볼트는 혼자가 아닙니다.

use passvault_core::{CoreError, VaultDir, VaultStamp};
use passvault_crdt::{CrdtError, EntryKind, VersionVector, paths};
use tempfile::TempDir;

use crate::support::{Device, entry, install, overwrite_vault, sync};

const GONE: u8 = 1;
const KEPT: u8 = 2;

/// 앱의 저장과 같은 순서: 지난 저장의 `clock`으로 정리한 뒤 저장합니다.
fn save_solo(
    device: &mut Device,
    dir: &VaultDir,
    expected: Option<VaultStamp>,
    saved: &VersionVector,
) -> (VaultStamp, VersionVector) {
    device.body.collect_solo(device.install, saved).unwrap();
    let stamp = device.save(dir, expected).unwrap();
    (stamp, device.body.clock().clone())
}

struct Setup {
    _tmp: TempDir,
    dir: VaultDir,
    stamp: VaultStamp,
    a: Device,
    /// 지우기 전에 남긴 백업(지운 항목이 살아 있음).
    before_delete: Vec<u8>,
}

fn setup() -> Setup {
    let tmp = TempDir::new().unwrap();
    let dir = VaultDir::open(tmp.path().join("vault")).unwrap();
    let mut a = Device::create(install(1));
    for (n, title) in [(GONE, "Old account"), (KEPT, "Example")] {
        a.create_entry(entry(n), EntryKind::Login);
        a.set_text(entry(n), &paths::title(), title);
        a.set_secret(entry(n), &paths::password(), "test-secret-0001");
    }
    let (stamp, saved) = save_solo(&mut a, &dir, None, &VersionVector::new());
    let before_delete = dir.read_vault().unwrap().unwrap();

    a.delete_entry(entry(GONE));
    let (stamp, saved) = save_solo(&mut a, &dir, Some(stamp), &saved);
    // 첫 저장은 지운 값의 도트만 정리하고 삭제 기록은 다음 저장으로 넘깁니다.
    assert_eq!(a.body.tombstones().count(), 1);
    a.set_text(entry(KEPT), &paths::username(), "dev@example.com");
    let (stamp, _) = save_solo(&mut a, &dir, Some(stamp), &saved);
    assert_eq!(a.body.tombstones().count(), 0);
    assert_eq!(a.body.all_entries().count(), 1);
    assert_eq!(a.body.acks().len(), 1);
    Setup {
        _tmp: tmp,
        dir,
        stamp,
        a,
        before_delete,
    }
}

#[test]
fn backup_before_the_collection_is_rejected_and_bak_merges() {
    let mut s = setup();
    // 직전 저장(.bak)은 기준선을 덮습니다.
    let bak = s.dir.read_backup().unwrap().unwrap();
    let previous = s.a.reread(&bak).unwrap();
    assert!(previous.clock().dominates(s.a.body.gc_baseline()));
    let before = s.a.body.clone();
    s.a.body.merge(&previous).unwrap();
    assert_eq!(s.a.body, before);

    // 정리 전 백업 복원.
    overwrite_vault(&s.dir, &s.before_delete);
    assert_eq!(
        s.a.save(&s.dir, Some(s.stamp)),
        Err(CoreError::VaultFileChanged)
    );
    let bytes = s.dir.read_vault().unwrap().unwrap();
    let old = s.a.reread(&bytes).unwrap();
    assert_eq!(s.a.body.merge(&old), Err(CrdtError::BeforeBaseline));
    assert_eq!(s.a.body, before);
    assert!(s.a.body.entry(&entry(GONE)).is_none());

    // 안내 경로: 원래 파일을 남기고 지금 상태를 저장합니다. 남긴 파일은 같은 키로 열려 고를 수 있습니다.
    let kept = s.dir.set_aside_vault().unwrap().unwrap();
    assert_eq!(std::fs::read(&kept).unwrap(), bytes);
    s.a.save(&s.dir, None).unwrap();
    assert!(old.entry(&entry(GONE)).is_some());
    assert_eq!(
        crate::support::open_secrets(&old, s.a.keys(), entry(GONE), &paths::password()),
        ["test-secret-0001"]
    );
}

#[test]
fn first_sync_after_solo_collection() {
    let mut s = setup();
    // 정리 전 사본을 열어 따로 고친 기기.
    let mut early = Device::open(&s.before_delete, install(2));
    early.set_text(entry(KEPT), &paths::url(), "https://example.com");
    let (a0, e0) = (s.a.body.clone(), early.body.clone());
    assert_eq!(
        s.a.body.merge_sync(&e0, s.a.install, early.install),
        Err(CrdtError::BeforeBaseline)
    );
    assert_eq!(
        early.body.merge_sync(&a0, early.install, s.a.install),
        Err(CrdtError::BeforeBaseline)
    );
    assert_eq!((&s.a.body, &early.body), (&a0, &e0));

    // 지금 볼트 파일을 받은 기기: 동기화가 되고 지운 항목은 돌아오지 않습니다.
    let mut b = Device::open(&s.dir.read_vault().unwrap().unwrap(), install(3));
    b.set_text(entry(KEPT), &paths::url(), "https://example.org");
    sync(&mut s.a, &mut b);
    assert!(s.a.body.entry(&entry(GONE)).is_none());
    assert_eq!(
        s.a.texts(entry(KEPT), &paths::url()),
        ["https://example.org"]
    );
    assert_eq!(
        s.a.secrets(entry(KEPT), &paths::password()),
        ["test-secret-0001"]
    );

    // 그 뒤 A는 혼자가 아니므로 정리는 동기화 병합만 합니다.
    s.a.delete_entry(entry(KEPT));
    let clock = s.a.body.clock().clone();
    let before = s.a.body.clone();
    assert_eq!(s.a.body.collect_solo(s.a.install, &clock), Ok(false));
    assert_eq!(s.a.body, before);
}
