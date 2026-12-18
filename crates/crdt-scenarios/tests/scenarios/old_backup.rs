//! 오래된 백업 병합.
//!
//! 고정하는 것:
//! - 두 기기가 삭제를 확인해 삭제 기록이 정리되고 정리 기준선이 오른 뒤, 정리 전 백업 파일을 볼트
//!   폴더에 되돌리면(파일 경로) 저장 전 확인이 `VaultFileChanged`이고, 다시 읽어 병합하면
//!   `BeforeBaseline`으로 거부되며 상태가 그대로입니다. 지운 항목은 되살아나지 않습니다.
//! - 안내 경로: 앱은 그 파일을 다른 이름으로 남기고("항목을 골라서 가져오기"), 그 파일은 같은 키
//!   세대라 KDF 없이 열려 고른 항목을 새 항목·새 도트로 쓸 수 있습니다.
//! - 대조: 삭제 뒤·정리 전 사본처럼 기준선을 덮는 사본은 받고, 합친 기준선으로 정리하므로 지운
//!   항목과 정리한 기록이 돌아오지 않습니다.

use passvault_core::{CoreError, EntryId, VaultDir, VaultStamp};
use passvault_crdt::{CrdtError, EntryKind, paths};
use tempfile::TempDir;

use crate::support::{Device, entry, install, overwrite_vault, sync};

const GONE: u8 = 1;
const KEPT: u8 = 2;

struct Setup {
    _tmp: TempDir,
    dir: VaultDir,
    stamp: VaultStamp,
    a: Device,
    b: Device,
    /// 삭제 전에 남긴 백업(지운 항목이 살아 있음).
    before_delete: Vec<u8>,
    /// 삭제 뒤, 정리 전 사본.
    after_delete: Vec<u8>,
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
    let created = a.save(&dir, None).unwrap();
    let mut b = Device::open(&dir.read_vault().unwrap().unwrap(), install(2));
    sync(&mut a, &mut b);
    let stamp = a.save(&dir, Some(created)).unwrap();
    let before_delete = dir.read_vault().unwrap().unwrap();

    a.delete_entry(entry(GONE));
    let after_delete = a.file_bytes();
    // 두 번 동기화하면 두 기기의 확인 벡터가 삭제 기록을 덮어 정리됩니다.
    sync(&mut a, &mut b);
    sync(&mut a, &mut b);
    assert_eq!(a.body.tombstones().count(), 0);
    assert!(a.body.entry(&entry(GONE)).is_none());
    assert!(!a.body.gc_baseline().is_empty());
    let stamp = a.save(&dir, Some(stamp)).unwrap();
    Setup {
        _tmp: tmp,
        dir,
        stamp,
        a,
        b,
        before_delete,
        after_delete,
    }
}

#[test]
fn backup_before_the_baseline_is_rejected_and_kept_for_picking() {
    let mut s = setup();
    // 백업 복원(또는 다른 기기가 옛 파일을 동기화 폴더에 넣음).
    overwrite_vault(&s.dir, &s.before_delete);
    assert_eq!(
        s.a.save(&s.dir, Some(s.stamp)),
        Err(CoreError::VaultFileChanged)
    );

    let bytes = s.dir.read_vault().unwrap().unwrap();
    let old = s.a.reread(&bytes).unwrap();
    let before = s.a.body.clone();
    assert_eq!(s.a.body.merge(&old), Err(CrdtError::BeforeBaseline));
    assert_eq!(s.a.body, before);
    assert_eq!(
        s.a.body.merge_sync(&old, s.a.install, s.b.install),
        Err(CrdtError::BeforeBaseline)
    );
    assert_eq!(s.a.body, before);
    assert!(s.a.body.entry(&entry(GONE)).is_none());

    // 안내 경로: 원래 파일을 남기고 지금 상태를 저장합니다.
    let kept = s.dir.set_aside_vault().unwrap().unwrap();
    assert_eq!(std::fs::read(&kept).unwrap(), bytes);
    s.a.save(&s.dir, None).unwrap();

    // "항목을 골라서 가져오기": 남긴 파일의 지운 항목을 사용자가 고르면 새 항목·새 도트로 씁니다
    // (병합이 아니므로 기준선과 무관). 비밀 칸은 core가 열어 새 자리로 다시 봉인합니다.
    let picked = old.entry(&entry(GONE)).unwrap();
    let title = picked
        .field(&paths::title())
        .unwrap()
        .values()
        .next()
        .unwrap()
        .1;
    let password = crate::support::open_secrets(&old, s.a.keys(), entry(GONE), &paths::password());
    let new_id = EntryId::from_bytes([0xd1; 16]);
    s.a.create_entry(new_id, EntryKind::Login);
    s.a.set_text(new_id, &paths::title(), title.value.as_text().unwrap());
    s.a.set_secret(new_id, &paths::password(), &password[0]);
    assert_eq!(s.a.texts(new_id, &paths::title()), ["Old account"]);
    assert_eq!(
        s.a.secrets(new_id, &paths::password()),
        ["test-secret-0001"]
    );
    assert!(s.a.body.entry(&entry(GONE)).is_none());
}

#[test]
fn copy_after_the_delete_merges_without_revival() {
    let mut s = setup();
    overwrite_vault(&s.dir, &s.after_delete);
    let bytes = s.dir.read_vault().unwrap().unwrap();
    let copy = s.a.reread(&bytes).unwrap();
    // 이 사본은 삭제 기록과 지운 도트를 아직 들고 있지만 기준선을 덮습니다.
    assert_eq!(copy.tombstones().count(), 1);
    assert!(copy.clock().dominates(s.a.body.gc_baseline()));
    let before = s.a.body.clone();
    s.a.body.merge(&copy).unwrap();
    assert_eq!(s.a.body, before, "정리한 기록이 돌아오지 않습니다");
    assert!(s.a.body.entry(&entry(GONE)).is_none());
    assert_eq!(
        s.a.secrets(entry(KEPT), &paths::password()),
        ["test-secret-0001"]
    );
    s.a.save(&s.dir, Some(VaultStamp::of(&bytes))).unwrap();
}
