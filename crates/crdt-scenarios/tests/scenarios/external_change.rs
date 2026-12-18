//! 저장 전 외부 변경 확인과 병합 저장(`VaultDir`, 파일 경로의 병합).
//!
//! 고정하는 것(core·crdt 공개 API만으로 흐름이 성립함):
//! 1. `VaultDir`로 연 볼트를 다른 기기가 파일 동기화로 바꾼 뒤 저장하면 `VaultFileChanged`이고 디스크
//!    파일은 그대로입니다.
//! 2. 다시 읽기 → 같은 키 세대이므로 KDF 없이 `verify_header`와 `check_same_generation` → `reopen`
//!    → 병합 전 스냅샷 → crdt `merge`(파일 경로: `acks`를 올리지 않고 새로 정리하지 않음) → 헤더 고르기
//!    (`accept_header`) → 새 `VaultStamp`(다시 읽은 파일)로 저장.
//! 3. 어느 쪽 수정도 사라지지 않습니다: 서로 다른 칸의 수정은 모두 남고, 같은 칸의 동시 수정은 충돌로
//!    남습니다. 병합 전 스냅샷은 이 기기의 병합 전 상태로 열립니다.
//! 4. 다른 키 세대 파일은 이 흐름을 타지 않고 `OldKeyFromFile`입니다:
//!    [`crate::rotation_offline`]의 `offline_edit_arriving_as_a_file_is_not_merged`.

use passvault_core::{CoreError, KeyHeader, VaultDir, VaultFile, VaultStamp};
use passvault_crdt::{EntryKind, paths};
use tempfile::TempDir;

use crate::support::{APP, Device, body_bytes, entry, install, overwrite_vault, sync};

const E: u8 = 1;
const NEW_A: u8 = 2;

#[test]
fn changed_file_is_merged_then_saved_without_losing_edits() {
    let tmp = TempDir::new().unwrap();
    let dir = VaultDir::open(tmp.path().join("a")).unwrap();
    let b_dir = VaultDir::open(tmp.path().join("b")).unwrap();
    let mut a = Device::create(install(1));
    let e = entry(E);
    a.create_entry(e, EntryKind::Login);
    a.set_text(e, &paths::title(), "Example");
    a.set_text(e, &paths::url(), "https://example.com");
    a.set_secret(e, &paths::password(), "test-secret-0001");
    let first = a.save(&dir, None).unwrap();
    let mut b = Device::open(&dir.read_vault().unwrap().unwrap(), install(2));
    // 한 번 동기화해 확인 벡터가 있게 합니다(파일 병합이 올리지 않는 것을 보려고).
    sync(&mut a, &mut b);
    let stamp = a.save(&dir, Some(first)).unwrap();
    b.save(&b_dir, None).unwrap();
    let acks_before = a.body.acks().clone();

    // A와 B가 따로 고칩니다. URL은 둘 다 고쳐 충돌이 됩니다.
    a.set_text(e, &paths::title(), "Example (A)");
    a.set_text(e, &paths::url(), "https://a.example.com");
    a.create_entry(entry(NEW_A), EntryKind::Note);
    a.set_secret(entry(NEW_A), &paths::notes(), "test-secret-0002");
    b.set_secret(e, &paths::password(), "test-secret-0003");
    b.set_text(e, &paths::url(), "https://b.example.com");
    b.add_tag(e, "work");
    let b_stamp = VaultStamp::of(&b_dir.read_vault().unwrap().unwrap());
    b.save(&b_dir, Some(b_stamp)).unwrap();

    // 1. 파일 동기화 도구가 B의 파일을 A의 폴더로 옮깁니다. A의 저장은 거부되고 디스크는 그대로입니다.
    let incoming = b_dir.read_vault().unwrap().unwrap();
    overwrite_vault(&dir, &incoming);
    assert_eq!(a.save(&dir, Some(stamp)), Err(CoreError::VaultFileChanged));
    assert_eq!(dir.read_vault().unwrap().unwrap(), incoming);

    // 2. 다시 읽기. 같은 키 세대라 KDF 없이 헤더를 확인하고 엽니다.
    let disk = dir.read_vault().unwrap().unwrap();
    let file = VaultFile::insecure_parse_for_tests(&disk).unwrap();
    assert_eq!(file.header.key_ref(), a.key_ref());
    a.keys().verify_header(&file.header).unwrap();
    KeyHeader::check_same_generation(&a.unlocked.header, &file.header).unwrap();
    let theirs = a.reread(&disk).unwrap();

    // 병합 전 스냅샷.
    let snapshot = dir
        .save_snapshot(&a.unlocked, &body_bytes(&a.body))
        .unwrap();
    let pre_merge = a.body.clone();

    a.body.merge(&theirs).unwrap();
    // 파일 경로의 병합은 확인 벡터를 올리지 않습니다(두 쪽의 최댓값 그대로).
    assert_eq!(a.body.acks(), &acks_before);
    a.unlocked.accept_header(&file.header).unwrap();
    a.body.raise_min_app_version(APP);
    let saved = a.save(&dir, Some(VaultStamp::of(&disk))).unwrap();
    assert_eq!(VaultStamp::of(&dir.read_vault().unwrap().unwrap()), saved);
    // 저장 함수가 디스크 파일을 .bak으로 남겼습니다(B의 파일).
    assert_eq!(dir.read_backup().unwrap().unwrap(), incoming);

    // 3. 저장한 파일을 처음부터 비밀번호로 열어 확인합니다.
    let check = Device::open(&dir.read_vault().unwrap().unwrap(), install(3));
    assert_eq!(check.texts(e, &paths::title()), ["Example (A)"]);
    assert_eq!(
        check.texts(e, &paths::url()),
        ["https://a.example.com", "https://b.example.com"]
    );
    assert!(check.body.entry(&e).unwrap().has_conflict());
    assert_eq!(check.secrets(e, &paths::password()), ["test-secret-0003"]);
    assert_eq!(
        check.body.entry(&e).unwrap().tags().collect::<Vec<_>>(),
        ["work"]
    );
    assert_eq!(
        check.secrets(entry(NEW_A), &paths::notes()),
        ["test-secret-0002"]
    );

    // 병합 전 스냅샷이 남아 있고 이 기기의 병합 전 상태로 열립니다.
    assert_eq!(dir.snapshots().unwrap(), [snapshot]);
    let snap = dir.read_snapshot(&snapshot).unwrap().unwrap();
    assert_eq!(a.reread(&snap).unwrap(), pre_merge);

    // 자기가 쓴 파일을 다시 병합해도 같은 상태입니다.
    let mine = a.reread(&dir.read_vault().unwrap().unwrap()).unwrap();
    let before = a.body.clone();
    a.body.merge(&mine).unwrap();
    assert_eq!(a.body, before);
}
