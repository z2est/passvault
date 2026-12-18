//! 공개 API: 볼트 폴더 저장 [`VaultDir`]의 키 없이 볼 수 있는 부분.
//! 링크 거부, 권한, 읽기 크기 상한, 블롭 이름, 남은 임시 파일 정리입니다.
//!
//! 저장·`.bak`·장애 흉내·키 교체·스냅샷처럼 키가 필요한 테스트는 `src/storage/tests.rs`에 있습니다.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 코드"
)]

use std::fs;
use std::path::Path;

use passvault_core::limits::{MAX_BLOB_FILE, MAX_DEVICE_FILE, MAX_VAULT_FILE};
use passvault_core::{BlobFile, BlobId, CoreError, SignedSettings, VaultDir};
use tempfile::TempDir;

const BLOB_HEX: &str = "0123456789abcdef0123456789abcdef";
const TEMP_SUFFIX: &str = ".tmp-0123456789abcdef";

/// 키 없이 만든, 머리 모양만 맞는 블롭 파일(epoch 1, 태그 자리 16바이트).
fn blob_file() -> BlobFile {
    let mut bytes = b"PVBLOB\x00\x01".to_vec();
    bytes.extend_from_slice(&1u64.to_be_bytes());
    bytes.extend_from_slice(&[0x11; 16]);
    bytes.extend_from_slice(&[0x22; 24]);
    bytes.extend_from_slice(&[0x33; 16]);
    BlobFile::parse(bytes).unwrap()
}

/// MAC을 검증하지 않고 해석만 되는 `device.json`.
fn device() -> SignedSettings {
    let json = format!(
        concat!(
            r#"{{"install_id":"{id}","vault_id":"{id}","epoch":1,"key_id":"{id}","#,
            r#""settings_counter":1,"settings":{{}},"settings_mac":"{mac}="}}"#
        ),
        id = BLOB_HEX,
        mac = "A".repeat(43)
    );
    SignedSettings::parse(json.as_bytes()).unwrap()
}

fn new_dir() -> (TempDir, VaultDir) {
    let tmp = TempDir::new().unwrap();
    let dir = VaultDir::open(tmp.path().join("vault")).unwrap();
    (tmp, dir)
}

fn blob_id() -> BlobId {
    BlobId::from_hex(BLOB_HEX).unwrap()
}

/// `path`를 `len`바이트로 만듭니다(내용 없는 희소 파일).
fn sized(path: &Path, len: usize) {
    fs::File::create(path).unwrap().set_len(len as u64).unwrap();
}

#[test]
fn open_creates_only_the_last_folder() {
    let tmp = TempDir::new().unwrap();
    assert!(matches!(
        VaultDir::open(tmp.path().join("missing/vault")),
        Err(CoreError::Io(std::io::ErrorKind::NotFound))
    ));
    let dir = VaultDir::open(tmp.path().join("vault")).unwrap();
    assert!(dir.path().is_dir());
    assert_eq!(dir.read_vault().unwrap(), None);
    assert_eq!(dir.read_backup().unwrap(), None);
    assert!(dir.read_device().unwrap().is_none());
    assert_eq!(dir.read_blob(&blob_id()).unwrap(), None);
    assert_eq!(dir.blob_ids().unwrap(), Vec::new());
    assert_eq!(dir.snapshots().unwrap(), Vec::new());
    dir.write_device(&device()).unwrap();
    assert_eq!(dir.read_device().unwrap().unwrap(), device());
    // 다시 열어도 됩니다.
    VaultDir::open(dir.path()).unwrap();
    // 폴더가 아닌 경로는 거부합니다.
    fs::write(tmp.path().join("file"), b"x").unwrap();
    assert!(matches!(
        VaultDir::open(tmp.path().join("file")),
        Err(CoreError::UnsafePath)
    ));
}

#[test]
fn n6_reads_over_the_limit_are_too_large() {
    let (_tmp, dir) = new_dir();
    let root = dir.path().to_path_buf();
    let large = |limit: usize| CoreError::TooLarge {
        limit: limit as u64,
    };

    sized(&root.join("vault.passvault"), MAX_VAULT_FILE + 1);
    assert_eq!(dir.read_vault(), Err(large(MAX_VAULT_FILE)));
    sized(&root.join("vault.bak"), MAX_VAULT_FILE + 1);
    assert_eq!(dir.read_backup(), Err(large(MAX_VAULT_FILE)));
    sized(&root.join("device.json"), MAX_DEVICE_FILE + 1);
    assert!(matches!(dir.read_device(), Err(e) if e == large(MAX_DEVICE_FILE)));

    dir.write_blob(&blob_id(), &blob_file()).unwrap();
    let blob_path = root.join("blobs").join(format!("{BLOB_HEX}.enc"));
    sized(&blob_path, MAX_BLOB_FILE + 1);
    assert_eq!(dir.read_blob(&blob_id()), Err(large(MAX_BLOB_FILE)));
    // 상한과 같으면 읽습니다(내용은 블롭 해석에서 거부).
    sized(&blob_path, MAX_BLOB_FILE);
    assert_eq!(
        dir.read_blob(&blob_id()),
        Err(CoreError::Malformed("blob.magic"))
    );

    let snaps = root.join("snapshots");
    fs::create_dir(&snaps).unwrap();
    sized(
        &snaps.join(format!("00000000000000000001-{BLOB_HEX}.passvault")),
        MAX_VAULT_FILE + 1,
    );
    let id = dir.snapshots().unwrap()[0];
    assert_eq!(dir.read_snapshot(&id), Err(large(MAX_VAULT_FILE)));
}

#[test]
fn n7_blob_names() {
    let (_tmp, dir) = new_dir();
    // 블롭 ID는 소문자 16진수 32자리만 받습니다.
    for bad in [
        "0123456789ABCDEF0123456789ABCDEF",
        "0123456789abcdef0123456789abcde",
        "../../../../../../../../../../..",
        "0123456789abcdef0123456789abcdef.enc",
        "",
    ] {
        assert!(BlobId::from_hex(bad).is_err(), "{bad}");
    }

    let id = blob_id();
    dir.write_blob(&id, &blob_file()).unwrap();
    let blobs = dir.path().join("blobs");
    assert_eq!(
        fs::read(blobs.join(format!("{BLOB_HEX}.enc"))).unwrap(),
        blob_file().as_bytes()
    );
    assert_eq!(dir.read_blob(&id).unwrap().unwrap(), blob_file());

    // 목록은 이름이 정확한 일반 파일만 셉니다.
    // macOS 기본 파일 시스템은 대소문자를 가리지 않으므로 위 ID와 겹치지 않는 값을 씁니다.
    for name in [
        "ABCDEFABCDEFABCDEFABCDEFABCDEFAB.enc",
        "0123456789abcdef0123456789abcde.enc",
        "0123456789abcdef0123456789abcdef.bin",
        "0123456789abcdef0123456789abcdef.enc.bak",
        "0123456789abcdef0123456789abcdef",
        "..enc",
    ] {
        fs::write(blobs.join(name), b"x").unwrap();
    }
    fs::create_dir(blobs.join("11111111111111111111111111111111.enc")).unwrap();
    assert_eq!(dir.blob_ids().unwrap(), vec![id]);
}

#[test]
fn leftover_temp_files_are_removed_on_open() {
    let (_tmp, dir) = new_dir();
    let root = dir.path().to_path_buf();
    dir.write_blob(&blob_id(), &blob_file()).unwrap();
    let blobs = root.join("blobs");
    let snaps = root.join("snapshots");
    fs::create_dir(&snaps).unwrap();

    let ours = [
        root.join(format!("vault.passvault{TEMP_SUFFIX}")),
        root.join(format!("vault.bak{TEMP_SUFFIX}")),
        root.join(format!("device.json{TEMP_SUFFIX}")),
        blobs.join(format!("{BLOB_HEX}.enc{TEMP_SUFFIX}")),
        snaps.join(format!(
            "00000000000000000001-{BLOB_HEX}.passvault{TEMP_SUFFIX}"
        )),
    ];
    let others = [
        // macOS 기본 파일 시스템은 대소문자를 가리지 않으므로 위 이름과 겹치지 않게 둡니다.
        root.join("notes.tmp-0123456789ABCDEF"),
        root.join("vault.passvault.tmp-0123"),
        root.join(".tmp-0123456789abcdef"),
        root.join("notes.txt"),
    ];
    for p in ours.iter().chain(&others) {
        fs::write(p, b"partial").unwrap();
    }
    let temp_dir = root.join(format!("x{TEMP_SUFFIX}"));
    fs::create_dir(&temp_dir).unwrap();

    VaultDir::open(&root).unwrap();
    for p in &ours {
        assert!(!p.exists(), "{p:?}");
    }
    for p in &others {
        assert!(p.exists(), "{p:?}");
    }
    assert!(temp_dir.is_dir());
    assert!(blobs.join(format!("{BLOB_HEX}.enc")).exists());
}

#[cfg(unix)]
mod unix {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn new_folders_and_files_are_user_only() {
        let (_tmp, dir) = new_dir();
        let root = dir.path().to_path_buf();
        assert_eq!(mode(&root), 0o700);
        dir.write_device(&device()).unwrap();
        dir.write_blob(&blob_id(), &blob_file()).unwrap();
        assert_eq!(mode(&root.join("device.json")), 0o600);
        assert_eq!(mode(&root.join("blobs")), 0o700);
        assert_eq!(
            mode(&root.join("blobs").join(format!("{BLOB_HEX}.enc"))),
            0o600
        );
        assert_eq!(dir.read_device().unwrap().unwrap(), device());
    }

    #[test]
    fn wide_folders_are_narrowed() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("vault");
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join("blobs")).unwrap();
        fs::create_dir(root.join("snapshots")).unwrap();
        for p in [&root, &root.join("blobs"), &root.join("snapshots")] {
            fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let dir = VaultDir::open(&root).unwrap();
        assert_eq!(mode(&root), 0o700);
        assert_eq!(mode(&root.join("blobs")), 0o700);
        assert_eq!(mode(&root.join("snapshots")), 0o700);
        // 쓸 때도 다시 좁힙니다.
        fs::set_permissions(root.join("blobs"), fs::Permissions::from_mode(0o777)).unwrap();
        dir.write_blob(&blob_id(), &blob_file()).unwrap();
        assert_eq!(mode(&root.join("blobs")), 0o700);
    }

    #[test]
    fn links_are_rejected() {
        let tmp = TempDir::new().unwrap();
        let elsewhere = tmp.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        fs::write(elsewhere.join("file"), b"{}").unwrap();

        // 볼트 폴더 자체.
        let link = tmp.path().join("link");
        symlink(&elsewhere, &link).unwrap();
        assert!(matches!(VaultDir::open(&link), Err(CoreError::UnsafePath)));

        // 하위 폴더.
        let root = tmp.path().join("vault");
        let dir = VaultDir::open(&root).unwrap();
        symlink(&elsewhere, root.join("blobs")).unwrap();
        assert_eq!(
            dir.write_blob(&blob_id(), &blob_file()),
            Err(CoreError::UnsafePath)
        );
        assert_eq!(dir.read_blob(&blob_id()), Err(CoreError::UnsafePath));
        assert_eq!(dir.blob_ids(), Err(CoreError::UnsafePath));
        assert!(matches!(VaultDir::open(&root), Err(CoreError::UnsafePath)));
        fs::remove_file(root.join("blobs")).unwrap();
        symlink(&elsewhere, root.join("snapshots")).unwrap();
        assert_eq!(dir.snapshots(), Err(CoreError::UnsafePath));
        fs::remove_file(root.join("snapshots")).unwrap();
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 1);

        // 파일.
        for name in ["vault.passvault", "vault.bak", "device.json"] {
            symlink(elsewhere.join("file"), root.join(name)).unwrap();
        }
        assert_eq!(dir.read_vault(), Err(CoreError::UnsafePath));
        assert_eq!(dir.read_backup(), Err(CoreError::UnsafePath));
        assert!(matches!(dir.read_device(), Err(CoreError::UnsafePath)));
        dir.write_blob(&blob_id(), &blob_file()).unwrap();
        let blob = root.join("blobs").join(format!("{BLOB_HEX}.enc"));
        fs::remove_file(&blob).unwrap();
        symlink(elsewhere.join("file"), &blob).unwrap();
        assert_eq!(dir.read_blob(&blob_id()), Err(CoreError::UnsafePath));
        assert_eq!(dir.blob_ids().unwrap(), Vec::new());

        // 일반 파일 자리의 폴더.
        fs::remove_file(root.join("vault.passvault")).unwrap();
        fs::create_dir(root.join("vault.passvault")).unwrap();
        assert_eq!(dir.read_vault(), Err(CoreError::UnsafePath));
        assert_eq!(dir.set_aside_vault(), Err(CoreError::UnsafePath));

        // 쓰기는 링크를 따라가지 않고 링크 자체를 바꿉니다.
        dir.write_device(&device()).unwrap();
        assert!(
            !fs::symlink_metadata(root.join("device.json"))
                .unwrap()
                .is_symlink()
        );
        assert_eq!(fs::read(elsewhere.join("file")).unwrap(), b"{}");
    }

    #[test]
    fn replaced_folder_is_rejected() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("vault");
        let dir = VaultDir::open(&root).unwrap();
        fs::rename(&root, tmp.path().join("moved")).unwrap();
        fs::create_dir(&root).unwrap();
        assert_eq!(dir.read_vault(), Err(CoreError::UnsafePath));
        assert_eq!(dir.write_device(&device()), Err(CoreError::UnsafePath));
        fs::remove_dir(&root).unwrap();
        symlink(tmp.path().join("moved"), &root).unwrap();
        assert_eq!(dir.read_vault(), Err(CoreError::UnsafePath));
    }
}
