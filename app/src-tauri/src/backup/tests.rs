//! 백업 내보내기·복원·가져오기 테스트. 임시 폴더와 테스트 전용 키체인 서비스만
//! 씁니다(실제 볼트 폴더를 건드리지 않음).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use passvault_core::{EntryId, KdfParams, SecretBytes};

use super::*;
use crate::attachment::StagedFile;
use crate::commands::edit::{delete_entry, ready, save_entry};
use crate::edit::{EntryEdit, KindName, SecretText};
use crate::state::EditSlot;
use crate::test_support::{MASTER, created, created_with_words, secret, try_unlock, unlock};

pub(super) const STORE: KdfStore = KdfStore::with_service("com.passvault.passvault.test.backup");
pub(super) const NOW: u64 = 1_765_152_000;

pub(super) fn none(_: u32, _: u32) {}

/// `restore_verify`와 같은 길: 검증하고, 열 수 없는 첨부가 없으면 이어서 마지막 확인입니다. 남긴 사본은 지금 볼트의 키도
/// 씁니다(명령과 같음).
pub(super) fn verified(
    dir: &VaultDir,
    pending: &mut PendingRestore,
    current: Option<&OpenVault>,
) -> Result<RestoreStep, CommandError> {
    let keys = current
        .filter(|_| pending.is_copy())
        .map(|open| &open.unlocked);
    match pending.verify(dir, keys, &none)? {
        Some(blobs) => Ok(blobs),
        None => pending.proceed(current),
    }
}

pub(super) fn blank(kind: KindName) -> EntryEdit {
    EntryEdit {
        id: None,
        kind,
        title: None,
        tags: None,
        username: None,
        url: None,
        password: None,
        notes: None,
        vars: None,
        env_paste: None,
        file: false,
    }
}

/// 로그인 항목 하나를 만들고 ID를 돌려줍니다.
pub(super) fn add_login(
    dir: &VaultDir,
    open: &mut OpenVault,
    slot: &mut EditSlot,
    title: &str,
) -> EntryId {
    let mut login = blank(KindName::Login);
    login.title = Some(title.into());
    login.password = Some(SecretText::new("test-password-0001"));
    let saved = save_entry(dir, open, slot, login).unwrap();
    vault_view::entry_id(&saved.id).unwrap()
}

/// 첨부 항목 하나를 만듭니다.
pub(super) fn add_file(
    dir: &VaultDir,
    open: &mut OpenVault,
    slot: &mut EditSlot,
    name: &str,
    bytes: &[u8],
) {
    slot.staged = Some(StagedFile {
        name: name.into(),
        bytes: SecretBytes::copy_from(&mut bytes.to_vec()),
    });
    let mut file = blank(KindName::File);
    file.title = Some(format!("{name} entry"));
    file.file = true;
    save_entry(dir, open, slot, file).unwrap();
}

/// 항목 둘과 첨부 둘이 있는 볼트.
pub(super) fn sample() -> (tempfile::TempDir, VaultDir, OpenVault) {
    let (tmp, dir) = created();
    let mut open = unlock(&dir);
    let mut slot = EditSlot::default();
    add_login(&dir, &mut open, &mut slot, "Example");
    add_file(&dir, &mut open, &mut slot, "a.txt", b"test-attachment-a");
    add_file(&dir, &mut open, &mut slot, "b.txt", b"test-attachment-b");
    (tmp, dir, open)
}

pub(super) fn export_to(dir: &VaultDir, open: &OpenVault, out: &Path) -> Exported {
    export(dir, open, out, NOW, &none).unwrap()
}

/// 빈 볼트 폴더(새 임시 폴더 안의 `PassVault`).
pub(super) fn empty_dir() -> (tempfile::TempDir, VaultDir) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = VaultDir::open(tmp.path().join("PassVault")).unwrap();
    (tmp, dir)
}

/// 통째 복원을 비밀번호까지 마치고 검증한 복원과 그 단계를 돌려줍니다.
fn whole_verified(dir: &VaultDir, bundle: &Path) -> (PendingRestore, RestoreStep) {
    let source = Source::open(bundle).unwrap();
    let (mut pending, step) = PendingRestore::begin(source, dir, STORE, None).unwrap();
    assert!(matches!(step, RestoreStep::Password { .. }), "{step:?}");
    assert_eq!(
        pending.password(STORE, secret(MASTER)),
        Ok(RestoreStep::Verify)
    );
    let step = verified(dir, &mut pending, None).unwrap();
    (pending, step)
}

/// 본문의 첨부 평문을 모두 열어 정렬해 돌려줍니다.
pub(super) fn attachments(dir: &VaultDir, open: &OpenVault) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    crate::edit::blob_files(&open.unlocked.keys, &open.body, &mut |id, size| {
        found.push((id, size));
    })
    .unwrap();
    let mut plain: Vec<Vec<u8>> = found
        .iter()
        .map(|(id, size)| {
            let file = dir.read_blob(id).unwrap().unwrap();
            open.unlocked
                .keys
                .open_blob(id, *size, &file)
                .unwrap()
                .expose(<[u8]>::to_vec)
        })
        .collect();
    plain.sort();
    plain
}

pub(super) fn titles(open: &OpenVault) -> Vec<String> {
    let mut titles: Vec<String> = open
        .body
        .entries()
        .map(|(id, _)| vault_view::title(&open.body, id))
        .collect();
    titles.sort();
    titles
}

/// 묶음을 항목 단위로 다시 씁니다(`edit`가 볼트 바이트와 블롭 목록을 고침).
fn rewrite(bundle: &Path, edit: impl FnOnce(&mut Vec<u8>, &mut Vec<(BlobId, Vec<u8>)>)) {
    let file = File::open(bundle).unwrap();
    let len = file.metadata().unwrap().len();
    let mut reader = BackupReader::new(&file, len).unwrap();
    reader.next_item().unwrap();
    let mut vault = reader.read_data().unwrap();
    let mut blobs = Vec::new();
    while let Some(item) = reader.next_item().unwrap() {
        let BackupEntry::Blob(id) = item.entry else {
            unreachable!()
        };
        blobs.push((id, reader.read_data().unwrap()));
    }
    edit(&mut vault, &mut blobs);
    blobs.sort_by_key(|(id, _)| *id);
    let mut writer = BackupWriter::new(Vec::new(), NOW, &vault).unwrap();
    for (id, data) in &blobs {
        writer.blob(id, data).unwrap();
    }
    fs::write(bundle, writer.finish().unwrap().0).unwrap();
}

fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// 완료 기준: 내보내고 빈 폴더에 통째 복원하면 같은 항목·첨부가 열립니다. 새 설치 ID, 임시 파일 없음, 사용자 전용 권한.
#[test]
fn export_then_whole_restore_opens_same_entries_and_attachments() {
    let (_tmp, dir, open) = sample();
    let out_dir = tempfile::tempdir().unwrap();
    let bundle = out_dir.path().join(default_name(NOW));
    let exported = export_to(&dir, &open, &bundle);
    assert_eq!(exported.entries, 3);
    assert!(exported.skipped.is_empty());
    assert_eq!(exported.size, fs::metadata(&bundle).unwrap().len());
    assert_eq!(names_in(out_dir.path()), [default_name(NOW)]);
    assert_eq!(default_name(NOW), "passvault-2025-12-08.passvault-backup");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&bundle).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // 묶음에는 vault.bak, device.json, 스냅샷이 없습니다: 볼트 + 블롭 둘.
    let file = File::open(&bundle).unwrap();
    let len = file.metadata().unwrap().len();
    let mut reader = BackupReader::new(&file, len).unwrap();
    let mut entries = Vec::new();
    while let Some(item) = reader.next_item().unwrap() {
        entries.push(item.entry);
    }
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0], BackupEntry::Vault);

    let (_tmp2, target) = empty_dir();
    let (pending, step) = whole_verified(&target, &bundle);
    assert_eq!(
        step,
        RestoreStep::Whole {
            file_name: default_name(NOW),
            created_at: NOW,
            entries: 3,
            attachments: 2,
        }
    );
    let (slot, done) = finish_whole(&target, STORE, pending, &none).unwrap();
    assert_eq!(done.kind, DoneKind::Restored);
    assert!(done.failed.is_empty());
    let Slot::Open(restored) = slot else {
        unreachable!("복원한 볼트가 열려야 합니다")
    };
    assert_eq!(titles(&restored), titles(&open));
    assert_eq!(attachments(&target, &restored), attachments(&dir, &open));
    // 디스크에서 다시 열어도 같고, 새 설치 ID의 device.json이 있습니다.
    let reopened = unlock(&target);
    assert_eq!(attachments(&target, &reopened), attachments(&dir, &open));
    let original = dir.read_device().unwrap();
    let new = target.read_device().unwrap().unwrap();
    assert_ne!(original.map(|s| *s.install_id()), Some(*new.install_id()));
    // 볼트가 생긴 폴더에는 다시 통째 복원하지 않습니다.
    let source = Source::open(&bundle).unwrap();
    assert_eq!(
        PendingRestore::begin(source, &target, STORE, None).err(),
        Some(CommandError::VaultExists)
    );
}

/// 확장 통로의 `ext/`(소켓, 토큰)는 볼트 폴더 안에 있지만 볼트 폴더 열기, 저장과 참조 없는 블롭 정리, 내보내기, 통째
/// 복원이 건드리지 않고 묶음에도 들어가지 않습니다.
#[cfg(unix)]
#[test]
fn ext_folder_is_left_alone() {
    use std::os::unix::fs::FileTypeExt;
    use std::os::unix::net::UnixListener;

    use passvault_host::identity::{EXT_DIR, SOCKET_FILE, TOKEN_FILE};

    const TOKEN: [u8; 32] = [0x5a; 32];
    let put_ext = |root: &Path| {
        let ext = root.join(EXT_DIR);
        fs::create_dir(&ext).unwrap();
        fs::write(ext.join(TOKEN_FILE), TOKEN).unwrap();
        UnixListener::bind(ext.join(SOCKET_FILE)).unwrap()
    };
    let untouched = |root: &Path| {
        let ext = root.join(EXT_DIR);
        assert_eq!(names_in(&ext), [SOCKET_FILE, TOKEN_FILE]);
        assert_eq!(fs::read(ext.join(TOKEN_FILE)).unwrap(), TOKEN);
        assert!(
            fs::symlink_metadata(ext.join(SOCKET_FILE))
                .unwrap()
                .file_type()
                .is_socket()
        );
    };

    let (_tmp, dir, mut open) = sample();
    let _listener = put_ext(dir.path());
    // 첨부 항목 하나를 지우면 저장 뒤 참조 없는 블롭을 정리합니다.
    let file_entry = open
        .body
        .entries()
        .find(|(_, entry)| entry.kind() == Some(passvault_crdt::EntryKind::File))
        .map(|(id, _)| *id)
        .unwrap();
    let mut slot = EditSlot::default();
    delete_entry(&dir, &mut open, &mut slot, file_entry).unwrap();
    untouched(dir.path());
    drop(VaultDir::open(dir.path()).unwrap());
    untouched(dir.path());

    let out_dir = tempfile::tempdir().unwrap();
    let bundle = out_dir.path().join(default_name(NOW));
    let exported = export_to(&dir, &open, &bundle);
    assert_eq!(exported.entries, 2);
    let bytes = fs::read(&bundle).unwrap();
    assert!(!bytes.windows(TOKEN.len()).any(|window| window == TOKEN));
    let file = File::open(&bundle).unwrap();
    let mut reader = BackupReader::new(&file, bytes.len() as u64).unwrap();
    let mut items = 0;
    while reader.next_item().unwrap().is_some() {
        items += 1;
    }
    // 볼트와 남은 블롭 하나뿐입니다.
    assert_eq!(items, 2);
    untouched(dir.path());

    let (_tmp2, target) = empty_dir();
    let _target_listener = put_ext(target.path());
    let (pending, _) = whole_verified(&target, &bundle);
    let (_, done) = finish_whole(&target, STORE, pending, &none).unwrap();
    assert_eq!(done.kind, DoneKind::Restored);
    untouched(target.path());
}

/// 볼트 폴더나 그 안에는 내보내지 않습니다. 쓰는 중 실패하면 임시 파일을 남기지 않습니다.
#[test]
fn export_refuses_vault_folder_and_cleans_temp() {
    let (_tmp, dir, open) = sample();
    for sub in ["", "blobs", "snapshots", "elsewhere"] {
        let folder = dir.path().join(sub);
        fs::create_dir_all(&folder).unwrap();
        assert_eq!(
            check_not_vault_folder(&dir, &folder.join("x.passvault-backup")),
            Err(CommandError::BackupInVaultFolder),
            "{sub}"
        );
    }
    let out = tempfile::tempdir().unwrap();
    assert_eq!(check_not_vault_folder(&dir, &out.path().join("x")), Ok(()));
    // 기대한 파일이 아니면 내보내지 않습니다.
    let mut stale = unlock(&dir);
    stale.expected = Some(VaultStamp::of(b"other"));
    let bundle = out.path().join("b.passvault-backup");
    assert_eq!(
        export(&dir, &stale, &bundle, NOW, &none),
        Err(CommandError::VaultChanged)
    );
    assert!(names_in(out.path()).is_empty());
    // 없는 폴더에는 쓰지 못하고 임시 파일도 남지 않습니다.
    assert_eq!(
        export(
            &dir,
            &open,
            &out.path().join("missing").join("b"),
            NOW,
            &none
        ),
        Err(CommandError::FileFailed)
    );
}

/// 열 수 없는 첨부는 넣지 않고 알립니다(`desktop-export-partial`).
#[test]
fn export_skips_unreadable_attachments() {
    let (_tmp, dir, open) = sample();
    let ids = dir.blob_ids().unwrap();
    // 한 블롭의 마지막 바이트를 바꿉니다(AEAD 실패), 다른 하나는 지웁니다.
    let first = dir
        .path()
        .join("blobs")
        .join(format!("{}.enc", ids[0].to_hex()));
    let mut bytes = fs::read(&first).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&first, bytes).unwrap();
    dir.remove_blob(&ids[1]).unwrap();
    let out = tempfile::tempdir().unwrap();
    let bundle = out.path().join("b.passvault-backup");
    let exported = export_to(&dir, &open, &bundle);
    assert_eq!(exported.skipped.len(), 2);
    let mut names: Vec<_> = exported
        .skipped
        .iter()
        .map(|s| s.file_name.as_str())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["a.txt", "b.txt"]);
    // 복원하면 첨부 둘이 실패로 나옵니다(빠진 블롭).
    let (_tmp2, target) = empty_dir();
    let (_, step) = whole_verified(&target, &bundle);
    let RestoreStep::Blobs {
        whole,
        failed,
        unreferenced,
    } = step
    else {
        unreachable!("{step:?}")
    };
    assert!(whole);
    assert_eq!(failed.len(), 2);
    assert_eq!(unreferenced, 0);
}

/// 블롭 한 바이트를 바꾸면 그 블롭만 실패, 참조 없는 블롭은 쓰지 않고 알림. 확인 뒤 볼트는 복원되고 실패한 블롭은
/// 쓰지 않습니다.
#[test]
fn whole_restore_with_failed_and_unreferenced_blobs() {
    let (_tmp, dir, open) = sample();
    let out = tempfile::tempdir().unwrap();
    let bundle = out.path().join("b.passvault-backup");
    export_to(&dir, &open, &bundle);
    let extra = BlobId::from_bytes([0xff; 16]);
    let mut broken = None;
    rewrite(&bundle, |_, blobs| {
        let (id, data) = &mut blobs[0];
        *data.last_mut().unwrap() ^= 1;
        broken = Some(*id);
        let copy = blobs[1].1.clone();
        blobs.push((extra, copy));
    });
    let (_tmp2, target) = empty_dir();
    let (mut pending, step) = whole_verified(&target, &bundle);
    let RestoreStep::Blobs {
        failed,
        unreferenced,
        ..
    } = step
    else {
        unreachable!("{step:?}")
    };
    assert_eq!(failed.len(), 1);
    assert_eq!(unreferenced, 1);
    assert!(matches!(
        pending.proceed(None),
        Ok(RestoreStep::Whole { attachments: 1, .. })
    ));
    let (slot, done) = finish_whole(&target, STORE, pending, &none).unwrap();
    assert_eq!(done.failed.len(), 1);
    assert!(matches!(slot, Slot::Open(_)));
    let written = target.blob_ids().unwrap();
    assert_eq!(written.len(), 1);
    assert!(!written.contains(&broken.unwrap()));
    assert!(!written.contains(&extra));
}

/// "검증 뒤 바뀜"과 도중 실패 때 남는 상태: 두 번째 읽기가 다르면 볼트 파일과 `device.json`을 쓰지
/// 않고 멈추며, 같은 폴더에 같은 묶음(고친 것)으로 다시 복원할 수 있습니다.
#[test]
fn whole_restore_stops_when_bundle_changes_after_verification() {
    let (_tmp, dir, open) = sample();
    let out = tempfile::tempdir().unwrap();
    let bundle = out.path().join("b.passvault-backup");
    export_to(&dir, &open, &bundle);
    let good = fs::read(&bundle).unwrap();
    type Change = fn(&mut Vec<u8>, &mut Vec<(BlobId, Vec<u8>)>);
    let changes: [Change; 2] = [
        |_, blobs| *blobs[1].1.last_mut().unwrap() ^= 1,
        |_, blobs| {
            blobs.pop();
        },
    ];
    for change in changes {
        fs::write(&bundle, &good).unwrap();
        let (_tmp2, target) = empty_dir();
        let (pending, step) = whole_verified(&target, &bundle);
        assert!(matches!(step, RestoreStep::Whole { .. }));
        // 같은 파일을 제자리에서 바꿉니다(핸들은 그대로, 이름 바꾸기 없이).
        let mut bytes = Vec::new();
        {
            let tmp_copy = out.path().join("copy");
            fs::write(&tmp_copy, &good).unwrap();
            rewrite(&tmp_copy, change);
            bytes.extend(fs::read(&tmp_copy).unwrap());
        }
        let handle = OpenOptions::new().write(true).open(&bundle).unwrap();
        handle.set_len(0).unwrap();
        drop(handle);
        fs::OpenOptions::new()
            .write(true)
            .open(&bundle)
            .unwrap()
            .write_all(&bytes)
            .unwrap();
        assert_eq!(
            finish_whole(&target, STORE, pending, &none).err(),
            Some(CommandError::BackupChanged)
        );
        assert_eq!(target.read_vault().unwrap(), None);
        assert!(target.read_device().unwrap().is_none());
        // 고친 묶음으로 다시 복원합니다. 남은 블롭은 바뀌거나 정리됩니다.
        fs::write(&bundle, &good).unwrap();
        let (pending, _) = whole_verified(&target, &bundle);
        let (slot, _) = finish_whole(&target, STORE, pending, &none).unwrap();
        let Slot::Open(restored) = slot else {
            unreachable!()
        };
        assert_eq!(attachments(&target, &restored), attachments(&dir, &open));
    }
    // 잘린 묶음은 검증 단계에서 묶음 전체 거부입니다.
    fs::write(&bundle, &good[..good.len() - 1]).unwrap();
    let (_tmp3, target) = empty_dir();
    let source = Source::open(&bundle).unwrap();
    let (mut pending, _) = PendingRestore::begin(source, &target, STORE, None).unwrap();
    pending.password(STORE, secret(MASTER)).unwrap();
    assert_eq!(
        verified(&target, &mut pending, None).err(),
        Some(CommandError::BackupInvalid)
    );
}

/// 완료 기준: 무거운 KDF는 확인 없이 Argon2를 돌리지 않습니다. 기준은 백업 볼트 ID의 `last_kdf`, 없으면 기본값.
#[test]
fn heavy_backup_needs_confirmation_before_password() {
    let (_tmp, dir, open) = sample();
    let out = tempfile::tempdir().unwrap();
    let bundle = out.path().join("b.passvault-backup");
    export_to(&dir, &open, &bundle);
    // 볼트 항목의 KDF 메모리를 1GiB로 바꿉니다(MAC은 맞지 않지만 확인은 Argon2 전).
    rewrite(&bundle, |vault, _| {
        let mut json: serde_json::Value = serde_json::from_slice(vault).unwrap();
        json["key_header"]["kdf"]["m_kib"] = serde_json::json!(1_048_576);
        *vault = serde_json::to_vec(&json).unwrap();
    });
    let (_tmp2, target) = empty_dir();
    let source = Source::open(&bundle).unwrap();
    let (mut pending, step) = PendingRestore::begin(source, &target, STORE, None).unwrap();
    assert_eq!(
        step,
        RestoreStep::Heavy {
            file_name: "b.passvault-backup".into(),
            memory_mib: 1024,
            baseline_mib: 256,
        }
    );
    // 확인 전에는 비밀번호를 받지 않습니다.
    assert_eq!(
        pending.password(STORE, secret(MASTER)),
        Err(CommandError::RestoreState)
    );
    assert!(matches!(
        pending.confirm_kdf(),
        Ok(RestoreStep::Password { .. })
    ));
    // 상한(1GiB)을 넘으면 열지 않습니다.
    rewrite(&bundle, |vault, _| {
        let mut json: serde_json::Value = serde_json::from_slice(vault).unwrap();
        json["key_header"]["kdf"]["m_kib"] = serde_json::json!(1_048_577);
        *vault = serde_json::to_vec(&json).unwrap();
    });
    assert_eq!(
        Source::open(&bundle).err(),
        Some(CommandError::BackupKdfOutOfRange)
    );
}

/// 틀린 비밀번호는 다시 입력할 수 있고, 복구 키로 연 통째 복원은 새 비밀번호로 저장합니다.
#[test]
fn wrong_password_then_recovery_and_new_password() {
    let (_tmp, dir, words) = created_with_words();
    let mut open = unlock(&dir);
    let mut slot = EditSlot::default();
    add_login(&dir, &mut open, &mut slot, "Example");
    let out = tempfile::tempdir().unwrap();
    let bundle = out.path().join("b.passvault-backup");
    export_to(&dir, &open, &bundle);
    let (_tmp2, target) = empty_dir();
    let source = Source::open(&bundle).unwrap();
    let (mut pending, _) = PendingRestore::begin(source, &target, STORE, None).unwrap();
    assert_eq!(
        pending.password(STORE, secret("wrong-password-0001")),
        Err(CommandError::UnlockFailed)
    );
    assert_eq!(
        pending.recovery(secret("abandon abandon")),
        Err(CommandError::RecoveryInvalid)
    );
    assert_eq!(
        pending.recovery(secret(&words)),
        Ok(RestoreStep::NewPassword)
    );
    let new = "new-horse-battery-0002";
    assert_eq!(
        pending.new_password(
            secret(new),
            secret("different-0002"),
            KdfParams::INSECURE_TEST_COST
        ),
        Err(CommandError::PasswordMismatch)
    );
    assert_eq!(
        pending.new_password(secret(new), secret(new), KdfParams::INSECURE_TEST_COST),
        Ok(RestoreStep::Verify)
    );
    assert!(matches!(
        verified(&target, &mut pending, None),
        Ok(RestoreStep::Whole { entries: 1, .. })
    ));
    finish_whole(&target, STORE, pending, &none).unwrap();
    assert!(try_unlock(&target, new).is_ok());
    assert_eq!(
        try_unlock(&target, MASTER).err(),
        Some(CommandError::UnlockFailed)
    );
}

/// 이전 볼트의 스냅샷이 남은 폴더는 묻고, 확인하면 스냅샷을 지우고 복원합니다(`desktop-restore-remnants`). 첨부만 남은
/// 폴더는 묻지 않습니다.
#[test]
fn remnants_ask_before_erasing_snapshots() {
    let (_tmp, dir, open) = sample();
    let out = tempfile::tempdir().unwrap();
    let bundle = out.path().join("b.passvault-backup");
    export_to(&dir, &open, &bundle);
    // 옛 볼트를 지우고 스냅샷과 블롭만 남깁니다.
    let (_tmp2, old) = created();
    let old_open = unlock(&old);
    old.save_snapshot(&old_open.unlocked, &old_open.unlocked.body)
        .unwrap();
    fs::remove_file(old.path().join("vault.passvault")).unwrap();
    if old.read_backup().unwrap().is_some() {
        fs::remove_file(old.path().join("vault.bak")).unwrap();
    }
    let source = Source::open(&bundle).unwrap();
    let (mut pending, step) = PendingRestore::begin(source, &old, STORE, None).unwrap();
    assert_eq!(step, RestoreStep::Remnants);
    assert!(matches!(
        pending.accept_remnants(STORE),
        Ok(RestoreStep::Password { .. })
    ));
    pending.password(STORE, secret(MASTER)).unwrap();
    verified(&old, &mut pending, None).unwrap();
    finish_whole(&old, STORE, pending, &none).unwrap();
    assert!(old.snapshots().unwrap().is_empty());
    let reopened = unlock(&old);
    assert_eq!(titles(&reopened), titles(&open));
    // 첨부만 남은 폴더는 묻지 않고 비밀번호로 갑니다.
    let (_tmp3, blobs_only) = sample_blobs_only();
    let source = Source::open(&bundle).unwrap();
    let (_, step) = PendingRestore::begin(source, &blobs_only, STORE, None).unwrap();
    assert!(matches!(step, RestoreStep::Password { .. }));
}

/// 첨부만 남은 볼트 폴더.
fn sample_blobs_only() -> (tempfile::TempDir, VaultDir) {
    let (tmp, dir, _open) = sample();
    fs::remove_file(dir.path().join("vault.passvault")).unwrap();
    let _ = fs::remove_file(dir.path().join("vault.bak"));
    (tmp, dir)
}

/// 다른 기기(같은 볼트, 다른 설치)에서 만든 백업을 합칩니다. 합친 뒤 병합 전 스냅샷이 남고, 지금 볼트에 없는 블롭만
/// 씁니다. 같은 백업을 다시 합치면 새로 더할 것이 없습니다.
#[test]
fn import_merges_backup_from_other_install() {
    let (tmp, dir, mut open) = sample();
    // 같은 볼트 폴더를 복사해 다른 기기처럼 씁니다(device.json을 지워 새 설치 ID).
    let other_root = tmp.path().join("Other");
    copy_dir(dir.path(), &other_root);
    fs::remove_file(other_root.join("device.json")).unwrap();
    let other = VaultDir::open(&other_root).unwrap();
    let mut theirs = unlock(&other);
    let mut their_slot = EditSlot::default();
    add_login(&other, &mut theirs, &mut their_slot, "From other device");
    add_file(
        &other,
        &mut theirs,
        &mut their_slot,
        "c.txt",
        b"test-attachment-c",
    );
    let out = tempfile::tempdir().unwrap();
    let bundle = out.path().join("b.passvault-backup");
    export_to(&other, &theirs, &bundle);

    let before_blobs = dir.blob_ids().unwrap();
    let source = Source::open(&bundle).unwrap();
    let (mut pending, step) = PendingRestore::begin(source, &dir, STORE, Some(&open)).unwrap();
    assert!(
        matches!(step, RestoreStep::Mode { .. }),
        "같은 볼트·같은 키 세대는 비밀번호를 묻지 않고 합치기·골라서 가져오기를 고르게 합니다"
    );
    assert_eq!(pending.choose(false), Ok(RestoreStep::Verify));
    let step = verified(&dir, &mut pending, Some(&open)).unwrap();
    assert_eq!(
        step,
        RestoreStep::Merge {
            added: 2,
            modified: 0,
            deleted: 0,
            titles: vec!["From other device".into(), "c.txt entry".into()],
        }
    );
    let mut slot = EditSlot::default();
    ready(&dir, &mut open, &mut slot).unwrap();
    let snapshots_before = dir.snapshots().unwrap().len();
    let done = finish_import(&dir, &mut open, pending, &none, &mut |dir, open, next| {
        crate::save::save(dir, open, next).map(drop)
    })
    .unwrap();
    assert_eq!(done.kind, DoneKind::Merged);
    assert_eq!(done.count, 2);
    assert_eq!(dir.snapshots().unwrap().len(), snapshots_before + 1);
    let after_blobs = dir.blob_ids().unwrap();
    assert_eq!(after_blobs.len(), before_blobs.len() + 1);
    let reopened = unlock(&dir);
    assert!(titles(&reopened).contains(&"From other device".to_owned()));
    assert_eq!(attachments(&dir, &reopened).len(), 3);
    // 헤더는 지금 것입니다(옛 비밀번호 wrap이 들어오지 않음).
    assert_eq!(reopened.unlocked.header, open.unlocked.header);

    // 같은 백업을 다시 합치면 새로 더할 것이 없습니다.
    let source = Source::open(&bundle).unwrap();
    let (mut pending, _) = PendingRestore::begin(source, &dir, STORE, Some(&open)).unwrap();
    pending.choose(false).unwrap();
    assert_eq!(
        verified(&dir, &mut pending, Some(&open)).err(),
        Some(CommandError::BackupNothingNew)
    );
}

/// 볼트 폴더에 이미 있는 블롭이 깨졌어도 합치기는 끝나고, 그 첨부는 바꾸지 않은 채 결과의 `failed`에
/// 나옵니다. 스냅샷은 한 번만 늘어납니다.
#[test]
fn import_with_broken_local_blob_reports_it() {
    let (tmp, dir, mut open) = sample();
    let other_root = tmp.path().join("Other");
    copy_dir(dir.path(), &other_root);
    fs::remove_file(other_root.join("device.json")).unwrap();
    let other = VaultDir::open(&other_root).unwrap();
    let mut theirs = unlock(&other);
    let mut their_slot = EditSlot::default();
    add_login(&other, &mut theirs, &mut their_slot, "From other device");
    let out = tempfile::tempdir().unwrap();
    let bundle = out.path().join("b.passvault-backup");
    export_to(&other, &theirs, &bundle);
    // 이 볼트의 첨부 블롭 하나를 깨뜨립니다(해석 실패), 다른 하나는 내용만 바꿉니다(AEAD 실패).
    let ids = dir.blob_ids().unwrap();
    let path = |id: &BlobId| {
        dir.path()
            .join("blobs")
            .join(format!("{}.enc", id.to_hex()))
    };
    fs::write(path(&ids[0]), b"broken").unwrap();
    let mut bytes = fs::read(path(&ids[1])).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(path(&ids[1]), &bytes).unwrap();

    let source = Source::open(&bundle).unwrap();
    let (mut pending, _) = PendingRestore::begin(source, &dir, STORE, Some(&open)).unwrap();
    pending.choose(false).unwrap();
    assert!(matches!(
        verified(&dir, &mut pending, Some(&open)),
        Ok(RestoreStep::Merge { added: 1, .. })
    ));
    let mut slot = EditSlot::default();
    ready(&dir, &mut open, &mut slot).unwrap();
    let snapshots_before = dir.snapshots().unwrap().len();
    let done = finish_import(&dir, &mut open, pending, &none, &mut |dir, open, next| {
        crate::save::save(dir, open, next).map(drop)
    })
    .unwrap();
    assert_eq!(done.kind, DoneKind::Merged);
    assert_eq!(done.count, 1);
    let mut names: Vec<_> = done.failed.iter().map(|f| f.file_name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, ["a.txt", "b.txt"]);
    assert_eq!(dir.snapshots().unwrap().len(), snapshots_before + 1);
    // 이미 있는 블롭은 바꾸지 않았습니다.
    assert_eq!(fs::read(path(&ids[0])).unwrap(), b"broken");
    assert_eq!(fs::read(path(&ids[1])).unwrap(), bytes);
    assert!(titles(&unlock(&dir)).contains(&"From other device".to_owned()));
}

pub(super) fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target: PathBuf = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// 다른 볼트의 백업은 합치지 않고 백업의 비밀번호로 연 뒤 골라서 가져오기로 갑니다. 고르기를 묻지 않습니다.
#[test]
fn import_other_vault_asks_password_then_pick() {
    let (_tmp, dir, open) = sample();
    let (_tmp2, other) = created();
    let other_open = unlock(&other);
    let out = tempfile::tempdir().unwrap();
    let bundle = out.path().join("b.passvault-backup");
    export_to(&other, &other_open, &bundle);
    let source = Source::open(&bundle).unwrap();
    let (mut pending, step) = PendingRestore::begin(source, &dir, STORE, Some(&open)).unwrap();
    assert!(matches!(step, RestoreStep::Password { .. }), "{step:?}");
    assert_eq!(
        pending.password(STORE, secret(MASTER)),
        Ok(RestoreStep::Verify)
    );
    assert!(matches!(
        verified(&dir, &mut pending, Some(&open)),
        Ok(RestoreStep::Pick {
            reason: PickReason::OtherVault,
            copy: false,
            ..
        })
    ));
}

/// 혼자 쓰는 볼트의 정리 뒤, 정리 기준선 이전 사본인 오래된 백업은 자동으로 합치지 않습니다(골라서 가져오기 대상).
#[test]
fn solo_vault_old_backup_is_before_baseline() {
    let (_tmp, dir, mut open) = sample();
    let mut slot = EditSlot::default();
    let out = tempfile::tempdir().unwrap();
    let bundle = out.path().join("old.passvault-backup");
    export_to(&dir, &open, &bundle);
    // 백업 뒤 항목을 지우고 몇 번 저장해 정리 기준선을 백업의 clock 위로 올립니다.
    let doomed = add_login(&dir, &mut open, &mut slot, "Doomed");
    delete_entry(&dir, &mut open, &mut slot, doomed).unwrap();
    add_login(&dir, &mut open, &mut slot, "Later 1");
    add_login(&dir, &mut open, &mut slot, "Later 2");
    assert!(
        !open.body.gc_baseline().is_empty(),
        "혼자 쓰는 볼트는 저장할 때 정리합니다"
    );
    let source = Source::open(&bundle).unwrap();
    let (mut pending, _) = PendingRestore::begin(source, &dir, STORE, Some(&open)).unwrap();
    pending.choose(false).unwrap();
    // 합치기를 골라도 골라서 가져오기로 보냅니다.
    let Ok(RestoreStep::Pick { reason, rows, .. }) = verified(&dir, &mut pending, Some(&open))
    else {
        unreachable!("기준선 이전 사본은 고르기 목록입니다")
    };
    assert_eq!(reason, PickReason::BeforeBaseline);
    // 백업의 항목은 지금 볼트에도 그대로 있습니다(같은 항목).
    assert!(
        rows.iter()
            .all(|row| row.status == pick::PickStatus::Same && !row.picked)
    );
}

/// 깨진 `vault.passvault` 대신 좋은 `vault.bak`으로 열고, 첫 저장 전에 깨진 파일을 다른 이름으로 남깁니다.
/// `.bak`은 그대로입니다.
#[test]
fn damaged_vault_opens_from_bak_and_is_set_aside_on_save() {
    let (_tmp, dir, mut open) = sample();
    let mut slot = EditSlot::default();
    let bak = dir.read_backup().unwrap().expect(".bak이 있어야 합니다");
    // vault.passvault의 본문을 깨뜨립니다(해석은 되고 인증이 실패).
    let vault_path = dir.path().join("vault.passvault");
    let mut json: serde_json::Value =
        serde_json::from_slice(&fs::read(&vault_path).unwrap()).unwrap();
    let ct = json["data"]["ct"].as_str().unwrap().to_owned();
    let flipped = if ct.starts_with('A') { "B" } else { "A" };
    json["data"]["ct"] = serde_json::json!(format!("{flipped}{}", &ct[1..]));
    fs::write(&vault_path, serde_json::to_vec(&json).unwrap()).unwrap();
    let broken = fs::read(&vault_path).unwrap();
    drop(open);

    let master = passvault_core::MasterPassword::new(secret(MASTER)).unwrap();
    let (slot_opened, result) = unlock::unlock_with_password(&dir, STORE, master, None).unwrap();
    assert_eq!(
        result,
        unlock::UnlockResult::Unlocked {
            settings_rejected: false,
            from_backup: true,
            set_aside: true,
        }
    );
    let Slot::Open(reopened) = slot_opened else {
        unreachable!()
    };
    open = *reopened;
    assert_eq!(open.expected, None);
    // 틀린 비밀번호는 .bak으로 넘어가지 않습니다.
    let wrong = passvault_core::MasterPassword::new(secret("wrong-password-0001")).unwrap();
    assert_eq!(
        unlock::unlock_with_password(&dir, STORE, wrong, None).err(),
        Some(CommandError::UnlockFailed)
    );
    // 내보내기(먼저 저장) 대신 쓰기 명령의 첫 저장이 깨진 파일을 남기고 새 파일을 씁니다.
    add_login(&dir, &mut open, &mut slot, "After repair");
    let names = names_in(dir.path());
    let aside: Vec<&String> = names
        .iter()
        .filter(|n| n.starts_with("vault.rejected-"))
        .collect();
    assert_eq!(aside.len(), 1);
    assert_eq!(fs::read(dir.path().join(aside[0])).unwrap(), broken);
    assert_eq!(dir.read_backup().unwrap().unwrap(), bak);
    let again = unlock(&dir);
    assert!(titles(&again).contains(&"After repair".to_owned()));
}

/// `vault.bak`으로만 연 볼트는 내보내기 전에 저장해 `vault.passvault`를 만든 뒤 그 파일을 넣습니다.
#[test]
fn export_from_bak_only_vault_saves_first() {
    let (_tmp, dir, open) = sample();
    let titles_before = titles(&open);
    drop(open);
    fs::rename(
        dir.path().join("vault.passvault"),
        dir.path().join("vault.bak"),
    )
    .unwrap();
    let mut open = unlock(&dir);
    assert_eq!(open.expected, None);
    let mut slot = EditSlot::default();
    let out = tempfile::tempdir().unwrap();
    let bundle = out.path().join("b.passvault-backup");
    assert_eq!(
        export(&dir, &open, &bundle, NOW, &none),
        Err(CommandError::VaultChanged)
    );
    save_before_export(&dir, &mut open, &mut slot).unwrap();
    assert!(dir.read_vault().unwrap().is_some());
    assert_eq!(export_to(&dir, &open, &bundle).entries, 3);
    let (_tmp2, target) = empty_dir();
    let (pending, _) = whole_verified(&target, &bundle);
    let (slot, _) = finish_whole(&target, STORE, pending, &none).unwrap();
    let Slot::Open(restored) = slot else {
        unreachable!()
    };
    assert_eq!(titles(&restored), titles_before);
}

/// FIFO, 폴더, 백업이 아닌 파일은 읽기 전에(FIFO는 여는 데서 멈추지 않고) 거부합니다.
#[test]
fn non_regular_and_non_backup_files_are_rejected() {
    let out = tempfile::tempdir().unwrap();
    assert_eq!(
        Source::open(out.path()).err(),
        Some(CommandError::BackupInvalid)
    );
    let text = out.path().join("notes.txt");
    fs::write(&text, b"not a backup").unwrap();
    assert_eq!(Source::open(&text).err(), Some(CommandError::BackupInvalid));
    assert_eq!(
        Source::open(&out.path().join("missing")).err(),
        Some(CommandError::FileFailed)
    );
    // 장치 파일(일반 파일 아님)도 읽지 않고 거부합니다.
    #[cfg(unix)]
    assert_eq!(
        Source::open(Path::new("/dev/null")).err(),
        Some(CommandError::BackupInvalid)
    );
}

/// FIFO는 여는 데서 멈추지 않고 일반 파일이 아니어서 거부합니다. 외부 프로그램을 실행하지 않는
/// 규칙(clippy)과 `unsafe` 허용 목록 때문에 FIFO는 테스트 밖에서 만듭니다.
///
/// `mkfifo /tmp/pv-fifo && PASSVAULT_TEST_FIFO=/tmp/pv-fifo cargo test -p passvault-app --lib fifo -- --ignored`
#[test]
#[ignore = "FIFO를 밖에서 만들어 경로를 넘김"]
fn fifo_is_rejected_without_blocking() {
    let path = std::env::var_os("PASSVAULT_TEST_FIFO").expect("PASSVAULT_TEST_FIFO");
    assert_eq!(
        Source::open(Path::new(&path)).err(),
        Some(CommandError::BackupInvalid)
    );
}

/// 진행 알림은 0부터 전체 첨부 수까지 오릅니다.
#[test]
fn progress_counts_attachments() {
    let (_tmp, dir, open) = sample();
    let out = tempfile::tempdir().unwrap();
    let seen = std::cell::RefCell::new(Vec::new());
    let record = |done, total| seen.borrow_mut().push((done, total));
    export(&dir, &open, &out.path().join("b"), NOW, &record).unwrap();
    assert_eq!(*seen.borrow(), [(0, 2), (1, 2), (2, 2)]);
}

#[test]
fn civil_dates() {
    assert_eq!(default_name(0), "passvault-1970-01-01.passvault-backup");
    assert_eq!(
        default_name(951_782_400),
        "passvault-2000-02-29.passvault-backup"
    );
    assert_eq!(
        default_name(1_798_675_200),
        "passvault-2026-12-31.passvault-backup"
    );
}

/// 완료 기준: 다른 창이나 잠근 뒤의 요청은 거부합니다. 잠그면 진행 중인 복원(연 백업의 키)을 버립니다.
#[test]
fn other_window_and_lock_drop_restore() {
    use crate::state::AppState;
    let (_tmp, dir, open) = sample();
    let out = tempfile::tempdir().unwrap();
    let bundle = out.path().join("b.passvault-backup");
    export_to(&dir, &open, &bundle);
    let root = tempfile::tempdir().unwrap();
    let state = AppState::new(root.path().join("PassVault"));
    // 창이 붙기 전에는 받지 않습니다.
    assert_eq!(
        state.begin_restore("main").err(),
        Some(CommandError::RestoreState)
    );
    state.attach_window("main");
    let (epoch, open_vault) = state.begin_restore("main").unwrap();
    assert!(!open_vault);
    let (pending, _) = state
        .with_dir(|target| PendingRestore::begin(Source::open(&bundle)?, target, STORE, None))
        .unwrap();
    state.put_restore(epoch, Box::new(pending));
    // 다른 창은 꺼내지 못합니다.
    assert_eq!(state.take_restore("main-1").err().map(|_| ()), Some(()));
    let (pending, epoch) = state.take_restore("main").unwrap();
    // 꺼낸 동안 잠그면 돌려놓지 않습니다.
    state.lock();
    state.put_restore(epoch, pending);
    state.attach_window("main-1");
    assert_eq!(state.take_restore("main-1").err().map(|_| ()), Some(()));
    // 잠그면 세션에 둔 복원도 버립니다.
    let (epoch, _) = state.begin_restore("main-1").unwrap();
    let (pending, _) = state
        .with_dir(|target| PendingRestore::begin(Source::open(&bundle)?, target, STORE, None))
        .unwrap();
    state.put_restore(epoch, Box::new(pending));
    state.lock();
    state.attach_window("main-2");
    assert_eq!(state.take_restore("main-2").err().map(|_| ()), Some(()));
}

/// 내보내기·통째 복원 시간: 항목 2만 개(그중 첨부 5개, 각 1MiB) 볼트.
///
/// `cargo test --release -p passvault-app --lib backup::tests::backup_cost -- --ignored --nocapture`
#[test]
#[ignore = "측정용(최적화 빌드로 따로 돌림)"]
#[allow(clippy::print_stdout, reason = "잰 시간을 출력함")]
fn backup_cost() {
    use std::time::Instant;

    use passvault_crdt::EntryKind;

    use crate::edit::Writer;

    let (_tmp, dir) = created();
    let mut open = unlock(&dir);
    let mut slot = EditSlot::default();
    let install = ready(&dir, &mut open, &mut slot).unwrap();
    let mut body = open.body.clone();
    {
        let w = Writer {
            keys: &open.unlocked.keys,
            install,
            now: NOW,
        };
        // 첨부 항목 5개와 합쳐 항목 상한(2만 개)을 채웁니다.
        for n in 0..20_000 - 5 {
            let id = EntryId::random().unwrap();
            body.create_entry(id, EntryKind::Login, install, NOW, &w.keys.content_hasher())
                .unwrap();
            for (path, value) in [
                (paths::title(), format!("Example {n}")),
                (paths::username(), format!("dev{n}@example.com")),
                (paths::url(), format!("https://example.com/{n}")),
            ] {
                let dot = body.next_dot(install).unwrap();
                body.set_text(id, &path, dot, &value, NOW, &w.keys.content_hasher())
                    .unwrap();
            }
            let mut edit = EntryEdit::for_cost_test(id);
            crate::edit::apply(&w, &mut body, &mut edit, None).unwrap();
        }
    }
    crate::save::save(&dir, &mut open, body).unwrap();
    for n in 0..5 {
        add_file(
            &dir,
            &mut open,
            &mut slot,
            &format!("f{n}.bin"),
            &vec![n as u8; 1 << 20],
        );
    }
    let out = tempfile::tempdir().unwrap();
    let bundle = out.path().join("b.passvault-backup");
    let t = Instant::now();
    let exported = export_to(&dir, &open, &bundle);
    println!(
        "내보내기: {:?}, 묶음 {} 바이트, 항목 {}",
        t.elapsed(),
        exported.size,
        exported.entries
    );
    let (_tmp2, target) = empty_dir();
    let t = Instant::now();
    let (pending, _) = whole_verified(&target, &bundle);
    println!(
        "복원 검증(비밀번호·블롭 확인, 테스트 KDF): {:?}",
        t.elapsed()
    );
    let t = Instant::now();
    finish_whole(&target, STORE, pending, &none).unwrap();
    println!(
        "통째 복원 쓰기(두 번째 읽기·블롭·device.json·저장·열기): {:?}",
        t.elapsed()
    );
}
