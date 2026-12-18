//! 골라서 가져오기 테스트. 임시 폴더와 테스트 전용
//! 키체인 서비스만 씁니다.

use std::fs;
use std::path::Path;

use passvault_core::{EntryId, KdfParams};

use super::tests::{
    NOW, STORE, add_file, add_login, attachments, export_to, none, sample, titles, verified,
};
use super::*;
use crate::commands::edit::{delete_entry, ready};
use crate::pick::PickStatus;
use crate::state::EditSlot;
use crate::test_support::{MASTER, created, secret, unlock};

/// `restore_import`와 같은 길: 쓰기 준비(설치 ID) 뒤 고른 항목을 가져와 저장합니다.
fn import(
    dir: &VaultDir,
    open: &mut OpenVault,
    pending: PendingRestore,
    ids: &[String],
) -> Result<RestoreDone, CommandError> {
    let mut slot = EditSlot::default();
    let install = ready(dir, open, &mut slot)?;
    finish_pick(
        dir,
        open,
        pending,
        ids,
        install,
        NOW,
        &none,
        &mut |dir, open, next| {
            crate::save::save(dir, open, next)?;
            crate::save::cleanup(dir, open);
            Ok(())
        },
    )
}

/// 고르기 목록 단계의 줄들입니다.
fn rows_of(step: &RestoreStep) -> &[PickRow] {
    match step {
        RestoreStep::Pick { rows, .. } => rows,
        other => unreachable!("고르기 목록이어야 합니다: {other:?}"),
    }
}

/// 제목으로 줄을 찾습니다.
fn row<'a>(rows: &'a [PickRow], title: &str) -> &'a PickRow {
    rows.iter()
        .find(|row| row.title.as_deref() == Some(title))
        .unwrap_or_else(|| unreachable!("{title} 줄이 없습니다"))
}

/// 다른 볼트의 백업을 비밀번호로 열어 고르기 목록까지 갑니다.
fn other_vault_pick(
    dir: &VaultDir,
    open: &OpenVault,
    bundle: &Path,
) -> (PendingRestore, RestoreStep) {
    let source = Source::open(bundle).unwrap();
    let (mut pending, step) = PendingRestore::begin(source, dir, STORE, Some(open)).unwrap();
    assert!(matches!(step, RestoreStep::Password { .. }), "{step:?}");
    pending.password(STORE, secret(MASTER)).unwrap();
    let step = verified(dir, &mut pending, Some(open)).unwrap();
    (pending, step)
}

/// 다른 볼트: 항목 셋(로그인 둘, 첨부 하나)이 있는 볼트를 내보냅니다.
fn other_bundle() -> (tempfile::TempDir, tempfile::TempDir, std::path::PathBuf) {
    let (tmp, other) = created();
    let mut theirs = unlock(&other);
    let mut slot = EditSlot::default();
    add_login(&other, &mut theirs, &mut slot, "Cloudflare");
    add_login(&other, &mut theirs, &mut slot, "Not picked");
    add_file(
        &other,
        &mut theirs,
        &mut slot,
        "cert.pem",
        b"test-attachment-cert",
    );
    let out = tempfile::tempdir().unwrap();
    let bundle = out.path().join("other.passvault-backup");
    export_to(&other, &theirs, &bundle);
    (tmp, out, bundle)
}

/// 완료 기준: 다른 볼트 백업에서 고른 항목만 새 도트로 들어오고 첨부가 열립니다. 첨부는 새 블롭 ID로 지금 키에 다시
/// 봉인됩니다. 고르지 않은 항목은 들어오지 않고 지금 볼트의 항목은 그대로입니다. 병합 전 스냅샷이 남습니다.
#[test]
fn other_vault_imports_only_picked_entries_with_attachments() {
    let (_tmp, dir, mut open) = sample();
    let (_t1, _t2, bundle) = other_bundle();
    let before = titles(&open);
    let before_blobs = dir.blob_ids().unwrap();
    let clock_before = open.body.clock().clone();
    let (pending, step) = other_vault_pick(&dir, &open, &bundle);
    let rows = rows_of(&step);
    assert_eq!(rows.len(), 3);
    assert!(
        rows.iter().all(|r| r.status == PickStatus::New && r.picked),
        "다른 볼트의 항목은 모두 볼트에 없는 항목이고 미리 고릅니다"
    );
    let cert = row(rows, "cert.pem entry");
    assert_eq!(cert.kind, Some("file"));
    assert_eq!(cert.file_name.as_deref(), Some("cert.pem"));
    let picks = vec![row(rows, "Cloudflare").id.clone(), cert.id.clone()];
    let snapshots = dir.snapshots().unwrap().len();

    let done = import(&dir, &mut open, pending, &picks).unwrap();
    assert_eq!(done.kind, DoneKind::Imported);
    assert_eq!(done.count, 2);
    assert!(done.failed.is_empty());
    assert_eq!(dir.snapshots().unwrap().len(), snapshots + 1);

    let reopened = unlock(&dir);
    let mut expected = before.clone();
    expected.extend(["Cloudflare".to_owned(), "cert.pem entry".to_owned()]);
    expected.sort();
    assert_eq!(
        titles(&reopened),
        expected,
        "고르지 않은 항목은 들어오지 않습니다"
    );
    // 새 도트: 지금 볼트의 설치로 쓴 쓰기이고 시계가 올랐습니다.
    assert!(reopened.body.clock().dominates(&clock_before));
    assert_ne!(reopened.body.clock(), &clock_before);
    // 첨부는 새 블롭 하나로 들어왔고 지금 키로 열립니다.
    let after_blobs = dir.blob_ids().unwrap();
    assert_eq!(after_blobs.len(), before_blobs.len() + 1);
    let plain = attachments(&dir, &reopened);
    assert!(plain.contains(&b"test-attachment-cert".to_vec()));
    let new_blob = after_blobs
        .iter()
        .find(|id| !before_blobs.contains(id))
        .unwrap();
    assert_eq!(
        dir.read_blob(new_blob).unwrap().unwrap().key_ref(),
        reopened.unlocked.keys.key_ref()
    );
    // 헤더는 지금 것입니다(백업의 헤더를 쓰지 않음).
    assert_eq!(reopened.unlocked.header, open.unlocked.header);
}

/// 완료 기준: 같은 항목을 두 번 가져와도 항목이 늘지 않습니다(사본의 ID를 그대로 씀). 두 번째에는 "볼트와 같은 항목"
/// 이고 미리 고르지 않습니다. 같은 값이면 쓰지 않습니다.
#[test]
fn importing_the_same_entry_twice_does_not_duplicate() {
    let (_tmp, dir, mut open) = sample();
    let (_t1, _t2, bundle) = other_bundle();
    let (pending, step) = other_vault_pick(&dir, &open, &bundle);
    let id = row(rows_of(&step), "Cloudflare").id.clone();
    import(&dir, &mut open, pending, std::slice::from_ref(&id)).unwrap();
    let count = open.body.entries().count();
    let clock = open.body.clock().clone();

    let (pending, step) = other_vault_pick(&dir, &open, &bundle);
    let again = row(rows_of(&step), "Cloudflare");
    assert_eq!(again.status, PickStatus::Same);
    assert!(!again.picked);
    let snapshots = dir.snapshots().unwrap().len();
    let done = import(&dir, &mut open, pending, std::slice::from_ref(&id)).unwrap();
    assert_eq!(done.count, 1);
    assert_eq!(open.body.entries().count(), count, "항목이 늘지 않습니다");
    assert_eq!(open.body.clock(), &clock, "같은 값은 쓰지 않습니다");
    assert_eq!(
        dir.snapshots().unwrap().len(),
        snapshots,
        "바뀐 것이 없으면 쓰지 않습니다"
    );
}

/// 완료 기준: 고른 ID가 틀리면(비었음, 겹침, 사본에 없는 항목, 형식 밖) 아무것도 쓰지 않습니다.
#[test]
fn bad_picks_are_refused_before_writing() {
    let (_tmp, dir, mut open) = sample();
    let (_t1, _t2, bundle) = other_bundle();
    let snapshots = dir.snapshots().unwrap().len();
    let unknown = EntryId::random().unwrap().to_hex();
    let (_, step) = other_vault_pick(&dir, &open, &bundle);
    let id = rows_of(&step)[0].id.clone();
    for ids in [
        vec![],
        vec![id.clone(), id.clone()],
        vec![unknown],
        vec!["not-an-id".to_owned()],
    ] {
        let (pending, _) = other_vault_pick(&dir, &open, &bundle);
        assert_eq!(
            import(&dir, &mut open, pending, &ids).err(),
            Some(CommandError::InvalidArgument)
        );
    }
    assert_eq!(dir.snapshots().unwrap().len(), snapshots);
}

/// 완료 기준: 사본의 비밀값은 고르기 목록(화면으로 가는 JSON)에 없습니다. 공개 칸과 상태만 갑니다.
#[test]
fn pick_list_has_no_secrets() {
    let (_tmp, dir, open) = sample();
    let (_t1, _t2, bundle) = other_bundle();
    let (_, step) = other_vault_pick(&dir, &open, &bundle);
    let json = serde_json::to_string(&step).unwrap();
    assert!(!json.contains("test-password-0001"), "{json}");
    assert!(!json.contains("test-attachment-cert"));
    assert!(json.contains("Cloudflare"));
}

/// 완료 기준: 옛 키 세대 백업(키 교체 전)은 백업의 비밀번호로 열고 골라서 가져옵니다. 첨부는 백업의 옛 키로 열어 지금
/// 키로 새 블롭 ID에 다시 봉인되어 열립니다.
#[test]
fn old_key_backup_imports_with_resealed_attachment() {
    let (_tmp, dir, mut open) = sample();
    let mut slot = EditSlot::default();
    let doomed = add_login(&dir, &mut open, &mut slot, "Deleted after backup");
    let out = tempfile::tempdir().unwrap();
    let bundle = out.path().join("old-key.passvault-backup");
    export_to(&dir, &open, &bundle);
    let old_key = open.unlocked.keys.key_ref();
    delete_entry(&dir, &mut open, &mut slot, doomed).unwrap();
    // 복구 키 재발급(키 교체)으로 키 세대를 올립니다.
    slot.rotation = Some(
        crate::rotate::begin(&open, secret(MASTER), None, KdfParams::INSECURE_TEST_COST).unwrap(),
    );
    slot.rotation
        .as_mut()
        .unwrap()
        .quiz()
        .confirm_all_for_tests();
    crate::rotate::finish(&dir, &mut open, &mut slot).unwrap();
    assert_ne!(open.unlocked.keys.key_ref(), old_key);
    // 지금 볼트의 첨부를 지워 백업에서만 되찾을 수 있게 합니다.
    let gone: Vec<EntryId> = open
        .body
        .entries()
        .filter(|(id, _)| vault_view::title(&open.body, id) == "a.txt entry")
        .map(|(id, _)| *id)
        .collect();
    delete_entry(&dir, &mut open, &mut slot, gone[0]).unwrap();

    let source = Source::open(&bundle).unwrap();
    let (mut pending, step) = PendingRestore::begin(source, &dir, STORE, Some(&open)).unwrap();
    assert!(matches!(step, RestoreStep::Password { .. }), "{step:?}");
    pending.password(STORE, secret(MASTER)).unwrap();
    let step = verified(&dir, &mut pending, Some(&open)).unwrap();
    let RestoreStep::Pick { reason, .. } = &step else {
        unreachable!("{step:?}")
    };
    assert_eq!(*reason, PickReason::OldKey);
    let rows = rows_of(&step);
    assert_eq!(row(rows, "a.txt entry").status, PickStatus::Deleted);
    assert_eq!(
        row(rows, "Deleted after backup").status,
        PickStatus::Deleted
    );
    assert_eq!(row(rows, "Example").status, PickStatus::Same);
    assert!(
        rows.iter().all(|r| !r.picked),
        "덮어쓰거나 되살리는 항목은 미리 고르지 않습니다"
    );
    let picks = vec![row(rows, "a.txt entry").id.clone()];

    import(&dir, &mut open, pending, &picks).unwrap();
    let reopened = unlock(&dir);
    assert!(titles(&reopened).contains(&"a.txt entry".to_owned()));
    assert!(!titles(&reopened).contains(&"Deleted after backup".to_owned()));
    assert!(attachments(&dir, &reopened).contains(&b"test-attachment-a".to_vec()));
}

/// 완료 기준: 혼자 쓰는 볼트의 정리 뒤 기준선 이전 백업에서, 지운 항목은 "볼트에서 지운 항목"으로 미리 고르지 않고,
/// 고르면 되살아납니다. 고르지 않은 항목은 그대로입니다.
#[test]
fn before_baseline_backup_revives_only_picked_deleted_entry() {
    let (_tmp, dir, mut open) = sample();
    let mut slot = EditSlot::default();
    let keep = add_login(&dir, &mut open, &mut slot, "Keep deleted");
    let revive = add_login(&dir, &mut open, &mut slot, "Bring back");
    let out = tempfile::tempdir().unwrap();
    let bundle = out.path().join("old.passvault-backup");
    export_to(&dir, &open, &bundle);
    delete_entry(&dir, &mut open, &mut slot, keep).unwrap();
    delete_entry(&dir, &mut open, &mut slot, revive).unwrap();
    add_login(&dir, &mut open, &mut slot, "Later 1");
    add_login(&dir, &mut open, &mut slot, "Later 2");
    assert!(!open.body.gc_baseline().is_empty());

    let source = Source::open(&bundle).unwrap();
    let (mut pending, step) = PendingRestore::begin(source, &dir, STORE, Some(&open)).unwrap();
    assert!(matches!(step, RestoreStep::Mode { .. }));
    pending.choose(true).unwrap();
    let step = verified(&dir, &mut pending, Some(&open)).unwrap();
    let rows = rows_of(&step);
    assert_eq!(row(rows, "Keep deleted").status, PickStatus::Deleted);
    assert_eq!(row(rows, "Bring back").status, PickStatus::Deleted);
    let picks = vec![row(rows, "Bring back").id.clone()];
    import(&dir, &mut open, pending, &picks).unwrap();
    let reopened = unlock(&dir);
    let names = titles(&reopened);
    assert!(names.contains(&"Bring back".to_owned()));
    assert!(!names.contains(&"Keep deleted".to_owned()));
    assert!(names.contains(&"Later 1".to_owned()));
}

/// 같은 볼트의 항목을 고쳤으면 "볼트의 값이 더 새롭습니다"이고, 고르면 백업의 값으로 되돌립니다(새 도트, 되돌리기와
/// 같은 원리). 백업 뒤에 더한 태그는 지웁니다.
#[test]
fn picking_a_newer_vault_entry_restores_the_backup_value() {
    let (_tmp, dir, mut open) = sample();
    let mut slot = EditSlot::default();
    let id = add_login(&dir, &mut open, &mut slot, "Before");
    let out = tempfile::tempdir().unwrap();
    let bundle = out.path().join("b.passvault-backup");
    export_to(&dir, &open, &bundle);
    let mut edit = super::tests::blank(crate::edit::KindName::Login);
    edit.id = Some(id.to_hex());
    edit.title = Some("After".into());
    edit.tags = Some(vec!["later".into()]);
    crate::commands::edit::save_entry(&dir, &mut open, &mut slot, edit).unwrap();

    let source = Source::open(&bundle).unwrap();
    let (mut pending, _) = PendingRestore::begin(source, &dir, STORE, Some(&open)).unwrap();
    pending.choose(true).unwrap();
    let step = verified(&dir, &mut pending, Some(&open)).unwrap();
    let before = row(rows_of(&step), "Before");
    assert_eq!(before.status, PickStatus::VaultNewer);
    assert!(!before.picked);
    let picks = vec![before.id.clone()];
    import(&dir, &mut open, pending, &picks).unwrap();
    let reopened = unlock(&dir);
    assert_eq!(vault_view::title(&reopened.body, &id), "Before");
    assert_eq!(reopened.body.entry(&id).unwrap().tags().count(), 0);
}

/// 합쳐도 같다고 알린 뒤(`backup_nothing_new`) 복원은 남아 있고, Notice의 "골라서 가져오기"가 고르기 목록으로 잇습니다.
#[test]
fn nothing_new_keeps_the_restore_for_pick() {
    let (_tmp, dir, open) = sample();
    let out = tempfile::tempdir().unwrap();
    let bundle = out.path().join("b.passvault-backup");
    export_to(&dir, &open, &bundle);
    let source = Source::open(&bundle).unwrap();
    let (mut pending, _) = PendingRestore::begin(source, &dir, STORE, Some(&open)).unwrap();
    pending.choose(false).unwrap();
    let error = verified(&dir, &mut pending, Some(&open)).unwrap_err();
    assert_eq!(error, CommandError::BackupNothingNew);
    assert!(keeps_restore(error));
    let step = pending.pick_instead(&open).unwrap();
    assert!(matches!(
        step,
        RestoreStep::Pick {
            reason: PickReason::Chosen,
            ..
        }
    ));
    assert!(pending.is_ready(true));
    assert!(
        !pending.is_ready(false),
        "합치기 쓰기(restore_finish)는 받지 않습니다"
    );
}

/// 남긴 사본: 다른 볼트의 볼트 파일이 볼트 폴더에 다른 이름으로 남았으면 그 볼트의 비밀번호로 열어
/// 골라서 가져옵니다. 사본 파일은 그대로 두고, 사본의 첨부(볼트 폴더에 없음)는 실패로 알립니다.
#[test]
fn set_aside_copy_from_other_vault_is_pickable() {
    let (_tmp, dir, mut open) = sample();
    let (_t2, other) = created();
    let mut theirs = unlock(&other);
    let mut slot = EditSlot::default();
    add_login(&other, &mut theirs, &mut slot, "From the copy");
    add_file(
        &other,
        &mut theirs,
        &mut slot,
        "lost.txt",
        b"test-attachment-lost",
    );
    let copy = dir.path().join("vault.rejected-0123456789abcdef.passvault");
    fs::copy(other.path().join("vault.passvault"), &copy).unwrap();
    let bytes = fs::read(&copy).unwrap();

    let source = Source::open_copy(&copy).unwrap();
    let (mut pending, step) = PendingRestore::begin_copy(source, STORE, &open).unwrap();
    assert!(
        matches!(&step, RestoreStep::Password { file_name, .. } if file_name.is_empty()),
        "남긴 사본은 이름을 보이지 않습니다: {step:?}"
    );
    pending.password(STORE, secret(MASTER)).unwrap();
    let step = verified(&dir, &mut pending, Some(&open)).unwrap();
    let RestoreStep::Blobs { failed, .. } = &step else {
        unreachable!("{step:?}")
    };
    assert_eq!(failed.len(), 1);
    let step = pending.proceed(Some(&open)).unwrap();
    let RestoreStep::Pick {
        copy: from_copy,
        reason,
        ..
    } = &step
    else {
        unreachable!("{step:?}")
    };
    assert!(from_copy);
    assert_eq!(*reason, PickReason::OtherVault);
    let ids: Vec<String> = rows_of(&step).iter().map(|r| r.id.clone()).collect();
    let done = import(&dir, &mut open, pending, &ids).unwrap();
    assert_eq!(done.count, 2);
    assert_eq!(
        done.failed.len(),
        1,
        "볼트 폴더에 없는 첨부는 가져오지 못합니다"
    );
    assert!(titles(&unlock(&dir)).contains(&"From the copy".to_owned()));
    assert_eq!(
        fs::read(&copy).unwrap(),
        bytes,
        "남긴 사본은 고치지 않습니다"
    );
}

/// 남긴 사본이 같은 볼트·같은 키 세대면 지금 키로 열고(비밀번호 없음), 첨부는 볼트 폴더에서 읽습니다.
#[test]
fn set_aside_copy_of_same_vault_opens_without_password() {
    let (_tmp, dir, mut open) = sample();
    let copy = dir.path().join("vault.rejected-fedcba9876543210.passvault");
    fs::copy(dir.path().join("vault.passvault"), &copy).unwrap();
    let mut slot = EditSlot::default();
    let gone: Vec<EntryId> = open
        .body
        .entries()
        .filter(|(id, _)| vault_view::title(&open.body, id) == "b.txt entry")
        .map(|(id, _)| *id)
        .collect();
    delete_entry(&dir, &mut open, &mut slot, gone[0]).unwrap();
    // 지운 첨부의 블롭이 남아 있어야 사본에서 되찾을 수 있습니다(정리 전). 남겨 둔 사본 바이트로 확인합니다.
    let source = Source::open_copy(&copy).unwrap();
    let (mut pending, step) = PendingRestore::begin_copy(source, STORE, &open).unwrap();
    assert_eq!(step, RestoreStep::Verify);
    let step = verified(&dir, &mut pending, Some(&open)).unwrap();
    let step = match step {
        RestoreStep::Blobs { .. } => pending.proceed(Some(&open)).unwrap(),
        other => other,
    };
    let rows = rows_of(&step);
    assert_eq!(row(rows, "b.txt entry").status, PickStatus::Deleted);
    assert_eq!(row(rows, "a.txt entry").status, PickStatus::Same);
}

/// 남긴 사본과 블롭 정리: 다른 기기의 볼트 폴더를 통째로 복사해 와 저장이 그 볼트 파일을
/// 남겼으면, 남긴 파일이 있는 동안 저장 뒤 블롭 정리가 사본의 첨부를 지우지 않고 골라서 가져오기가 그 첨부를 지금 키로
/// 가져옵니다. 가져온 뒤에도 사본과 사본의 블롭은 그대로입니다.
#[test]
fn set_aside_copy_keeps_its_attachment_through_cleanup_for_pick() {
    let (_tmp, dir, mut open) = sample();
    let mut slot = EditSlot::default();
    let (_t2, other) = created();
    let mut theirs = unlock(&other);
    let mut other_slot = EditSlot::default();
    add_login(&other, &mut theirs, &mut other_slot, "From the copy");
    add_file(
        &other,
        &mut theirs,
        &mut other_slot,
        "kept.txt",
        b"test-attachment-kept",
    );
    // 다른 볼트 폴더를 복사해 옵니다(blobs/ 먼저, 다음 vault.passvault).
    let theirs_blobs = other.blob_ids().unwrap();
    for entry in fs::read_dir(other.path().join("blobs")).unwrap() {
        let path = entry.unwrap().path();
        fs::copy(
            &path,
            dir.path().join("blobs").join(path.file_name().unwrap()),
        )
        .unwrap();
    }
    let foreign = fs::read(other.path().join("vault.passvault")).unwrap();
    fs::write(dir.path().join("vault.passvault"), &foreign).unwrap();

    // 다음 저장이 그 파일을 남기고 열린 볼트를 새로 쓴 뒤 블롭 정리를 합니다.
    add_login(&dir, &mut open, &mut slot, "Saved after the copy");
    let copy = fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.to_string_lossy().contains("vault.rejected-"))
        .expect("다른 볼트 파일을 남겼습니다");
    assert_eq!(fs::read(&copy).unwrap(), foreign);
    let blobs = dir.blob_ids().unwrap();
    assert!(
        theirs_blobs.iter().all(|id| blobs.contains(id)),
        "남긴 사본의 첨부는 블롭 정리 뒤에도 남습니다"
    );

    let source = Source::open_copy(&copy).unwrap();
    let (mut pending, step) = PendingRestore::begin_copy(source, STORE, &open).unwrap();
    assert!(matches!(step, RestoreStep::Password { .. }), "{step:?}");
    pending.password(STORE, secret(MASTER)).unwrap();
    let step = verified(&dir, &mut pending, Some(&open)).unwrap();
    let RestoreStep::Pick { copy: true, .. } = &step else {
        unreachable!("사본의 첨부가 모두 있어 바로 고르기 목록입니다: {step:?}")
    };
    let ids: Vec<String> = rows_of(&step).iter().map(|r| r.id.clone()).collect();
    let done = import(&dir, &mut open, pending, &ids).unwrap();
    assert_eq!(done.count, 2);
    assert!(done.failed.is_empty(), "{:?}", done.failed);

    let reopened = unlock(&dir);
    assert!(titles(&reopened).contains(&"kept.txt entry".to_owned()));
    assert!(attachments(&dir, &reopened).contains(&b"test-attachment-kept".to_vec()));
    assert_eq!(
        fs::read(&copy).unwrap(),
        foreign,
        "남긴 사본은 고치지 않습니다"
    );
    let after = dir.blob_ids().unwrap();
    assert!(
        theirs_blobs.iter().all(|id| after.contains(id)),
        "가져온 뒤에도 사본이 있는 동안 사본의 블롭은 남습니다"
    );
}

/// 완료 기준: 다른 창과 잠근 뒤의 가져오기 요청은 거부합니다(고르기 목록까지 간 복원도 잠그면 버림).
#[test]
fn other_window_and_lock_refuse_pick_import() {
    use crate::state::AppState;
    let (_tmp, dir, open) = sample();
    let (_t1, _t2, bundle) = other_bundle();
    let (pending, step) = other_vault_pick(&dir, &open, &bundle);
    let ids: Vec<String> = rows_of(&step).iter().map(|r| r.id.clone()).collect();
    assert!(pending.is_ready(true) && !ids.is_empty());
    let root = tempfile::tempdir().unwrap();
    let state = AppState::new(root.path().join("PassVault"));
    state.attach_window("main");
    let (epoch, _) = state.begin_restore("main").unwrap();
    state.put_restore(epoch, Box::new(pending));
    assert_eq!(
        state.take_restore("main-1").err().map(|_| ()),
        Some(()),
        "다른 창은 꺼내지 못합니다"
    );
    state.lock();
    state.attach_window("main-1");
    assert_eq!(
        state.take_restore("main-1").err().map(|_| ()),
        Some(()),
        "잠그면 버립니다"
    );
}

/// 본문 쓰기만: 사본 `theirs`(키 `their_keys`, `None`이면 지금 볼트의 키)의 `picks`를 지금 볼트 본문의 사본에 씁니다. 블롭은 `blobs` 대응표만 봅니다.
fn apply_picks(
    dir: &VaultDir,
    open: &mut OpenVault,
    their_keys: Option<&VaultKeys>,
    theirs: &VaultBody,
    picks: &[EntryId],
    blobs: &BTreeMap<BlobId, BlobId>,
) -> (VaultBody, Vec<BackupAttachment>) {
    let mut slot = EditSlot::default();
    let install = ready(dir, open, &mut slot).unwrap();
    let keys = &open.unlocked.keys;
    let w = Writer {
        keys,
        install,
        now: NOW,
    };
    let mut next = open.body.clone();
    let failed = pick::apply(
        &w,
        &mut next,
        their_keys.unwrap_or(keys),
        theirs,
        picks,
        blobs,
    )
    .unwrap();
    (next, failed)
}

/// 본문에서 그 제목의 항목 ID.
fn entry_titled(body: &VaultBody, title: &str) -> EntryId {
    body.entries()
        .find(|(_, e)| vault_view::owned_text(e, &paths::title()).as_deref() == Some(title))
        .map(|(id, _)| *id)
        .unwrap_or_else(|| unreachable!("{title} 항목이 없습니다"))
}

/// 항목의 공개 칸 값.
fn text_of(body: &VaultBody, id: EntryId, path: &passvault_core::FieldPath) -> Option<String> {
    vault_view::owned_text(body.entry(&id)?, path)
}

/// 사본의 `["file_size"]`가 10진수가 아니어도 가져오기가 실패하지 않고, 파일 참조의 `size`로 다시 만듭니다.
/// 첨부를 다시 봉인하지 못한 새 항목도 열린 파일 칸의 크기를 씁니다.
#[test]
fn non_decimal_file_size_is_rebuilt_from_the_file_reference() {
    let (_tmp, dir, mut open) = sample();
    let (_t, other) = created();
    let mut theirs = unlock(&other);
    let mut slot = EditSlot::default();
    add_file(&other, &mut theirs, &mut slot, "big.bin", b"twelve bytes");
    let id = entry_titled(&theirs.body, "big.bin entry");
    // 본문 해석은 이 칸의 값을 보지 않으므로, 다른 판의 앱이 쓴 "12 KB" 같은 사본이 있을 수 있습니다.
    let json = String::from_utf8(theirs.body.to_json().unwrap()).unwrap();
    let json = json.replacen("\"12\"", "\"12 KB\"", 1);
    let body = VaultBody::from_json(json.as_bytes()).unwrap();
    assert_eq!(
        text_of(&body, id, &paths::file_size()).as_deref(),
        Some("12 KB")
    );
    let (blob, _) = crate::edit::file_ref(&theirs.unlocked.keys, &body, id).unwrap();

    let blobs = BTreeMap::from([(blob, BlobId::random().unwrap())]);
    let (next, failed) = apply_picks(
        &dir,
        &mut open,
        Some(&theirs.unlocked.keys),
        &body,
        &[id],
        &blobs,
    );
    assert!(failed.is_empty());
    assert_eq!(
        text_of(&next, id, &paths::file_size()).as_deref(),
        Some("12")
    );

    let (next, failed) = apply_picks(
        &dir,
        &mut open,
        Some(&theirs.unlocked.keys),
        &body,
        &[id],
        &BTreeMap::new(),
    );
    assert_eq!(failed.len(), 1);
    assert_eq!(
        text_of(&next, id, &paths::file_size()).as_deref(),
        Some("12")
    );
    assert_eq!(
        text_of(&next, id, &paths::file_name()).as_deref(),
        Some("big.bin"),
        "새 항목은 무엇을 잃었는지 보이게 이름을 남깁니다"
    );
}

/// 종류가 충돌한 항목은 목록과 같은 종류(종류 레지스터의 도트 순 첫 값)로 들어옵니다.
#[test]
fn entry_with_conflicting_kinds_imports_with_the_first_kind() {
    let (_tmp, dir, mut open) = sample();
    let (_t, other) = created();
    let mut theirs = unlock(&other);
    let mut slot = EditSlot::default();
    let a = ready(&other, &mut theirs, &mut slot).unwrap();
    let b = ready(&dir, &mut open, &mut EditSlot::default()).unwrap();
    let hasher = theirs.unlocked.keys.content_hasher();
    let id = EntryId::random().unwrap();
    let mut left = theirs.body.clone();
    left.create_entry(id, passvault_crdt::EntryKind::Login, a, NOW, &hasher)
        .unwrap();
    let mut right = theirs.body.clone();
    right
        .create_entry(id, passvault_crdt::EntryKind::Note, b, NOW, &hasher)
        .unwrap();
    left.merge(&right).unwrap();
    let entry = left.entry(&id).unwrap();
    assert_eq!(entry.kind(), None, "종류가 충돌했습니다");
    let first = entry.kind_register().values().next().unwrap().1.value.kind;

    let rows = pick::rows(
        &theirs.unlocked.keys,
        &left,
        &open.unlocked.keys,
        &open.body,
    );
    let row = rows.iter().find(|r| r.id == id.to_hex()).unwrap();
    assert_eq!(row.kind, Some(first.as_str()));
    let (next, failed) = apply_picks(
        &dir,
        &mut open,
        Some(&theirs.unlocked.keys),
        &left,
        &[id],
        &BTreeMap::new(),
    );
    assert!(failed.is_empty());
    assert_eq!(
        next.entry(&id).and_then(passvault_crdt::Entry::kind),
        Some(first)
    );
}

/// 지금 볼트의 같은 파일 항목을 맞출 때 첨부를 다시 봉인하지 못하면 이름·크기 칸도 그대로 둡니다.
#[test]
fn failed_attachment_keeps_name_and_size_of_the_vault_entry() {
    let (_tmp, dir, mut open) = sample();
    let mut slot = EditSlot::default();
    add_file(&dir, &mut open, &mut slot, "keep.pem", b"vault-attachment");
    let id = entry_titled(&open.body, "keep.pem entry");
    let ours = crate::edit::file_ref(&open.unlocked.keys, &open.body, id).unwrap();
    // 사본: 같은 항목의 이름과 첨부가 다릅니다(같은 볼트의 다른 판).
    let mut copy = open.body.clone();
    let install = ready(&dir, &mut open, &mut slot).unwrap();
    let w = Writer {
        keys: &open.unlocked.keys,
        install,
        now: NOW,
    };
    w.text(&mut copy, id, &paths::file_name(), "other.pem")
        .unwrap();
    w.sealed(
        &mut copy,
        id,
        &paths::file(),
        &FieldValue::File {
            blob_id: BlobId::random().unwrap(),
            size: 99,
        },
    )
    .unwrap();
    w.text(&mut copy, id, &paths::file_size(), "99").unwrap();

    let (next, failed) = apply_picks(&dir, &mut open, None, &copy, &[id], &BTreeMap::new());
    assert_eq!(failed.len(), 1);
    assert_eq!(
        crate::edit::file_ref(&open.unlocked.keys, &next, id).unwrap(),
        ours
    );
    assert_eq!(
        text_of(&next, id, &paths::file_name()).as_deref(),
        Some("keep.pem")
    );
    assert_eq!(
        text_of(&next, id, &paths::file_size()),
        Some(ours.1.to_string())
    );
}
