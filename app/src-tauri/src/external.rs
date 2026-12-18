//! 앱 밖에서 바뀐 볼트 파일.
//!
//! 볼트가 열린 동안 디스크의 `vault.passvault`가 지난번에 읽었거나 쓴 파일과 달라지면, 감시 스레드(`file_watch`)나
//! 다음 저장이 [`check`]·`save::save`로 다룹니다. 판단은 저장과 같은 길(`save::merge_disk`)입니다.
//!
//! - **이 볼트의 같은 키 세대로 인증됨**: 병합 전 스냅샷을 남기고 열린 본문에 병합한 뒤 저장합니다.
//!   알림은 [`Outcome::Merged`]이고, 디스크 파일의 비밀번호가 이겼으면 [`Outcome::MergedPassword`]입니다.
//! - **병합하지 않고 남김**: 다른 볼트, 옛 키 세대, 기준선 이전 사본, 인증·해석 실패. 그 파일을 `set_aside_vault`로
//!   다른 이름으로 남기고(지우거나 고치지 않음) 열린 볼트를 새 `vault.passvault`로 씁니다. 알림은 까닭마다
//!   다릅니다.
//! - **병합하지도 덮지도 않음**: 이 볼트의 더 새 상태일 수 있는 파일(이 기기가 모르는 키 세대, 이 앱보다 새 버전이
//!   필요함). 남기지 않고 그대로 두며, 그 파일이 디스크에 있는 동안 저장은 `vault_changed`입니다.
//!   잠근 뒤 다시 열면 그 파일을 비밀번호로 열고(새 키 세대), 앱이 낮으면 열지 않습니다.
//! - **지워짐**: 열린 볼트를 곧바로 다시 씁니다([`Outcome::Recreated`]). 잠그기 전에 끝나도 지난 저장을 잃지 않게
//!   합니다(`vault.bak`은 그 전 저장).
//!
//! 알림은 열린 볼트의 [`FileChange`]에 두고(가장 최근 것 하나, 잠글 때까지), 화면이 `vault_file_change`로 읽습니다.
//!
//! # Security
//!
//! 비밀값은 다루지 않습니다. 알림에는 까닭만 담고 남긴 파일의 이름·경로를 담지 않습니다(화면 공유로 새지
//! 않게). 병합은 이 볼트의 키로 인증된 내용만 합니다.

use passvault_core::{VaultDir, VaultStamp};
use serde::Serialize;

use crate::commands::CommandError;
use crate::state::EditSlot;
use crate::unlock::OpenVault;

/// 앱 밖 변경을 다룬 결과.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Outcome {
    /// 이 볼트의 같은 키 세대 파일이어서 합쳤습니다.
    Merged,
    /// 합쳤고, 디스크 파일의 비밀번호가 이겼습니다(core `HeaderChange::PasswordReplaced`, 다른 기기의 비밀번호 변경).
    /// 다음 잠금 해제부터 그 비밀번호를 씁니다.
    MergedPassword,
    /// 다른 볼트의 파일입니다(`VaultMismatch`). 남겼습니다.
    OtherVault,
    /// 정리 기준선 이전의 오래된 사본입니다(crdt `BeforeBaseline`). 남겼습니다.
    Stale,
    /// 교체되기 전 키 세대로 만든 사본입니다(`OldKeyFromFile`). 남겼습니다.
    OldKey,
    /// 이 볼트의 파일로 확인하지 못했습니다(해석·인증 실패, 지원하지 않는 포맷). 남겼습니다.
    Unreadable,
    /// 같은 볼트 ID인데 이 기기가 모르는 키 세대입니다(`UnknownKey`, 다른 기기의 키 교체). 남기지 않고 그대로 두며
    /// 저장을 멈춥니다. 볼트 ID와 키 세대는 평문 헤더라 인증 전입니다. 그래서 받아들이지도 치우지도 않고, 잠근 뒤 다시
    /// 열 때 잠금 해제가 그 파일을 확인합니다.
    NewerKey,
    /// 이 앱보다 새 버전이 필요한 내용입니다(`AppTooOld`, 인증 뒤). 남기지 않고 그대로 두며 저장을 멈춥니다.
    AppTooOld,
    /// 볼트 파일이 지워져 열린 볼트로 다시 만들었습니다.
    Recreated,
}

/// 화면에 알릴 앱 밖 변경(`vault_file_change`). 같은 일이 또 일어나면 가장 최근 것으로 바꿉니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct FileChange {
    /// 알릴 때마다 오릅니다. 화면은 이 값이 바뀌면 알림을 바꾸고 목록을 다시 받습니다.
    pub(crate) seq: u64,
    pub(crate) outcome: Outcome,
}

impl Outcome {
    /// 디스크 파일을 남기지도 덮지도 않고 저장을 멈추는 결과입니다(이 볼트의 더 새 상태일 수 있음).
    pub(crate) fn holds(self) -> bool {
        matches!(self, Self::NewerKey | Self::AppTooOld)
    }
}

/// 열린 볼트에 알림을 둡니다.
pub(crate) fn note(open: &mut OpenVault, outcome: Outcome) {
    let seq = open
        .file_change
        .map_or(1, |change| change.seq.wrapping_add(1));
    open.file_change = Some(FileChange { seq, outcome });
}

/// 감시 스레드가 볼트 폴더의 변경을 본 뒤(또는 창이 초점을 받은 뒤) 부릅니다. 디스크 파일이 지난번에 읽었거나 쓴
/// 파일과 같으면 아무것도 하지 않습니다. 다르면 빈 쓰기(`commands::edit::write`)로 저장해 병합하거나 남기고
/// 알립니다(`save::save`). 지워졌으면 열린 볼트를 다시 씁니다.
///
/// `vault.bak`으로만 열어 아직 쓰지 않은 볼트(`expected`가 `None`, 디스크에 파일 없음)는 그대로 둡니다. 다음 저장이
/// 씁니다.
///
/// # Errors
///
/// 읽지 못하면 `save_failed`, 그 밖은 저장의 오류입니다. 감시 스레드는 오류를 버리고 다음 변경 때 다시 봅니다.
pub(crate) fn check(
    dir: &VaultDir,
    open: &mut OpenVault,
    slot: &mut EditSlot,
) -> Result<(), CommandError> {
    let Some(missing) = changed(dir, open.expected)? else {
        return Ok(());
    };
    let before = open.file_change;
    crate::commands::edit::write(dir, open, slot, |_, _| Ok(()))?;
    // 지워진 파일은 병합할 것이 없어 저장이 알리지 않습니다.
    if missing && open.file_change == before {
        note(open, Outcome::Recreated);
    }
    Ok(())
}

/// 디스크의 볼트 파일이 `expected`(지난번에 읽었거나 쓴 파일)와 다르면 `Some(지워졌는지)`, 같으면 `None`입니다.
///
/// # Errors
///
/// 읽지 못하면 `save_failed`입니다.
pub(crate) fn changed(
    dir: &VaultDir,
    expected: Option<VaultStamp>,
) -> Result<Option<bool>, CommandError> {
    let disk = dir.read_vault().map_err(crate::save::save_error)?;
    let stamp = disk.as_deref().map(VaultStamp::of);
    Ok((stamp != expected).then_some(stamp.is_none()))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use passvault_core::{AppVersion, InstallId, KdfParams, MasterPassword, SecretBytes};
    use passvault_crdt::VaultBody;

    use super::*;
    use crate::attachment::StagedFile;
    use crate::commands::edit::{SaveResult, save_entry};
    use crate::edit::{EntryEdit, KindName};
    use crate::test_support::{created, secret, try_unlock, unlock};
    use crate::unlock::OpenVault;
    use crate::{APP_VERSION, save, vault_view};

    fn edit(kind: KindName, title: &str) -> EntryEdit {
        EntryEdit {
            id: None,
            kind,
            title: Some(title.to_owned()),
            tags: None,
            username: None,
            url: None,
            password: None,
            notes: None,
            vars: None,
            env_paste: None,
            file: kind == KindName::File,
        }
    }

    fn note(dir: &VaultDir, open: &mut OpenVault, slot: &mut EditSlot, title: &str) -> SaveResult {
        save_entry(dir, open, slot, edit(KindName::Note, title)).unwrap()
    }

    fn has(open: &OpenVault, id: &str) -> bool {
        open.body
            .entry(&vault_view::entry_id(id).unwrap())
            .is_some()
    }

    fn vault_path(dir: &VaultDir) -> PathBuf {
        dir.path().join("vault.passvault")
    }

    /// 다른 이름으로 남긴 파일들의 내용.
    fn set_aside(dir: &VaultDir) -> Vec<Vec<u8>> {
        fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("vault.rejected-"))
            })
            .map(|path| fs::read(path).unwrap())
            .collect()
    }

    fn outcome(open: &OpenVault) -> Option<Outcome> {
        open.file_change.map(|change| change.outcome)
    }

    /// 앱 밖에서 같은 볼트의 다른 기기 사본으로 덮어써도 양쪽 수정이 남습니다.
    /// 병합하기 전에 병합 전 본문의 스냅샷을 남기고 합쳤다고 알립니다. 디스크가 그대로면 아무것도 하지
    /// 않습니다.
    #[test]
    fn copy_of_the_same_vault_is_merged_after_a_snapshot() {
        let (_tmp, dir) = created();
        let mut ours = unlock(&dir);
        let mut slot = EditSlot::default();
        let a = note(&dir, &mut ours, &mut slot, "Ours");

        // 다른 기기: 볼트 폴더를 복사해 가서(다른 설치) 항목을 더한 볼트 파일을 Finder로 덮어씁니다.
        let other_tmp = tempfile::tempdir().unwrap();
        let other = VaultDir::open(other_tmp.path().join("PassVault")).unwrap();
        fs::copy(vault_path(&dir), vault_path(&other)).unwrap();
        let mut theirs = unlock(&other);
        let b = note(&other, &mut theirs, &mut EditSlot::default(), "Theirs");
        let snapshots = dir.snapshots().unwrap().len();
        fs::copy(vault_path(&other), vault_path(&dir)).unwrap();

        check(&dir, &mut ours, &mut slot).unwrap();
        assert_eq!(outcome(&ours), Some(Outcome::Merged));
        assert!(has(&ours, &a.id) && has(&ours, &b.id));
        // 병합 전 스냅샷: 하나 늘었고 병합 전 본문(우리 항목만)입니다.
        let list = dir.snapshots().unwrap();
        assert_eq!(list.len(), snapshots + 1);
        let bytes = dir.read_snapshot(list.last().unwrap()).unwrap().unwrap();
        let snapshot = save::reopen(&ours.unlocked, &bytes).unwrap();
        let body = snapshot.body.expose(VaultBody::from_json).unwrap();
        assert!(body.entry(&vault_view::entry_id(&a.id).unwrap()).is_some());
        assert!(body.entry(&vault_view::entry_id(&b.id).unwrap()).is_none());
        // 합친 결과를 썼습니다. 다시 열어도 둘 다 있고, 바뀐 파일은 .bak에 남았습니다.
        let reopened = unlock(&dir);
        assert!(has(&reopened, &a.id) && has(&reopened, &b.id));
        assert_eq!(
            dir.read_backup().unwrap().unwrap(),
            fs::read(vault_path(&other)).unwrap()
        );
        // 디스크가 그대로면 아무것도 하지 않고 알림도 그대로입니다. 다음 저장도 이어집니다.
        let seq = ours.file_change.unwrap().seq;
        check(&dir, &mut ours, &mut slot).unwrap();
        assert_eq!(ours.file_change.unwrap().seq, seq);
        let c = note(&dir, &mut ours, &mut slot, "Third");
        assert!(!c.merged);
        assert!(set_aside(&dir).is_empty());
    }

    /// 다른 볼트, 깨진 파일, 옛 키 세대 사본은 병합하지 않고 다른 이름으로 남긴 뒤(지우거나 고치지 않음) 열린 볼트를 새
    /// 파일로 쓰고 까닭을 알립니다. 그 뒤 저장도 막히지 않습니다.
    #[test]
    fn unacceptable_files_are_set_aside_and_the_vault_is_rewritten() {
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        let kept = note(&dir, &mut open, &mut slot, "Kept");

        let (_other_tmp, other) = created();
        let cases = [
            (other.read_vault().unwrap().unwrap(), Outcome::OtherVault),
            (b"{ \"format\": \"passvault\"".to_vec(), Outcome::Unreadable),
        ];
        for (bytes, expected) in cases {
            fs::write(vault_path(&dir), &bytes).unwrap();
            check(&dir, &mut open, &mut slot).unwrap();
            assert_eq!(outcome(&open), Some(expected));
            assert!(
                set_aside(&dir).contains(&bytes),
                "{expected:?}: 남긴 파일 그대로"
            );
            let disk = fs::read(vault_path(&dir)).unwrap();
            assert_eq!(open.expected, Some(VaultStamp::of(&disk)));
            assert!(has(&unlock(&dir), &kept.id));
        }

        // 옛 키 세대 사본: 키를 교체한 뒤 교체 전 파일로 덮어씁니다.
        let before = fs::read(vault_path(&dir)).unwrap();
        slot.rotation = Some(
            crate::rotate::begin(
                &open,
                secret(crate::test_support::MASTER),
                None,
                KdfParams::INSECURE_TEST_COST,
            )
            .unwrap(),
        );
        slot.rotation
            .as_mut()
            .unwrap()
            .quiz()
            .confirm_all_for_tests();
        crate::rotate::finish(&dir, &mut open, &mut slot).unwrap();
        fs::write(vault_path(&dir), &before).unwrap();
        check(&dir, &mut open, &mut slot).unwrap();
        assert_eq!(outcome(&open), Some(Outcome::OldKey));
        assert!(set_aside(&dir).contains(&before));
        let after = note(&dir, &mut open, &mut slot, "After");
        let reopened = unlock(&dir);
        assert!(has(&reopened, &kept.id) && has(&reopened, &after.id));
        assert_eq!(
            reopened.unlocked.keys.key_ref(),
            open.unlocked.keys.key_ref()
        );
    }

    /// 이 볼트의 더 새 상태일 수 있는 파일(이 앱보다 새 버전이 필요함, 다른 기기가 키를 교체한 뒤의 파일)은 남기지도
    /// 덮지도 않습니다. 그 파일이 디스크에 있는 동안 저장은 `vault_changed`이고, 같은 까닭은 한 번만 알립니다. 잠근 뒤
    /// 다시 열면 새 키 세대 파일을 그 비밀번호로 엽니다. 그 파일의 새 첨부는 블롭
    /// 정리가 지우지 않습니다.
    #[test]
    fn newer_state_of_this_vault_is_held_not_overwritten() {
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        let kept = note(&dir, &mut open, &mut slot, "Kept");
        let ours = fs::read(vault_path(&dir)).unwrap();

        // 이 앱보다 높은 최소 버전을 적은 같은 볼트 파일.
        let twin = unlock(&dir);
        let mut newer = twin.body.clone();
        newer.raise_min_app_version(AppVersion::new(999, 0, 0));
        let mut json = newer.to_json().unwrap();
        let json = SecretBytes::copy_from(&mut json);
        dir.save_vault(&twin.unlocked, &json, APP_VERSION, twin.expected)
            .unwrap();
        let too_new = fs::read(vault_path(&dir)).unwrap();
        assert_eq!(
            check(&dir, &mut open, &mut slot).err(),
            Some(CommandError::VaultChanged)
        );
        assert_eq!(outcome(&open), Some(Outcome::AppTooOld));
        let seq = open.file_change.unwrap().seq;
        assert_eq!(
            save_entry(&dir, &mut open, &mut slot, edit(KindName::Note, "Held")).err(),
            Some(CommandError::VaultChanged)
        );
        assert_eq!(open.file_change.unwrap().seq, seq, "같은 까닭은 한 번만");
        assert_eq!(fs::read(vault_path(&dir)).unwrap(), too_new);
        assert!(set_aside(&dir).is_empty());

        // 다른 기기의 사본이 키를 교체하고 첨부를 더해 썼습니다(이 기기는 그 키 세대를 모름).
        fs::write(vault_path(&dir), &ours).unwrap();
        let mut rotated = unlock(&dir);
        let mut rotated_slot = EditSlot {
            install: Some(InstallId::random().unwrap()),
            ..EditSlot::default()
        };
        rotated_slot.rotation = Some(
            crate::rotate::begin(
                &rotated,
                secret(crate::test_support::MASTER),
                None,
                KdfParams::INSECURE_TEST_COST,
            )
            .unwrap(),
        );
        rotated_slot
            .rotation
            .as_mut()
            .unwrap()
            .quiz()
            .confirm_all_for_tests();
        crate::rotate::finish(&dir, &mut rotated, &mut rotated_slot).unwrap();
        rotated_slot.staged = Some(StagedFile {
            name: "test-file-0002.txt".to_owned(),
            bytes: SecretBytes::copy_from(&mut b"test-secret-0002".to_vec()),
        });
        let file = save_entry(
            &dir,
            &mut rotated,
            &mut rotated_slot,
            edit(KindName::File, "File"),
        )
        .unwrap();
        let rotated_file = fs::read(vault_path(&dir)).unwrap();
        let blobs = dir.blob_ids().unwrap();
        assert_eq!(blobs.len(), 1);

        assert_eq!(
            check(&dir, &mut open, &mut slot).err(),
            Some(CommandError::VaultChanged)
        );
        assert_eq!(outcome(&open), Some(Outcome::NewerKey));
        assert_eq!(fs::read(vault_path(&dir)).unwrap(), rotated_file);
        assert!(set_aside(&dir).is_empty());
        assert_eq!(save::cleanup_blobs(&dir, &open), None);
        assert_eq!(dir.blob_ids().unwrap(), blobs);

        // 잠근 뒤 다시 열면 새 키 세대 파일을 열고, 양쪽 항목은 그 파일의 것입니다.
        let reopened = unlock(&dir);
        assert_eq!(
            reopened.unlocked.keys.key_ref(),
            rotated.unlocked.keys.key_ref()
        );
        assert!(has(&reopened, &kept.id) && has(&reopened, &file.id));
    }

    /// 다른 이름으로 남긴 파일이 있는 동안 블롭 정리는 아무것도 지우지 않습니다. 다른 기기의 볼트 폴더를
    /// 통째로 복사해 오면 그 볼트 파일은 남기고, 함께 온 첨부도 그대로입니다. 남긴 파일을 사용자가 치운 뒤에는 다시
    /// 정리합니다.
    #[test]
    fn blobs_stay_while_a_set_aside_file_remains() {
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        note(&dir, &mut open, &mut slot, "Ours");

        // 다른 볼트(다른 기기)에 첨부가 하나 있습니다.
        let (_other_tmp, other) = created();
        let mut theirs = unlock(&other);
        let mut other_slot = EditSlot {
            staged: Some(StagedFile {
                name: "test-file-0003.txt".to_owned(),
                bytes: SecretBytes::copy_from(&mut b"test-secret-0003".to_vec()),
            }),
            ..EditSlot::default()
        };
        save_entry(
            &other,
            &mut theirs,
            &mut other_slot,
            edit(KindName::File, "File"),
        )
        .unwrap();
        let blobs = other.blob_ids().unwrap();
        assert_eq!(blobs.len(), 1);
        // 그 볼트 폴더를 이 볼트 폴더에 복사합니다(blobs/ 먼저, 다음 vault.passvault).
        let blob_dir = |dir: &VaultDir| dir.path().join("blobs");
        fs::create_dir_all(blob_dir(&dir)).unwrap();
        for entry in fs::read_dir(blob_dir(&other)).unwrap() {
            let path = entry.unwrap().path();
            fs::copy(&path, blob_dir(&dir).join(path.file_name().unwrap())).unwrap();
        }
        let foreign = fs::read(vault_path(&other)).unwrap();
        fs::write(vault_path(&dir), &foreign).unwrap();

        check(&dir, &mut open, &mut slot).unwrap();
        assert_eq!(outcome(&open), Some(Outcome::OtherVault));
        assert_eq!(set_aside(&dir), vec![foreign]);
        assert_eq!(dir.blob_ids().unwrap(), blobs, "남긴 파일의 첨부 그대로");
        note(&dir, &mut open, &mut slot, "Later");
        assert_eq!(dir.blob_ids().unwrap(), blobs);
        assert_eq!(save::cleanup_blobs(&dir, &open), None);

        // 사용자가 남긴 파일을 치우면 다음 정리가 참조 없는 블롭을 지웁니다.
        for entry in fs::read_dir(dir.path()).unwrap() {
            let path = entry.unwrap().path();
            if path.to_string_lossy().contains("vault.rejected-") {
                fs::remove_file(path).unwrap();
            }
        }
        assert_eq!(save::cleanup_blobs(&dir, &open), Some(1));
        assert!(dir.blob_ids().unwrap().is_empty());
    }

    /// 볼트 파일이 앱 밖에서 지워지면 열린 볼트로 곧바로 다시 씁니다. `vault.bak`으로만 열어 아직 쓰지 않은 볼트는 그대로
    /// 둡니다(다음 저장이 씀).
    #[test]
    fn deleted_file_is_recreated_from_the_open_vault() {
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        let kept = note(&dir, &mut open, &mut slot, "Kept");
        fs::remove_file(vault_path(&dir)).unwrap();
        check(&dir, &mut open, &mut slot).unwrap();
        assert_eq!(outcome(&open), Some(Outcome::Recreated));
        assert!(has(&unlock(&dir), &kept.id));

        fs::remove_file(vault_path(&dir)).unwrap();
        let mut from_bak = unlock(&dir);
        assert_eq!(from_bak.expected, None);
        check(&dir, &mut from_bak, &mut EditSlot::default()).unwrap();
        assert_eq!(outcome(&from_bak), None);
        assert!(!vault_path(&dir).exists());
    }

    /// 다른 기기가 비밀번호를 바꾼 같은 키 세대 파일을 합치면 그 비밀번호가 이기고, 따로 알립니다(새 문구). 판단하지 못한
    /// 저장 뒤의 따라잡기(`catch_up`)도 받은 헤더 변경을 버리지 않고 알리며, 받아들일 수 없는 파일은
    /// 남기지 않고 `vault_changed`입니다(이 앱이 쓴 새 키 세대 파일일 수 있음).
    #[test]
    fn password_changed_elsewhere_is_merged_and_reported() {
        const NEW: &str = "staple-orbit-lantern-0002";
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        note(&dir, &mut open, &mut slot, "Kept");
        let change_elsewhere = |dir: &VaultDir| {
            let mut twin = try_unlock(dir, crate::test_support::MASTER)
                .or_else(|_| try_unlock(dir, NEW))
                .unwrap();
            let master = MasterPassword::new(secret(NEW)).unwrap();
            twin.unlocked
                .change_password(&master, KdfParams::INSECURE_TEST_COST)
                .unwrap();
            dir.save_vault(
                &twin.unlocked,
                &twin.unlocked.body,
                APP_VERSION,
                twin.expected,
            )
            .unwrap();
        };
        change_elsewhere(&dir);
        check(&dir, &mut open, &mut slot).unwrap();
        assert_eq!(outcome(&open), Some(Outcome::MergedPassword));
        assert!(try_unlock(&dir, NEW).is_ok());

        // 따라잡기: 판단하지 못한 저장 뒤 디스크에서 비밀번호가 또 바뀌었습니다.
        let seq = open.file_change.unwrap().seq;
        change_elsewhere(&dir);
        save::catch_up(&dir, &mut open).unwrap();
        assert_eq!(
            open.file_change.map(|c| (c.seq, c.outcome)),
            Some((seq + 1, Outcome::MergedPassword))
        );

        // 따라잡기는 다른 볼트 파일을 남기지 않습니다.
        let (_other_tmp, other) = created();
        let foreign = other.read_vault().unwrap().unwrap();
        fs::write(vault_path(&dir), &foreign).unwrap();
        slot.unsure = true;
        assert_eq!(
            save_entry(&dir, &mut open, &mut slot, edit(KindName::Note, "Blocked")).err(),
            Some(CommandError::VaultChanged)
        );
        assert_eq!(fs::read(vault_path(&dir)).unwrap(), foreign);
        assert!(set_aside(&dir).is_empty());
    }

    /// 블롭 정리는 디스크의 지금 볼트 파일(이 앱이 쓴 파일이 아님)이 참조하는 블롭을 지우지 않고, 그 파일을 열지 못하면
    /// (복사 중) 아무것도 지우지 않습니다.
    #[test]
    fn cleanup_keeps_blobs_of_the_current_disk_file() {
        let (_tmp, dir) = created();
        let mut ours = unlock(&dir);
        let mut slot = EditSlot::default();
        note(&dir, &mut ours, &mut slot, "Ours");
        // 다른 기기 사본이 첨부를 더해 볼트 폴더에 썼습니다(우리는 아직 모름).
        let mut theirs = unlock(&dir);
        let mut other_slot = EditSlot {
            install: Some(InstallId::random().unwrap()),
            staged: Some(StagedFile {
                name: "test-file-0001.txt".to_owned(),
                bytes: SecretBytes::copy_from(&mut b"test-secret-0001".to_vec()),
            }),
            ..EditSlot::default()
        };
        save_entry(
            &dir,
            &mut theirs,
            &mut other_slot,
            edit(KindName::File, "File"),
        )
        .unwrap();
        let blobs = dir.blob_ids().unwrap();
        assert_eq!(blobs.len(), 1);
        assert_eq!(save::cleanup_blobs(&dir, &ours), Some(0));
        assert_eq!(dir.blob_ids().unwrap(), blobs);
        fs::write(vault_path(&dir), b"{ \"format\"").unwrap();
        assert_eq!(save::cleanup_blobs(&dir, &ours), None);
        assert_eq!(dir.blob_ids().unwrap(), blobs);
    }
}
