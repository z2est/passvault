//! 열린 볼트의 쓰기 명령. 본문을 고치는 판단은 `crate::edit`, 저장은 `crate::save`, 첨부
//! 파일과 대화상자는 `crate::attachment`가 합니다.
//!
//! # Security
//!
//! 모든 명령은 부른 창이 지금 main 창이고 볼트가 열려 있을 때만 받습니다(`AppState::edit`, `with_open`). 아니면
//! `vault_locked`입니다. 쓰는 동안 열린 볼트를 세션에서 꺼내 두므로 잠금이 저장을 기다리지 않고, 저장 중에 잠갔으면
//! 끝난 뒤 키를 버립니다. 인자는 isolation 훅이 확인했어도 여기서 다시 검증합니다(항목 ID, 칸 경로, 설치 ID, 환경변수
//! 이름, 길이 상한). 파일 경로는 화면에서 받지도 화면에 돌려주지도 않습니다. 대화상자는 Rust가 엽니다.

use passvault_core::{EntryId, InstallId, VaultDir};
use passvault_crdt::VaultBody;
use serde::Serialize;
use tauri::{AppHandle, Manager, Runtime, WebviewWindow};

use super::{CommandError, blocking, edit_open, now};
use crate::attachment::{self, ExportResult, PendingExport, Picked};
use crate::edit::{self, EntryEdit, FileRef, Writer};
use crate::save::{self, Saved};
use crate::state::{AppState, EditSlot};
use crate::unlock::OpenVault;
use crate::vault_view;

/// `vault_save_entry`의 결과.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SaveResult {
    /// 저장한 항목의 ID(새 항목이면 새 ID).
    pub(crate) id: String,
    /// 디스크 파일이 앱 밖에서 바뀌어 그 내용과 병합한 뒤 저장했습니다.
    pub(crate) merged: bool,
}

/// 열린 볼트의 본문 사본에 `f`로 쓰고 저장합니다. 설치 ID는 처음 쓸 때 정합니다. 저장이 성공했을 때만 열린 볼트가
/// 바뀌고, 그 뒤 참조가 없는 블롭을 정리합니다. 지난 저장이 실패했으면 쓰기 전에 디스크를 따라잡습니다(`catch_up`).
pub(crate) fn write<T>(
    dir: &VaultDir,
    open: &mut OpenVault,
    slot: &mut EditSlot,
    f: impl FnOnce(&Writer<'_>, &mut VaultBody) -> Result<T, CommandError>,
) -> Result<(T, Saved), CommandError> {
    let install = ready(dir, open, slot)?;
    let mut next = open.body.clone();
    let value = {
        let writer = Writer {
            keys: &open.unlocked.keys,
            install,
            now: now(),
        };
        f(&writer, &mut next)?
    };
    let saved = save::save(dir, open, next).inspect_err(|_| slot.unsure = true)?;
    save::cleanup(dir, open);
    Ok((value, saved))
}

/// 쓰기 전 준비: 설치 ID를 처음 쓸 때 정하고, 지난 저장이 실패했으면 디스크를 따라잡습니다(`catch_up`). 키 교체
/// (`rotate::finish`)와 설정 변경도 거칩니다.
pub(crate) fn ready(
    dir: &VaultDir,
    open: &mut OpenVault,
    slot: &mut EditSlot,
) -> Result<InstallId, CommandError> {
    let install: InstallId = match slot.install {
        Some(install) => install,
        None => *slot.install.insert(save::install_id(dir, open)?),
    };
    if slot.unsure {
        save::catch_up(dir, open)?;
        slot.unsure = false;
    }
    Ok(install)
}

/// 항목 하나를 만들거나 고쳐 저장합니다.
#[tauri::command]
pub(crate) async fn vault_save_entry<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
    edit: EntryEdit,
) -> Result<SaveResult, CommandError> {
    let label = window.label().to_owned();
    blocking(CommandError::SaveFailed, move || {
        let state = app.state::<AppState>();
        state.with_dir(|dir| state.edit(&label, |open, slot| save_entry(dir, open, slot, edit)))
    })
    .await
}

/// [`vault_save_entry`]의 몸통입니다(테스트가 같은 길을 부름).
pub(crate) fn save_entry(
    dir: &VaultDir,
    open: &mut OpenVault,
    slot: &mut EditSlot,
    mut edit: EntryEdit,
) -> Result<SaveResult, CommandError> {
    // 새 첨부는 본문보다 먼저 블롭으로 씁니다. 저장이 실패하면 고른 첨부를 그대로 두어 다시 시도할 수 있습니다.
    let blob = match (&slot.staged, edit.file) {
        (Some(staged), true) => Some((
            save::write_blob(dir, open, &staged.bytes)?,
            staged.bytes.len() as u64,
            staged.name.clone(),
        )),
        (None, true) => return Err(CommandError::InvalidArgument),
        (_, false) => None,
    };
    let (id, saved) = write(dir, open, slot, |w, body| {
        let file = blob.as_ref().map(|(blob_id, size, name)| FileRef {
            blob_id: *blob_id,
            size: *size,
            name,
        });
        edit::apply(w, body, &mut edit, file)
    })?;
    if blob.is_some() {
        slot.staged = None;
    }
    Ok(SaveResult {
        id: id.to_hex(),
        merged: saved.merged,
    })
}

/// 항목을 지우고 저장합니다.
#[tauri::command]
pub(crate) async fn vault_delete_entry<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
    id: String,
) -> Result<Saved, CommandError> {
    let id = vault_view::entry_id(&id)?;
    let label = window.label().to_owned();
    blocking(CommandError::SaveFailed, move || {
        let state = app.state::<AppState>();
        state.with_dir(|dir| state.edit(&label, |open, slot| delete_entry(dir, open, slot, id)))
    })
    .await
}

/// [`vault_delete_entry`]의 몸통입니다.
pub(crate) fn delete_entry(
    dir: &VaultDir,
    open: &mut OpenVault,
    slot: &mut EditSlot,
    id: EntryId,
) -> Result<Saved, CommandError> {
    let ((), saved) = write(dir, open, slot, |w, body| edit::delete(w, body, id))?;
    Ok(saved)
}

/// 충돌한 칸에서 고른 값을 새 도트로 써서 저장합니다.
#[tauri::command]
pub(crate) async fn vault_resolve<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
    id: String,
    path: Vec<String>,
    install: String,
    counter: u64,
) -> Result<Saved, CommandError> {
    let id = vault_view::entry_id(&id)?;
    let path = vault_view::listed_path(path)?;
    let chosen = edit::chosen_dot(&install, counter)?;
    let label = window.label().to_owned();
    blocking(CommandError::SaveFailed, move || {
        let state = app.state::<AppState>();
        state.with_dir(|dir| {
            state.edit(&label, |open, slot| {
                let ((), saved) = write(dir, open, slot, |w, body| {
                    edit::resolve(w, body, id, &path, chosen)
                })?;
                Ok(saved)
            })
        })
    })
    .await
}

/// 파일 열기 대화상자를 Rust가 열고, 고른 파일을 읽어 둡니다. 닫으면 `null`입니다.
/// 대화상자가 열린 동안 잠갔으면 읽지 않고 `vault_locked`입니다.
#[tauri::command]
pub(crate) async fn vault_pick_file<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
) -> Result<Option<Picked>, CommandError> {
    let label = window.label().to_owned();
    blocking(CommandError::FileFailed, move || {
        // 대화상자를 열기 전에 열린 창인지 봅니다(잠긴 창에서 대화상자를 띄우지 않음).
        app.state::<AppState>().with_open(&label, |_| Ok(()))?;
        let Some(path) = attachment::pick(&app)? else {
            return Ok(None);
        };
        // 대화상자가 열린 사이 잠갔으면(창이 바뀜) 고른 파일을 읽지 않습니다.
        app.state::<AppState>().with_open(&label, |_| Ok(()))?;
        // 파일은 열린 볼트를 꺼내기 전에 읽습니다. 느린 파일(네트워크 폴더)을 읽는 동안 읽기 명령이 기다리지 않고,
        // 그사이 잠가도 키가 이 스레드에 남지 않습니다. 넣을 때 창·잠금을 다시 봅니다.
        let staged = attachment::read_staged(&path)?;
        let picked = Picked {
            name: staged.name.clone(),
            size: staged.bytes.len().to_string(),
        };
        app.state::<AppState>().edit(&label, |_, slot| {
            slot.staged = Some(staged);
            Ok(Some(picked))
        })
    })
    .await
}

/// 고른 첨부를 버립니다(편집 취소). 없어도 성공입니다.
#[tauri::command]
pub(crate) async fn vault_unpick_file<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
) -> Result<(), CommandError> {
    edit_open(app, &window, |_, slot| {
        slot.staged = None;
        Ok(())
    })
    .await
}

/// 첨부를 내보낼 곳을 Rust가 저장 대화상자로 받고, 동기화 폴더·다운로드 폴더가 아니면 씁니다.
/// 그런 폴더면 쓰지 않고 `confirm`으로 묻습니다.
#[tauri::command]
pub(crate) async fn vault_export_file<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
    id: String,
) -> Result<ExportResult, CommandError> {
    let id = vault_view::entry_id(&id)?;
    let label = window.label().to_owned();
    blocking(CommandError::FileFailed, move || {
        let state = app.state::<AppState>();
        let name = state.with_open(&label, |open| {
            edit::file_ref(&open.unlocked.keys, &open.body, id)?;
            Ok(vault_view::file_name(&open.body, &id))
        })?;
        let Some(path) = attachment::save(&app, name.clone())? else {
            return Ok(ExportResult::Cancelled);
        };
        if let Some((folder, location)) = attachment::check_target(&path) {
            state.edit(&label, |_, slot| {
                slot.export = Some(PendingExport { id, path });
                Ok(())
            })?;
            return Ok(ExportResult::Confirm {
                folder,
                file_name: name,
                location,
            });
        }
        state.with_dir(|dir| state.edit(&label, |open, _| export(dir, open, id, &path)))
    })
    .await
}

/// 확인을 기다리는 내보내기를 씁니다(`save` 참, "여기에 저장") 또는 버립니다(거짓, "다른 폴더 선택"과 닫기).
#[tauri::command]
pub(crate) async fn vault_export_confirm<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
    save: bool,
) -> Result<ExportResult, CommandError> {
    let label = window.label().to_owned();
    blocking(CommandError::FileFailed, move || {
        let state = app.state::<AppState>();
        state.with_dir(|dir| {
            state.edit(&label, |open, slot| {
                let pending = slot.export.take().ok_or(CommandError::InvalidArgument)?;
                if save {
                    export(dir, open, pending.id, &pending.path)
                } else {
                    Ok(ExportResult::Cancelled)
                }
            })
        })
    })
    .await
}

/// 항목의 첨부를 풀어 `path`에 씁니다. 블롭이 없으면 `entry_missing`, 열지 못하면 `vault_unreadable`입니다.
pub(crate) fn export(
    dir: &VaultDir,
    open: &OpenVault,
    id: EntryId,
    path: &std::path::Path,
) -> Result<ExportResult, CommandError> {
    let (blob_id, size) = edit::file_ref(&open.unlocked.keys, &open.body, id)?;
    let file = dir
        .read_blob(&blob_id)
        .map_err(|_| CommandError::VaultUnreadable)?
        .ok_or(CommandError::EntryMissing)?;
    let plain = open
        .unlocked
        .keys
        .open_blob(&blob_id, size, &file)
        .map_err(|_| CommandError::VaultUnreadable)?;
    attachment::write_export(path, &plain)?;
    Ok(ExportResult::Saved)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use passvault_core::{FieldPath, SecretBytes};
    use passvault_crdt::{EntryKind, paths};
    use serde_json::{Value, json};

    use super::*;
    use crate::attachment::StagedFile;
    use crate::edit::{EnvVarEdit, KindName, SecretText};
    use crate::state::Slot;

    use crate::test_support::{created, unlock};

    fn blank(kind: KindName) -> EntryEdit {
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

    fn var(name: &str, from: Option<&str>, value: Option<&str>) -> EnvVarEdit {
        serde_json::from_value(json!({ "name": name, "from": from, "value": value })).unwrap()
    }

    fn detail(open: &OpenVault, id: &str) -> Value {
        let id = vault_view::entry_id(id).unwrap();
        serde_json::to_value(
            vault_view::detail(&open.unlocked.keys, &open.body, &id, &open.blobs.unreadable)
                .unwrap(),
        )
        .unwrap()
    }

    fn reveal(open: &OpenVault, id: &str, path: &FieldPath) -> String {
        let id = vault_view::entry_id(id).unwrap();
        let revealed = vault_view::reveal(&open.unlocked.keys, &open.body, &id, path).unwrap();
        serde_json::to_value(revealed).unwrap()["value"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn env_names(open: &OpenVault, id: &str) -> Vec<String> {
        detail(open, id)["fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["path"][0] == "env")
            .map(|f| f["path"][1].as_str().unwrap().to_owned())
            .collect()
    }

    /// 네 종류를 만들고 고쳐 저장한 뒤 다시 열면 같습니다. 비밀 칸은 화면 결과(상세)에 값이 없습니다(완료 기준).
    #[test]
    fn four_kinds_round_trip_through_disk() {
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();

        let mut login = blank(KindName::Login);
        login.title = Some("Example".into());
        login.tags = Some(vec!["work".into(), "infra".into()]);
        login.username = Some("dev@example.com".into());
        login.url = Some("https://example.com".into());
        login.password = Some(SecretText::new("test-password-0001"));
        login.notes = Some(SecretText::new("test-note-0001"));
        let login = save_entry(&dir, &mut open, &mut slot, login).unwrap();

        let mut env = blank(KindName::Env);
        env.title = Some("Service".into());
        env.vars = Some(vec![var("API_KEY", None, Some("test-api-key-0001"))]);
        env.env_paste = Some(SecretText::new(
            "export DATABASE_URL=postgres://dev@db.example.com/app\nQUOTE=\"it's\"\n# comment\n",
        ));
        let env = save_entry(&dir, &mut open, &mut slot, env).unwrap();

        let mut note = blank(KindName::Note);
        note.title = Some("Router".into());
        note.notes = Some(SecretText::new("test-note-body-0001\nline 2"));
        let note = save_entry(&dir, &mut open, &mut slot, note).unwrap();

        slot.staged = Some(StagedFile {
            name: "service-account.json".into(),
            bytes: SecretBytes::copy_from(&mut b"{\"test\":\"attachment-0001\"}".to_vec()),
        });
        let mut file = blank(KindName::File);
        file.title = Some("Service account".into());
        file.file = true;
        let file = save_entry(&dir, &mut open, &mut slot, file).unwrap();
        assert!(slot.staged.is_none(), "저장한 첨부는 비웁니다");

        // 화면으로 가는 결과에는 비밀값이 없습니다.
        let shown = serde_json::to_string(&json!([
            detail(&open, &login.id),
            detail(&open, &env.id),
            detail(&open, &note.id),
            detail(&open, &file.id),
        ]))
        .unwrap();
        for value in [
            "test-password-0001",
            "test-note",
            "test-api-key-0001",
            "attachment-0001",
            "postgres",
        ] {
            assert!(!shown.contains(value), "{value}");
        }

        // 편집: 아이디·태그를 바꾸고, 비밀번호는 그대로(null), 메모를 지움.
        let mut edit = blank(KindName::Login);
        edit.id = Some(login.id.clone());
        edit.username = Some("ops@example.com".into());
        edit.tags = Some(vec!["work".into(), "ops".into()]);
        edit.notes = Some(SecretText::new(""));
        save_entry(&dir, &mut open, &mut slot, edit).unwrap();
        // 환경변수: API_KEY 이름 바꾸기(값 그대로), DATABASE_URL 지우기, QUOTE 값 바꾸기.
        let mut edit = blank(KindName::Env);
        edit.id = Some(env.id.clone());
        edit.vars = Some(vec![
            var("SERVICE_KEY", Some("API_KEY"), None),
            var("QUOTE", Some("QUOTE"), Some("test-quote-0002")),
        ]);
        save_entry(&dir, &mut open, &mut slot, edit).unwrap();

        // 다시 엽니다.
        let reopened = unlock(&dir);
        let shown = detail(&reopened, &login.id);
        assert_eq!(shown["title"], "Example");
        assert_eq!(shown["tags"], json!(["ops", "work"]));
        let fields: Vec<&Value> = shown["fields"].as_array().unwrap().iter().collect();
        assert!(
            fields
                .iter()
                .any(|f| f["path"] == json!(["username"])
                    && f["values"] == json!(["ops@example.com"]))
        );
        assert!(!fields.iter().any(|f| f["path"] == json!(["notes"])));
        assert_eq!(
            reveal(&reopened, &login.id, &paths::password()),
            "test-password-0001"
        );
        assert_eq!(env_names(&reopened, &env.id), ["QUOTE", "SERVICE_KEY"]);
        assert_eq!(
            reveal(&reopened, &env.id, &paths::env("SERVICE_KEY").unwrap()),
            "test-api-key-0001"
        );
        assert_eq!(
            reveal(&reopened, &env.id, &paths::env("QUOTE").unwrap()),
            "test-quote-0002"
        );
        assert_eq!(
            reveal(&reopened, &note.id, &paths::notes()),
            "test-note-body-0001\nline 2"
        );
        let shown = detail(&reopened, &file.id);
        assert_eq!(shown["fileName"], "service-account.json");
        let file_id = vault_view::entry_id(&file.id).unwrap();
        let (blob_id, size) =
            edit::file_ref(&reopened.unlocked.keys, &reopened.body, file_id).unwrap();
        let blob = dir.read_blob(&blob_id).unwrap().unwrap();
        let plain = reopened
            .unlocked
            .keys
            .open_blob(&blob_id, size, &blob)
            .unwrap();
        plain.expose(|b| assert_eq!(b, b"{\"test\":\"attachment-0001\"}"));
        assert_eq!(reopened.body, open.body);
    }

    /// 그대로인 칸(null)과 지금 값과 같은 값은 새 도트를 쓰지 않습니다. 종류가 다르거나 종류에 없는 칸은 거부합니다.
    #[test]
    fn unchanged_fields_write_nothing_and_bad_edits_are_refused() {
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        let mut login = blank(KindName::Login);
        login.title = Some("Example".into());
        login.password = Some(SecretText::new("test-password-0001"));
        let login = save_entry(&dir, &mut open, &mut slot, login).unwrap();
        let before = open.body.clone();
        let mut same = blank(KindName::Login);
        same.id = Some(login.id.clone());
        same.title = Some("Example".into());
        same.password = Some(SecretText::new("test-password-0001"));
        save_entry(&dir, &mut open, &mut slot, same).unwrap();
        assert_eq!(open.body.clock(), before.clock());

        let mut wrong = blank(KindName::Note);
        wrong.id = Some(login.id.clone());
        assert_eq!(
            save_entry(&dir, &mut open, &mut slot, wrong).err(),
            Some(CommandError::InvalidArgument)
        );
        let mut extra = blank(KindName::Note);
        extra.username = Some("dev@example.com".into());
        assert_eq!(
            save_entry(&dir, &mut open, &mut slot, extra).err(),
            Some(CommandError::InvalidArgument)
        );
        let mut bad_name = blank(KindName::Env);
        bad_name.vars = Some(vec![var("BAD NAME", None, Some("x"))]);
        assert_eq!(
            save_entry(&dir, &mut open, &mut slot, bad_name).err(),
            Some(CommandError::InvalidArgument)
        );
        let mut dup = blank(KindName::Env);
        dup.vars = Some(vec![var("A", None, Some("1")), var("A", None, Some("2"))]);
        assert_eq!(
            save_entry(&dir, &mut open, &mut slot, dup).err(),
            Some(CommandError::InvalidArgument)
        );
        let mut paste = blank(KindName::Env);
        paste.env_paste = Some(SecretText::new("A=1\nthis is not a variable\n"));
        assert_eq!(
            save_entry(&dir, &mut open, &mut slot, paste).err(),
            Some(CommandError::EnvPasteInvalid)
        );
        let mut no_file = blank(KindName::File);
        no_file.file = true;
        assert_eq!(
            save_entry(&dir, &mut open, &mut slot, no_file).err(),
            Some(CommandError::InvalidArgument)
        );
        // 실패한 저장은 열린 본문을 바꾸지 않습니다.
        assert_eq!(open.body.clock(), before.clock());
        assert_eq!(unlock(&dir).body, open.body);
    }

    /// 지운 항목은 다시 열면 없습니다(완료 기준).
    #[test]
    fn deleted_entry_is_gone_after_reopen() {
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        let mut note = blank(KindName::Note);
        note.title = Some("Old".into());
        note.notes = Some(SecretText::new("test-note-0001"));
        let note = save_entry(&dir, &mut open, &mut slot, note).unwrap();
        let id = vault_view::entry_id(&note.id).unwrap();
        delete_entry(&dir, &mut open, &mut slot, id).unwrap();
        assert!(unlock(&dir).body.entry(&id).is_none());
        assert_eq!(
            delete_entry(&dir, &mut open, &mut slot, id).err(),
            Some(CommandError::EntryMissing)
        );
    }

    /// 앱 밖에서 이 볼트의 파일이 바뀌었으면 덮어쓰지 않고 병합한 뒤 저장합니다. 다른 볼트로 바뀌었으면 병합하지 않고 그
    /// 파일을 다른 이름으로 남긴 뒤 저장합니다.
    #[test]
    fn changed_file_is_merged_and_foreign_file_is_set_aside() {
        let (_tmp, dir) = created();
        let mut ours = unlock(&dir);
        let mut theirs = unlock(&dir);
        let mut slot_a = EditSlot::default();
        let mut slot_b = EditSlot::default();
        let mut a = blank(KindName::Note);
        a.title = Some("Ours".into());
        let a = save_entry(&dir, &mut ours, &mut slot_a, a).unwrap();
        // 다른 기기(다른 설치 ID)가 같은 파일을 고쳐 덮어쓴 것처럼 디스크를 바꿉니다. 그쪽은 우리가 쓴 파일을 몰라
        // 바뀐 파일로 보고 병합합니다.
        slot_b.install = Some(InstallId::random().unwrap());
        let mut b = blank(KindName::Note);
        b.title = Some("Theirs".into());
        let b = save_entry(&dir, &mut theirs, &mut slot_b, b).unwrap();
        assert!(b.merged, "디스크가 바뀌어 병합했습니다");
        // 우리 쪽 다음 저장도 병합합니다. 두 항목이 모두 남습니다.
        let mut c = blank(KindName::Note);
        c.title = Some("Third".into());
        let c = save_entry(&dir, &mut ours, &mut slot_a, c).unwrap();
        assert!(c.merged);
        let reopened = unlock(&dir);
        for id in [&a.id, &b.id, &c.id] {
            assert!(
                reopened
                    .body
                    .entry(&vault_view::entry_id(id).unwrap())
                    .is_some()
            );
        }

        // 다른 볼트로 바꾼 파일은 병합하지 않고 다른 이름으로 남긴 뒤(지우거나 고치지 않음) 열린 볼트로 씁니다.
        let (_other_tmp, other_dir) = created();
        let foreign = other_dir.read_vault().unwrap().unwrap();
        fs::write(dir.path().join("vault.passvault"), &foreign).unwrap();
        let mut d = blank(KindName::Note);
        d.title = Some("Kept".into());
        let d = save_entry(&dir, &mut ours, &mut slot_a, d).unwrap();
        assert!(!d.merged);
        assert_eq!(
            ours.file_change.map(|change| change.outcome),
            Some(crate::external::Outcome::OtherVault)
        );
        let aside: Vec<Vec<u8>> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.to_string_lossy().contains("vault.rejected-"))
            .map(|path| fs::read(path).unwrap())
            .collect();
        assert_eq!(aside, [foreign]);
        let reopened = unlock(&dir);
        for id in [&a.id, &b.id, &c.id, &d.id] {
            assert!(
                reopened
                    .body
                    .entry(&vault_view::entry_id(id).unwrap())
                    .is_some()
            );
        }
    }

    /// `save_vault`가 이름 바꾸기 뒤 `Err`여도 새 파일이 쓰였으면 저장한 것으로 다룹니다.
    #[test]
    fn error_after_rename_is_detected_by_reading_back() {
        let (_tmp, dir) = created();
        let open = unlock(&dir);
        let old = open.expected;
        let mut next = open.body.clone();
        next.raise_min_app_version(crate::APP_VERSION);
        let w = Writer {
            keys: &open.unlocked.keys,
            install: InstallId::random().unwrap(),
            now: 100,
        };
        let id = EntryId::random().unwrap();
        next.create_entry(
            id,
            EntryKind::Note,
            w.install,
            100,
            &w.keys.content_hasher(),
        )
        .unwrap();
        let mut json = next.to_json().unwrap();
        let json = SecretBytes::copy_from(&mut json);
        let written = dir
            .save_vault(&open.unlocked, &json, crate::APP_VERSION, old)
            .unwrap();
        // 쓰였으면 그 파일의 값, 쓰이지 않았으면(디스크가 기대한 옛 파일) 없음.
        assert_eq!(
            crate::save::written_anyway(&dir, &open.unlocked, &json, old),
            Some(written)
        );
        assert_eq!(
            crate::save::written_anyway(&dir, &open.unlocked, &json, Some(written)),
            None
        );
        assert_eq!(
            crate::save::written_anyway(&dir, &open.unlocked, &open.unlocked.body, old),
            None,
            "본문이 다르면 쓰인 것이 아닙니다"
        );
    }

    /// 블롭은 지금 본문, `.bak`, 스냅샷 어느 것도 참조하지 않을 때만 지웁니다(완료 기준).
    #[test]
    fn blob_is_removed_only_when_nothing_refers_to_it() {
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        let stage = |slot: &mut EditSlot, text: &[u8]| {
            slot.staged = Some(StagedFile {
                name: "a.txt".into(),
                bytes: SecretBytes::copy_from(&mut text.to_vec()),
            });
        };
        stage(&mut slot, b"test-attachment-0001");
        let mut file = blank(KindName::File);
        file.title = Some("A".into());
        file.file = true;
        let file = save_entry(&dir, &mut open, &mut slot, file).unwrap();
        let first = dir.blob_ids().unwrap();
        assert_eq!(first.len(), 1);

        // 다른 파일로 바꿉니다. 옛 블롭은 .bak(직전 파일)이 참조하므로 남습니다.
        stage(&mut slot, b"test-attachment-0002");
        let mut replace = blank(KindName::File);
        replace.id = Some(file.id.clone());
        replace.file = true;
        save_entry(&dir, &mut open, &mut slot, replace).unwrap();
        assert_eq!(dir.blob_ids().unwrap().len(), 2);
        // 스냅샷이 옛 블롭을 참조하면 .bak이 바뀌어도 남습니다.
        let snapshot_body = {
            let bak = dir.read_backup().unwrap().unwrap();
            let file = crate::unlock::parse_file(&bak).unwrap();
            open.unlocked
                .reopen(&file, crate::APP_VERSION)
                .unwrap()
                .body
        };
        dir.save_snapshot(&open.unlocked, &snapshot_body).unwrap();
        let mut touch = blank(KindName::File);
        touch.id = Some(file.id.clone());
        touch.title = Some("B".into());
        save_entry(&dir, &mut open, &mut slot, touch).unwrap();
        assert_eq!(dir.blob_ids().unwrap().len(), 2, "스냅샷이 참조합니다");
        // 스냅샷이 없어지고 .bak도 새 파일이면 지웁니다.
        fs::remove_dir_all(dir.path().join("snapshots")).unwrap();
        let mut touch = blank(KindName::File);
        touch.id = Some(file.id.clone());
        touch.title = Some("C".into());
        save_entry(&dir, &mut open, &mut slot, touch).unwrap();
        let left = dir.blob_ids().unwrap();
        assert_eq!(left.len(), 1);
        assert!(!left.contains(&first[0]));

        // 저장이 실패하면 새 블롭은 참조가 없고 다음 저장 뒤 정리됩니다.
        stage(&mut slot, b"test-attachment-0003");
        let mut broken = blank(KindName::File);
        broken.id = Some(file.id.clone());
        broken.file = true;
        broken.tags = Some(vec![String::new()]);
        assert_eq!(
            save_entry(&dir, &mut open, &mut slot, broken).err(),
            Some(CommandError::InvalidArgument)
        );
        assert!(slot.staged.is_some(), "실패하면 고른 첨부를 둡니다");
        assert_eq!(dir.blob_ids().unwrap().len(), 2);
        slot.staged = None;
        let mut touch = blank(KindName::File);
        touch.id = Some(file.id);
        touch.title = Some("D".into());
        save_entry(&dir, &mut open, &mut slot, touch).unwrap();
        assert_eq!(dir.blob_ids().unwrap(), left);
    }

    /// 충돌 해결은 고른 값 하나를 새 도트로 써서 두 값을 모두 덮습니다(crdt 시나리오와 같은 결과).
    #[test]
    fn resolve_covers_both_values_with_new_dot() {
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        let mut login = blank(KindName::Login);
        login.title = Some("Example".into());
        login.password = Some(SecretText::new("test-password-0001"));
        let login = save_entry(&dir, &mut open, &mut slot, login).unwrap();
        let id = vault_view::entry_id(&login.id).unwrap();
        // 다른 기기가 같은 칸을 동시에 고친 상태를 만듭니다.
        let keys = &open.unlocked.keys;
        let ours_install = slot.install.unwrap();
        let other_install = InstallId::random().unwrap();
        let mut ours = open.body.clone();
        let mut theirs = open.body.clone();
        for (body, install, title, password) in [
            (&mut ours, ours_install, "Title A", "test-password-000a"),
            (&mut theirs, other_install, "Title B", "test-password-000b"),
        ] {
            let w = Writer {
                keys,
                install,
                now: 200,
            };
            w_set(&w, body, id, title, password);
        }
        let theirs_copy = theirs.clone();
        ours.merge_sync(&theirs, ours_install, other_install)
            .unwrap();
        open.body = ours;
        let shown = detail(&open, &login.id);
        let password = shown["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["path"] == json!(["password"]))
            .unwrap()
            .clone();
        let pick = password["conflict"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["install"] == other_install.to_hex())
            .unwrap()
            .clone();
        assert_eq!(pick["tail"], "000b");
        let title = shown["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["path"] == json!(["title"]))
            .unwrap()
            .clone();
        assert_eq!(title["conflict"].as_array().unwrap().len(), 2);
        let title_pick = title["conflict"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["value"] == "Title A")
            .unwrap()
            .clone();

        for (path, pick) in [(paths::password(), &pick), (paths::title(), &title_pick)] {
            let chosen = edit::chosen_dot(
                pick["install"].as_str().unwrap(),
                pick["counter"].as_u64().unwrap(),
            )
            .unwrap();
            write(&dir, &mut open, &mut slot, |w, body| {
                edit::resolve(w, body, id, &path, chosen)
            })
            .unwrap();
        }
        let reopened = unlock(&dir);
        assert!(!reopened.body.entry(&id).unwrap().has_conflict());
        assert_eq!(
            reveal(&reopened, &login.id, &paths::password()),
            "test-password-000b"
        );
        assert_eq!(detail(&reopened, &login.id)["title"], "Title A");
        // 해결한 값은 새 도트이고, 해결 전 다른 기기의 상태와 병합해도 다시 충돌하지 않습니다.
        let mut merged = reopened.body.clone();
        merged.merge(&theirs_copy).unwrap();
        assert!(!merged.entry(&id).unwrap().has_conflict());
        // 충돌하지 않은 칸은 해결할 것이 없습니다.
        let chosen = edit::chosen_dot(&ours_install.to_hex(), 1).unwrap();
        assert_eq!(
            write(&dir, &mut open, &mut slot, |w, body| edit::resolve(
                w,
                body,
                id,
                &paths::password(),
                chosen
            ))
            .err(),
            Some(CommandError::InvalidArgument)
        );
    }

    fn w_set(w: &Writer<'_>, body: &mut VaultBody, id: EntryId, title: &str, password: &str) {
        let mut edit = blank(KindName::Login);
        edit.id = Some(id.to_hex());
        edit.title = Some(title.into());
        edit.password = Some(SecretText::new(password));
        edit::apply(w, body, &mut edit, None).unwrap();
    }

    /// 저장이 실패한 뒤(이름 바꾸기 뒤 오류로 쓰였는지 모름) 다음 쓰기는 디스크를 먼저 따라잡아, 이미 쓰인 도트를 다른
    /// 내용으로 다시 쓰지 않습니다.
    #[test]
    fn write_after_unsure_failure_catches_up_with_disk() {
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        let mut first = blank(KindName::Note);
        first.title = Some("First".into());
        save_entry(&dir, &mut open, &mut slot, first).unwrap();
        // 판단하지 못한 저장: 디스크에는 쓰였지만 열린 볼트는 모릅니다.
        let install = slot.install.unwrap();
        let mut next = open.body.clone();
        let w = Writer {
            keys: &open.unlocked.keys,
            install,
            now: 300,
        };
        let mut lost = blank(KindName::Note);
        lost.title = Some("Written".into());
        let written_id = edit::apply(&w, &mut next, &mut lost, None).unwrap();
        next.raise_min_app_version(crate::APP_VERSION);
        let mut json = next.to_json().unwrap();
        let json = SecretBytes::copy_from(&mut json);
        dir.save_vault(&open.unlocked, &json, crate::APP_VERSION, open.expected)
            .unwrap();
        // 그 상태에서 다음 쓰기는 같은 도트에 다른 내용을 써 거부됩니다(실패를 기억함).
        let mut other = blank(KindName::Note);
        other.title = Some("Other".into());
        assert_eq!(
            save_entry(&dir, &mut open, &mut slot, other).err(),
            Some(CommandError::VaultChanged)
        );
        assert!(slot.unsure);
        // 다음 쓰기는 디스크를 따라잡은 뒤 새 도트로 씁니다.
        let mut again = blank(KindName::Note);
        again.title = Some("Again".into());
        let again = save_entry(&dir, &mut open, &mut slot, again).unwrap();
        assert!(!slot.unsure);
        let reopened = unlock(&dir);
        assert!(reopened.body.entry(&written_id).is_some());
        assert!(
            reopened
                .body
                .entry(&vault_view::entry_id(&again.id).unwrap())
                .is_some()
        );
    }

    /// 병합 뒤 두 번째 저장이 실패하면 열린 볼트의 헤더도 그대로입니다. 성공하면 디스크 헤더(다른 기기의 비밀번호
    /// 변경)를 받고 바뀐 것을 결과에 담습니다.
    #[cfg(unix)]
    #[test]
    fn failed_second_save_keeps_header() {
        use std::os::unix::fs::PermissionsExt;

        let (_tmp, dir) = created();
        let mut ours = unlock(&dir);
        let mut theirs = unlock(&dir);
        let original = ours.unlocked.header.clone();
        // 다른 기기(여기서는 다른 열린 사본)가 비밀번호를 바꿔 저장합니다.
        let new_master = passvault_core::MasterPassword::new(crate::test_support::secret(
            "test-new-master-0002",
        ))
        .unwrap();
        theirs
            .unlocked
            .change_password(&new_master, passvault_core::KdfParams::INSECURE_TEST_COST)
            .unwrap();
        dir.save_vault(
            &theirs.unlocked,
            &theirs.unlocked.body,
            crate::APP_VERSION,
            theirs.expected,
        )
        .unwrap();
        let disk_header = theirs.unlocked.header.clone();
        assert_ne!(original, disk_header);
        // 볼트 폴더에 쓰지 못하게 해 병합 뒤 두 번째 저장을 실패시킵니다.
        let mut slot = EditSlot {
            install: Some(InstallId::random().unwrap()),
            ..EditSlot::default()
        };
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).unwrap();
        let mut note = blank(KindName::Note);
        note.title = Some("Note".into());
        let failed = save_entry(&dir, &mut ours, &mut slot, note);
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(failed.is_err());
        assert_eq!(ours.unlocked.header, original, "실패하면 헤더도 그대로");
        // 다시 저장하면 디스크를 따라잡고(헤더 받음) 씁니다.
        let mut note = blank(KindName::Note);
        note.title = Some("Note".into());
        save_entry(&dir, &mut ours, &mut slot, note).unwrap();
        assert_eq!(ours.unlocked.header, disk_header);
        // 다른 기기가 비밀번호를 한 번 더 바꾸면, 병합한 저장의 결과에 디스크 헤더가 이긴 것을 담습니다.
        theirs.expected = ours.expected;
        let pw3 = passvault_core::MasterPassword::new(crate::test_support::secret(
            "test-new-master-0003",
        ))
        .unwrap();
        theirs
            .unlocked
            .change_password(&pw3, passvault_core::KdfParams::INSECURE_TEST_COST)
            .unwrap();
        dir.save_vault(
            &theirs.unlocked,
            &theirs.unlocked.body,
            crate::APP_VERSION,
            theirs.expected,
        )
        .unwrap();
        let mut next = ours.body.clone();
        next.raise_min_app_version(crate::APP_VERSION);
        let saved = crate::save::save(&dir, &mut ours, next).unwrap();
        assert!(saved.merged);
        assert_eq!(
            saved.header_change,
            Some(passvault_core::HeaderChange::PasswordReplaced)
        );
        assert_eq!(ours.unlocked.header, theirs.unlocked.header);
    }

    /// 다른 창이나 잠근 뒤의 쓰기는 거부합니다. 저장 중에 잠그면 끝난 뒤 열린 볼트를 돌려놓지 않습니다(완료 기준).
    #[test]
    fn other_window_and_locked_state_refuse_writes() {
        let (_tmp, dir) = created();
        let open = unlock(&dir);
        let state = crate::state::AppState::new(dir.path().to_path_buf());
        state.attach_window("main");
        let epoch = state.begin_unlock("main").unwrap();
        state.install(epoch, Slot::Open(Box::new(open))).unwrap();
        let save = |window: &str| {
            state.with_dir(|dir| {
                state.edit(window, |open, slot| {
                    let mut note = blank(KindName::Note);
                    note.title = Some("Note".into());
                    save_entry(dir, open, slot, note)
                })
            })
        };
        assert_eq!(save("main-1").err(), Some(CommandError::VaultLocked));
        assert!(save("main").is_ok());
        // 저장하는 동안 잠그면 저장은 끝나도 볼트는 열린 채로 남지 않습니다.
        let during = state.edit("main", |_, _| {
            state.lock();
            Ok(())
        });
        assert_eq!(during, Ok(()));
        assert!(!state.is_open());
        assert_eq!(save("main").err(), Some(CommandError::VaultLocked));
        assert_eq!(
            state.with_open("main", |_| Ok(())).err(),
            Some(CommandError::VaultLocked)
        );
    }
}
