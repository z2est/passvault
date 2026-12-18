//! 백업 내보내기·복원·가져오기 명령. 판단은 모두 `crate::backup`이 합니다.
//!
//! # Security
//!
//! - 내보내기와 가져오기는 부른 창이 지금 main 창이고 볼트가 열려 있을 때만 받습니다(`AppState::edit`,
//!   `with_open`). 통째 복원은 부른 창이 지금 main 창이고 볼트가 열려 있지 않을 때만 받습니다. 진행 중인 복원은 세션에
//!   두고 잠그면 버립니다(`AppState::take_restore`·`put_restore`). 잠근 뒤 끝난 일의 결과는 두지 않습니다.
//! - 파일 경로는 화면에서 받지도 화면에 돌려주지도 않습니다. 대화상자는 Rust가 엽니다(`crate::attachment`).
//! - 골라서 가져오기의 고른 ID는 사본에 현재 값이 있는 항목인지 Rust가 다시 봅니다(`pick::parse_picks`). 남긴
//!   사본(`restore_open_copy`)의 경로도 화면에서 받지 않습니다. 저장이 남길 때 열린 볼트에 둔 것(`OpenVault::set_aside_copy`)만 씁니다.
//! - 비밀번호와 복구 단어 인자는 받자마자 `SecretString::copy_from`으로 옮기고 받은 `String`을 지웁니다. 길이는
//!   `MasterPassword::new`·`RecoveryPhrase::parse`·`setup::new_password`가 다시 봅니다.

use passvault_core::{KdfCost, SecretString, VaultDir};
use passvault_crdt::VaultBody;
use tauri::{AppHandle, Manager, Runtime, WebviewWindow};

use super::{CommandError, blocking, now};
use crate::attachment;
use crate::backup::{self, ExportResult, Mode, PendingRestore, RestoreDone, RestoreStep, Source};
use crate::commands::edit::ready;
use crate::keychain::KdfStore;
use crate::save;
use crate::state::{AppState, Epoch};
use crate::unlock::OpenVault;

/// 통째 복원을 복구 키로 열었을 때 새 비밀번호의 KDF 비용(처음 설정과 같음).
const NEW_PASSWORD_COST: KdfCost = KdfCost::DEFAULT;

/// 저장 대화상자로 고른 곳에 열린 볼트를 내보냅니다. 동기화 폴더·다운로드 폴더면 묻고, 볼트 폴더 안이면
/// `backup_in_vault_folder`입니다.
#[tauri::command]
pub(crate) async fn backup_export<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
) -> Result<ExportResult, CommandError> {
    let label = window.label().to_owned();
    blocking(CommandError::FileFailed, move || {
        let state = app.state::<AppState>();
        // 대화상자를 열기 전에 열린 창인지 봅니다(블로킹 스레드에서).
        state.with_open(&label, |_| Ok(()))?;
        let name = backup::default_name(now());
        let Some(path) = attachment::save(&app, name)? else {
            return Ok(ExportResult::Cancelled);
        };
        state.with_dir(|dir| backup::check_not_vault_folder(dir, &path))?;
        if let Some((folder, location)) = attachment::check_target(&path) {
            let file_name = attachment::file_name_of(&path);
            state.edit(&label, |_, slot| {
                slot.backup_export = Some(path);
                Ok(())
            })?;
            return Ok(ExportResult::Confirm {
                folder,
                file_name,
                location,
            });
        }
        write(&state, &label, path)
    })
    .await
}

/// 확인을 기다리는 내보내기를 씁니다(`save` 참, "여기에 저장") 또는 버립니다(거짓, "다른 폴더 선택"과 닫기).
#[tauri::command]
pub(crate) async fn backup_export_confirm<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
    save: bool,
) -> Result<ExportResult, CommandError> {
    let label = window.label().to_owned();
    blocking(CommandError::FileFailed, move || {
        let state = app.state::<AppState>();
        let path = state.edit(&label, |_, slot| {
            slot.backup_export
                .take()
                .ok_or(CommandError::InvalidArgument)
        })?;
        if save {
            write(&state, &label, path)
        } else {
            Ok(ExportResult::Cancelled)
        }
    })
    .await
}

/// 열린 볼트를 `path`에 씁니다. 지난 저장이 실패했으면 디스크를 먼저 따라잡고, `vault.bak`으로 열어 디스크에 볼트
/// 파일이 없거나 깨졌으면 먼저 저장합니다(쓰기 명령은 바로 저장하므로 그 밖의 저장하지 않은 변경은 없음).
fn write(
    state: &AppState,
    label: &str,
    path: std::path::PathBuf,
) -> Result<ExportResult, CommandError> {
    let progress = |done, total| state.set_progress(done, total);
    // 저장 대화상자를 닫고 일을 시작했습니다. 화면은 이때부터 진행 중 대화상자를 보입니다.
    state.set_progress(0, 0);
    let result = state.with_dir(|dir| {
        state.edit(label, |open, slot| {
            backup::save_before_export(dir, open, slot)?;
            let exported = backup::export(dir, open, &path, now(), &progress)?;
            let location = path
                .parent()
                .map(attachment::folder_name)
                .unwrap_or_default();
            let result = ExportResult::Saved {
                file_name: attachment::file_name_of(&path),
                entries: exported.entries,
                size: exported.size.to_string(),
                location,
                skipped: exported.skipped,
            };
            slot.last_backup = Some(path);
            Ok(result)
        })
    });
    state.clear_progress();
    result
}

/// 마지막으로 내보낸 백업을 Finder에서 보여 줍니다("폴더에서 보기").
#[tauri::command]
pub(crate) async fn backup_reveal<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
) -> Result<(), CommandError> {
    let label = window.label().to_owned();
    blocking(CommandError::FileFailed, move || {
        let path = app.state::<AppState>().edit(&label, |_, slot| {
            slot.last_backup
                .clone()
                .ok_or(CommandError::InvalidArgument)
        })?;
        attachment::reveal(&app, &path)
    })
    .await
}

/// 진행 중 대화상자의 "첨부 N개 중 M개"입니다. 일하지 않으면 `null`, 첨부가 없으면 `total`이 0입니다. 내보내기는 저장
/// 대화상자를 닫고 일을 시작한 뒤에야 `null`이 아니므로 화면은 그때 진행 중 대화상자를 띄웁니다.
#[tauri::command]
pub(crate) async fn backup_progress<R: Runtime>(
    app: AppHandle<R>,
) -> Result<Option<Progress>, CommandError> {
    Ok(app
        .state::<AppState>()
        .progress()
        .map(|(done, total)| Progress { done, total }))
}

/// `backup_progress`의 결과.
#[derive(serde::Serialize)]
pub(crate) struct Progress {
    done: u32,
    total: u32,
}

/// 파일 대화상자로 백업을 고르고 복원을 시작합니다. 볼트가 열려 있으면 가져오기, 아니면 통째 복원입니다.
#[tauri::command]
pub(crate) async fn restore_open<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
) -> Result<RestoreStep, CommandError> {
    let label = window.label().to_owned();
    let (epoch, open) = app.state::<AppState>().begin_restore(&label)?;
    blocking(CommandError::FileFailed, move || {
        let state = app.state::<AppState>();
        if open {
            state.with_open(&label, |_| Ok(()))?;
        }
        let Some(path) = attachment::pick(&app)? else {
            return Ok(RestoreStep::Cancelled);
        };
        let source = Source::open(&path)?;
        let (pending, step) = state.with_dir(|dir| {
            if open {
                // 열린 볼트를 세션에서 꺼내 잠금 밖에서 나눕니다(본문 복호화·해석).
                state.edit(&label, |vault, _| {
                    PendingRestore::begin(source, dir, KdfStore::APP, Some(vault))
                })
            } else {
                PendingRestore::begin(source, dir, KdfStore::APP, None)
            }
        })?;
        state.put_restore(epoch, Box::new(pending));
        Ok(step)
    })
    .await
}

/// 진행 중인 복원을 꺼내 `f`를 블로킹 스레드에서 부르고, 성공했거나 다시 입력할 오류(`backup::keeps_restore`)면
/// 돌려놓습니다.
async fn step<R: Runtime>(
    app: AppHandle<R>,
    window: &WebviewWindow<R>,
    f: impl FnOnce(&AppState, &str, &mut PendingRestore) -> Result<RestoreStep, CommandError>
    + Send
    + 'static,
) -> Result<RestoreStep, CommandError> {
    let label = window.label().to_owned();
    blocking(CommandError::RestoreState, move || {
        let state = app.state::<AppState>();
        let (mut pending, epoch) = state.take_restore(&label)?;
        let result = f(&state, &label, &mut pending);
        state.clear_progress();
        // 다시 입력할 오류와, Notice의 "골라서 가져오기"로 이어 갈 오류는 복원을 남깁니다.
        let retry = result
            .as_ref()
            .is_err_and(|error| backup::keeps_restore(*error));
        if result.is_ok() || retry {
            state.put_restore(epoch, pending);
        }
        result
    })
    .await
}

/// 이전 볼트의 스냅샷을 지우고 복원하기로 했습니다(`desktop-restore-remnants`의 "복원").
#[tauri::command]
pub(crate) async fn restore_remnants<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
) -> Result<RestoreStep, CommandError> {
    step(app, &window, |_, _, pending| {
        pending.accept_remnants(KdfStore::APP)
    })
    .await
}

/// 무거운 백업을 열기로 했습니다(`desktop-restore-heavy`의 "열기").
#[tauri::command]
pub(crate) async fn restore_confirm_kdf<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
) -> Result<RestoreStep, CommandError> {
    step(app, &window, |_, _, pending| pending.confirm_kdf()).await
}

/// 백업의 마스터 비밀번호로 엽니다.
#[tauri::command]
pub(crate) async fn restore_password<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
    mut password: String,
) -> Result<RestoreStep, CommandError> {
    let password = SecretString::copy_from(&mut password);
    step(app, &window, move |_, _, pending| {
        pending.password(KdfStore::APP, password)
    })
    .await
}

/// 백업의 복구 키로 엽니다.
#[tauri::command]
pub(crate) async fn restore_recovery<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
    mut words: String,
) -> Result<RestoreStep, CommandError> {
    let words = SecretString::copy_from(&mut words);
    step(app, &window, move |_, _, pending| pending.recovery(words)).await
}

/// 복구 키로 연 통째 복원의 새 마스터 비밀번호를 정합니다.
#[tauri::command]
pub(crate) async fn restore_new_password<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
    mut password: String,
    mut confirm: String,
) -> Result<RestoreStep, CommandError> {
    let password = SecretString::copy_from(&mut password);
    let confirm = SecretString::copy_from(&mut confirm);
    step(app, &window, move |_, _, pending| {
        pending.new_password(password, confirm, NEW_PASSWORD_COST)
    })
    .await
}

/// 열린 백업의 블롭을 모두 열어 봅니다(쓰지 않음). 열 수 없는 첨부가 없으면 이어서 마지막 확인입니다.
#[tauri::command]
pub(crate) async fn restore_verify<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
) -> Result<RestoreStep, CommandError> {
    step(app, &window, |state, label, pending| {
        let progress = |done, total| state.set_progress(done, total);
        // 남긴 사본의 첨부는 볼트 폴더에서 읽고 지금 볼트의 키로도 열어 보므로 열린 볼트를 꺼냅니다. 묶음은 세션 밖에서
        // 확인합니다(크기에 비례해 오래 걸림).
        let blobs = state.with_dir(|dir| {
            if pending.is_copy() {
                state.edit(label, |open, _| {
                    pending.verify(dir, Some(&open.unlocked), &progress)
                })
            } else {
                pending.verify(dir, None, &progress)
            }
        })?;
        match blobs {
            Some(blobs) => Ok(blobs),
            None => last_step(state, label, pending),
        }
    })
    .await
}

/// 열 수 없는 첨부를 확인하고 계속합니다(`desktop-restore-blobs`의 "계속").
#[tauri::command]
pub(crate) async fn restore_continue<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
) -> Result<RestoreStep, CommandError> {
    step(app, &window, last_step).await
}

/// 마지막 확인. 가져오기는 열린 볼트를 세션에서 꺼내 잠금 밖에서 합쳐 봅니다(`AppState::edit`).
fn last_step(
    state: &AppState,
    label: &str,
    pending: &mut PendingRestore,
) -> Result<RestoreStep, CommandError> {
    match pending.mode {
        Mode::Whole => pending.proceed(None),
        Mode::Import => state.edit(label, |open, _| pending.proceed(Some(open))),
    }
}

/// 같은 볼트·같은 키 세대 백업을 합칠지(`pick` 거짓), 골라서 가져올지(참) 정했습니다(`desktop-restore-mode`의 "계속").
#[tauri::command]
pub(crate) async fn restore_mode<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
    pick: bool,
) -> Result<RestoreStep, CommandError> {
    step(app, &window, move |_, _, pending| pending.choose(pick)).await
}

/// 합칠 수 없다는(`backup_cannot_merge`) 또는 새로 더할 것이 없다는(`backup_nothing_new`) Notice의 "골라서 가져오기"
/// 입니다. 남겨 둔 복원을 고르기 목록으로 잇습니다.
#[tauri::command]
pub(crate) async fn restore_pick<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
) -> Result<RestoreStep, CommandError> {
    step(app, &window, |state, label, pending| {
        state.edit(label, |open, _| pending.pick_instead(open))
    })
    .await
}

/// 고른 항목을 가져옵니다(`desktop-restore`의 "항목 N개 가져오기"). `ids`는 고르기 목록의 항목 ID입니다.
#[tauri::command]
pub(crate) async fn restore_import<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
    ids: Vec<String>,
) -> Result<RestoreDone, CommandError> {
    let label = window.label().to_owned();
    blocking(CommandError::SaveFailed, move || {
        let state = app.state::<AppState>();
        let (pending, epoch) = state.take_restore(&label)?;
        if !pending.is_ready(true) {
            state.put_restore(epoch, pending);
            return Err(CommandError::RestoreState);
        }
        let progress = |done, total| state.set_progress(done, total);
        let result = state.with_dir(|dir| {
            state.edit(&label, |open, slot| {
                let install = ready(dir, open, slot)?;
                backup::finish_pick(
                    dir,
                    open,
                    *pending,
                    &ids,
                    install,
                    now(),
                    &progress,
                    &mut save_and_clean(&mut slot.unsure),
                )
            })
        });
        state.clear_progress();
        result
    })
    .await
}

/// 볼트 폴더에 다른 이름으로 남긴 사본(앱 밖 변경으로 거부한 볼트 파일)에서 골라서 가져오기를 시작합니다. 사본의
/// 경로는 저장이 남길 때 열린 볼트에 둔 것(`OpenVault::set_aside_copy`, 마지막에 남긴 파일)이고 화면에서 받지 않습니다.
/// 없으면 `invalid_argument`입니다.
#[tauri::command]
pub(crate) async fn restore_open_copy<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
) -> Result<RestoreStep, CommandError> {
    let label = window.label().to_owned();
    let (epoch, open) = app.state::<AppState>().begin_restore(&label)?;
    if !open {
        return Err(CommandError::VaultLocked);
    }
    blocking(CommandError::FileFailed, move || {
        open_copy(&app.state::<AppState>(), &label, epoch, KdfStore::APP)
    })
    .await
}

/// [`restore_open_copy`]의 본문: 열린 볼트에 둔 남긴 사본을 열어 진행 중인 복원으로 둡니다.
fn open_copy(
    state: &AppState,
    label: &str,
    epoch: Epoch,
    store: KdfStore,
) -> Result<RestoreStep, CommandError> {
    let path = state.edit(label, |vault, _| {
        vault
            .set_aside_copy
            .clone()
            .ok_or(CommandError::InvalidArgument)
    })?;
    let source = Source::open_copy(&path)?;
    let (pending, step) = state.edit(label, |vault, _| {
        PendingRestore::begin_copy(source, store, vault)
    })?;
    state.put_restore(epoch, Box::new(pending));
    Ok(step)
}

/// 확인한 복원을 씁니다. 통째 복원은 복원한 볼트를 열고, 가져오기는 합친 볼트를 저장합니다.
#[tauri::command]
pub(crate) async fn restore_finish<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
) -> Result<RestoreDone, CommandError> {
    let label = window.label().to_owned();
    blocking(CommandError::SaveFailed, move || {
        let state = app.state::<AppState>();
        let (pending, epoch) = state.take_restore(&label)?;
        if !pending.is_ready(false) {
            state.put_restore(epoch, pending);
            return Err(CommandError::RestoreState);
        }
        let progress = |done, total| state.set_progress(done, total);
        let result = match pending.mode {
            Mode::Whole => state.with_dir(|dir| {
                let (slot, done) = backup::finish_whole(dir, KdfStore::APP, *pending, &progress)?;
                state
                    .install(epoch, slot)
                    .map_err(|_| CommandError::RestoreState)?;
                Ok(done)
            }),
            Mode::Import => state.with_dir(|dir| {
                state.edit(&label, |open, slot| {
                    super::edit::ready(dir, open, slot)?;
                    backup::finish_import(
                        dir,
                        open,
                        *pending,
                        &progress,
                        &mut save_and_clean(&mut slot.unsure),
                    )
                })
            }),
        };
        state.clear_progress();
        result
    })
    .await
}

/// 가져오기의 저장: 쓰기 명령과 같이 저장하고(실패하면 `unsure`를 세워 다음 쓰기 전에 따라잡음) 참조 없는 블롭을
/// 정리합니다. 지운 블롭은 쓰기 명령처럼 열 수 없는 첨부 목록에서도 잊습니다([`save::cleanup`]).
fn save_and_clean(
    unsure: &mut bool,
) -> impl FnMut(&VaultDir, &mut OpenVault, VaultBody) -> Result<(), CommandError> + '_ {
    move |dir, open, next| {
        save::save(dir, open, next).inspect_err(|_| *unsure = true)?;
        save::cleanup(dir, open);
        Ok(())
    }
}

/// 진행 중인 복원을 버립니다(취소, 열지 않음, 닫기). 없어도 성공입니다.
#[tauri::command]
pub(crate) async fn restore_cancel<R: Runtime>(app: AppHandle<R>) -> Result<(), CommandError> {
    app.state::<AppState>().cancel_restore();
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::state::{EditSlot, Slot};
    use crate::test_support::{MASTER, created, secret, unlock};

    const STORE: KdfStore = KdfStore::with_service("com.passvault.passvault.test.backup");

    /// 상태에 열린 볼트를 둡니다.
    fn open_in(state: &AppState, dir: &VaultDir) {
        state.attach_window("main");
        let epoch = state.begin_unlock("main").unwrap();
        state
            .install(epoch, Slot::Open(Box::new(unlock(dir))))
            .unwrap();
    }

    /// 남긴 사본 입구: 앱 밖 변경으로 다른 볼트 파일을 남기면 열린 볼트가 그 경로를 들고 있어
    /// `restore_open_copy`가 그 파일을 엽니다(그 볼트의 비밀번호를 물음). 잠그면 경로도 버려, 다시 연 볼트에서는
    /// 남긴 파일이 폴더에 있어도 `invalid_argument`입니다. 열지 않았으면 열 볼트가 없습니다.
    #[test]
    fn set_aside_copy_opens_until_lock() {
        let (_tmp, dir) = created();
        let state = AppState::new(dir.path().to_path_buf());
        open_in(&state, &dir);
        let (epoch, _) = state.begin_restore("main").unwrap();
        assert_eq!(
            open_copy(&state, "main", epoch, STORE).err(),
            Some(CommandError::InvalidArgument),
            "남긴 파일이 없으면 열 사본이 없습니다"
        );

        let (_other_tmp, other) = created();
        let foreign = fs::read(other.path().join("vault.passvault")).unwrap();
        fs::write(dir.path().join("vault.passvault"), &foreign).unwrap();
        state
            .edit("main", |vault, slot: &mut EditSlot| {
                crate::external::check(&dir, vault, slot)
            })
            .unwrap();
        let copy = state
            .edit("main", |vault, _| Ok(vault.set_aside_copy.clone()))
            .unwrap()
            .expect("남긴 경로를 둡니다");
        assert_eq!(fs::read(&copy).unwrap(), foreign);

        let (epoch, open) = state.begin_restore("main").unwrap();
        assert!(open);
        let step = open_copy(&state, "main", epoch, STORE).unwrap();
        assert!(
            matches!(&step, RestoreStep::Password { file_name, .. } if file_name.is_empty()),
            "{step:?}"
        );
        let (mut pending, _) = state.take_restore("main").unwrap();
        pending.password(STORE, secret(MASTER)).unwrap();

        state.lock();
        open_in(&state, &dir);
        let (epoch, _) = state.begin_restore("main").unwrap();
        assert_eq!(
            open_copy(&state, "main", epoch, STORE).err(),
            Some(CommandError::InvalidArgument),
            "잠그면 남긴 경로를 버립니다"
        );
        assert!(copy.exists(), "남긴 파일은 그대로입니다");
    }
}
