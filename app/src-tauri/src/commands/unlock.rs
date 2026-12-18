//! 잠금 해제·복구 키 재설정·잠금 명령. 판단은 모두 `crate::unlock`이 합니다.
//!
//! # Security
//!
//! 비밀번호와 복구 단어 인자는 받자마자 `SecretString::copy_from`으로 옮기고 받은 `String`을 지웁니다. 인자는
//! isolation 훅이 확인했어도 여기서 다시 검증합니다(길이는 `MasterPassword::new`·`RecoveryPhrase::parse`, 강도는
//! `setup::new_password`). Argon2와 디스크는 블로킹 스레드에서 돕니다. 잠금 해제 결과는 시작할 때의 잠금 세대와
//! 같을 때만 둡니다(`AppState::install`). 잠금 해제·복구 명령은 부른 창이 지금 main 창일 때만 받습니다(Tauri가
//! 넘기는 `WebviewWindow`의 이름, `AppState::attach_window`). 잠근 뒤 도착한 옛 창의 명령을 막습니다.

use passvault_core::SecretString;
use tauri::{AppHandle, Manager, Runtime, WebviewWindow};

use super::CommandError;
use super::setup::SETUP_COST;
use crate::keychain::KdfStore;
use crate::state::AppState;
use crate::unlock::{self, UnlockResult};

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, CommandError> + Send + 'static,
) -> Result<T, CommandError> {
    super::blocking(CommandError::UnlockError, f).await
}

/// 마스터 비밀번호로 엽니다. 파일의 KDF가 기준보다 무거우면 비밀번호를 Rust에 두고 비용을 돌려줍니다.
#[tauri::command]
pub(crate) async fn unlock_password<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
    mut password: String,
) -> Result<UnlockResult, CommandError> {
    let password = SecretString::copy_from(&mut password);
    let epoch = app.state::<AppState>().begin_unlock(window.label())?;
    let handle = app.clone();
    let (slot, result) = blocking(move || {
        let master = unlock::master_password(password)?;
        handle
            .state::<AppState>()
            .with_dir(|dir| unlock::unlock_with_password(dir, KdfStore::APP, master, None))
    })
    .await?;
    app.state::<AppState>().install(epoch, slot)?;
    Ok(result)
}

/// 무거운 KDF를 확인했습니다. 담아 둔 비밀번호로 화면에 보인 비용을 넘겨 엽니다.
#[tauri::command]
pub(crate) async fn unlock_confirm_kdf<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
) -> Result<UnlockResult, CommandError> {
    let (pending, epoch) = app.state::<AppState>().take_confirm(window.label())?;
    let handle = app.clone();
    let (slot, result) = blocking(move || {
        handle.state::<AppState>().with_dir(|dir| {
            unlock::unlock_with_password(dir, KdfStore::APP, pending.password, Some(pending.cost))
        })
    })
    .await?;
    app.state::<AppState>().install(epoch, slot)?;
    Ok(result)
}

/// 기다리던 비밀번호(무거운 KDF 확인)와 확인한 복구 키를 버립니다. 없어도 성공입니다.
#[tauri::command]
pub(crate) async fn unlock_cancel<R: Runtime>(app: AppHandle<R>) -> Result<(), CommandError> {
    app.state::<AppState>().discard_pending();
    Ok(())
}

/// 24단어가 이 볼트의 복구 키인지 봅니다. 맞으면 복구 키를 Rust에 두고 새 비밀번호를 기다립니다.
#[tauri::command]
pub(crate) async fn recover_check<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
    mut words: String,
) -> Result<UnlockResult, CommandError> {
    let words = SecretString::copy_from(&mut words);
    let epoch = app.state::<AppState>().begin_unlock(window.label())?;
    let handle = app.clone();
    let (slot, result) = blocking(move || {
        handle
            .state::<AppState>()
            .with_dir(|dir| unlock::check_recovery(dir, words))
    })
    .await?;
    app.state::<AppState>().install(epoch, slot)?;
    Ok(result)
}

/// 확인한 복구 키로 새 비밀번호를 정하고 저장한 뒤 엽니다.
#[tauri::command]
pub(crate) async fn recover_reset<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
    mut password: String,
    mut confirm: String,
) -> Result<UnlockResult, CommandError> {
    let password = SecretString::copy_from(&mut password);
    let confirm = SecretString::copy_from(&mut confirm);
    let handle = app.clone();
    let label = window.label().to_owned();
    blocking(move || {
        let state = handle.state::<AppState>();
        state.with_recovery(&label, |phrase, epoch| {
            let (slot, result) = state.with_dir(|dir| {
                unlock::reset_with_recovery(
                    dir,
                    KdfStore::APP,
                    phrase,
                    password,
                    confirm,
                    SETUP_COST,
                )
            })?;
            state.install(epoch, slot)?;
            Ok(result)
        })
    })
    .await
}

/// 잠급니다. 키와 비밀번호를 버리고 창을 폐기한 뒤 새로 만듭니다. 이 명령을 부른 창은 응답을 받기 전에 사라집니다.
#[tauri::command]
pub(crate) async fn lock<R: Runtime>(app: AppHandle<R>) -> Result<(), CommandError> {
    crate::lock::lock_now(&app);
    Ok(())
}

/// 사용자가 앱을 썼습니다. 화면은 입력이 있을 때 가끔(30초에 한 번까지) 부릅니다. 자동 잠금 시계를 되돌립니다.
/// 자동 잠금 시간이 이미 지났으면(감시 스레드보다 먼저 온 입력) 되돌리지 않고 잠급니다. 이 명령을 부른 창은 응답을
/// 받기 전에 사라집니다.
#[tauri::command]
pub(crate) async fn note_activity<R: Runtime>(app: AppHandle<R>) -> Result<(), CommandError> {
    if !app.state::<AppState>().touch() {
        crate::lock::lock_now(&app);
    }
    Ok(())
}
