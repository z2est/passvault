//! 처음 설정 명령. 판단은 모두 `crate::setup`이 합니다.
//!
//! # Security
//!
//! 비밀번호 인자는 받자마자 `SecretString::copy_from`으로 옮기고 받은 `String`을 지웁니다. 인자는 isolation
//! 훅이 확인했어도 여기서 다시 검증합니다(길이는 `setup::strength`, 번호는 `WordQuiz::check_word`).
//! Argon2와 디스크 쓰기는 블로킹 스레드에서 돕니다.

use passvault_core::{KdfCost, SecretString};
use tauri::{AppHandle, Manager, Runtime};

use super::CommandError;
use crate::setup::{self, Pending, RecoveryWords, Strength, WordCheck};
use crate::state::{AppState, AppStatus};

/// 새 볼트의 KDF 비용(3회, 병렬 4).
pub(super) const SETUP_COST: KdfCost = KdfCost::DEFAULT;

/// 블로킹 스레드에서 `f`를 부릅니다. 스레드가 끝나지 못하면 `setup_failed`입니다.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, CommandError> + Send + 'static,
) -> Result<T, CommandError> {
    super::blocking(CommandError::SetupFailed, f).await
}

/// 새 비밀번호의 강도를 잽니다. 화면이 입력을 잠깐 멈췄을 때 부릅니다.
#[tauri::command]
pub(crate) async fn setup_password_strength(
    mut password: String,
) -> Result<Strength, CommandError> {
    let password = SecretString::copy_from(&mut password);
    // zxcvbn은 최대 100글자를 맞춰 보므로 비동기 실행 스레드가 아닌 블로킹 스레드에서 돕니다.
    blocking(move || setup::strength(&password)).await
}

/// 비밀번호를 확인하고 볼트 키와 복구 키를 만듭니다. 디스크에는 아직 쓰지 않습니다. 앞의 설정이 있으면 바꿉니다.
#[tauri::command]
pub(crate) async fn setup_begin<R: Runtime>(
    app: AppHandle<R>,
    mut password: String,
    mut confirm: String,
) -> Result<(), CommandError> {
    let password = SecretString::copy_from(&mut password);
    let confirm = SecretString::copy_from(&mut confirm);
    // 도는 동안 setup_cancel이 오면 끝난 뒤 설정을 두지 않습니다(AppState::begin_setup).
    let generation = app.state::<AppState>().setup_generation();
    let pending = blocking(move || Pending::create(password, confirm, SETUP_COST)).await?;
    app.state::<AppState>().begin_setup(pending, generation)
}

/// 24단어와 물을 번호를 한 번만 돌려줍니다. 비밀값을 화면에 돌려주는 두 번째 예외입니다.
#[tauri::command]
pub(crate) async fn setup_recovery_words<R: Runtime>(
    app: AppHandle<R>,
) -> Result<RecoveryWords, CommandError> {
    app.state::<AppState>()
        .with_setup(|pending| pending.quiz().take_words())
}

/// 물은 번호의 단어가 맞는지 봅니다.
#[tauri::command]
pub(crate) async fn setup_check_word<R: Runtime>(
    app: AppHandle<R>,
    position: u8,
    mut word: String,
) -> Result<WordCheck, CommandError> {
    let word = SecretString::copy_from(&mut word);
    app.state::<AppState>()
        .with_setup(|pending| word.expose(|w| pending.quiz().check_word(position, w)))
}

/// 세 단어를 다 확인했으면 볼트를 저장하고 잠긴 상태로 둡니다. 저장하면 새 비밀번호와 24단어가 지나간 창을
/// 폐기하고 새로 만듭니다(`lock::replace_window`). 새 창은 잠금 화면으로 갑니다.
#[tauri::command]
pub(crate) async fn setup_finish<R: Runtime>(app: AppHandle<R>) -> Result<AppStatus, CommandError> {
    let handle = app.clone();
    let status = blocking(move || handle.state::<AppState>().finish_setup()).await?;
    crate::lock::replace_window(&app);
    Ok(status)
}

/// 처음 설정을 버립니다. 키와 복구 키가 지워집니다.
#[tauri::command]
pub(crate) async fn setup_cancel<R: Runtime>(app: AppHandle<R>) -> Result<(), CommandError> {
    app.state::<AppState>().cancel_setup();
    Ok(())
}
