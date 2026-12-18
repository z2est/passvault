//! 확장 연결의 화면 명령. 판단은 `crate::ext`가 합니다.
//!
//! 확인 대화상자(`desktop-ext-confirm`, `-match`)와 설정 "브라우저 확장" 묶음이 씁니다.
//!
//! # Security
//!
//! 모든 명령은 부른 창이 지금 main 창이고 볼트가 열려 있을 때만 받습니다(`AppState::with_open`, `copy`). 아니면
//! `vault_locked`입니다. 경로와 파일 내용은 화면에 보내지 않습니다.

use tauri::{AppHandle, Manager, Runtime, WebviewWindow};

use super::{CommandError, blocking};
use crate::clipboard::Copied;
use crate::ext::{self, ConfirmView, Reregistered};
use crate::state::AppState;

/// 부른 창이 main 창이고 볼트가 열려 있는지 본 뒤(세션 잠금을 놓고) 같은 블로킹 스레드에서 `work`를 부릅니다. 대기
/// 칸처럼 세션 잠금 안에 있는 것을 `work`가 다시 잡을 수 있습니다(같은 잠금을 두 번 잡지 않음).
async fn when_open<R: Runtime, T: Send + 'static>(
    app: AppHandle<R>,
    window: &WebviewWindow<R>,
    failed: CommandError,
    work: impl FnOnce(&AppHandle<R>) -> Result<T, CommandError> + Send + 'static,
) -> Result<T, CommandError> {
    let label = window.label().to_owned();
    blocking(failed, move || {
        app.state::<AppState>().with_open(&label, |_| Ok(()))?;
        work(&app)
    })
    .await
}

/// 열려 있는 확장 복사 확인 요청. 없으면 `null`입니다. 화면이 [`ext::EVENT_CONFIRM`]을 놓쳤거나 창을 새로 만든 뒤
/// 묻습니다.
#[tauri::command]
pub(crate) async fn ext_confirm_get<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
) -> Result<Option<ConfirmView>, CommandError> {
    when_open(app, &window, CommandError::VaultLocked, |app| {
        Ok(ext::pending_confirm(app))
    })
    .await
}

/// 확인 대화상자의 답. `copy`가 참이면 다시 보고 넣은 뒤 남은 초, 거짓(취소, Esc)이면 `null`입니다.
#[tauri::command]
pub(crate) async fn ext_confirm_answer<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
    request: u64,
    copy: bool,
) -> Result<Option<Copied>, CommandError> {
    let label = window.label().to_owned();
    blocking(CommandError::VaultLocked, move || {
        ext::answer_confirm(&app, &label, request, copy)
    })
    .await
}

/// "다시 등록": 사용자 영역 매니페스트를 기대한 내용으로 다시 쓰고 결과를 돌려줍니다. 비밀번호를 묻지 않습니다.
#[tauri::command]
pub(crate) async fn ext_reregister<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
) -> Result<Reregistered, CommandError> {
    when_open(app, &window, CommandError::VaultLocked, |_| {
        Ok(ext::reregister())
    })
    .await
}

/// 시스템 설정의 알림 화면을 엽니다("시스템 설정 열기"). 열지 못하면 `file_failed`입니다.
#[tauri::command]
pub(crate) async fn ext_open_notification_settings<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
) -> Result<(), CommandError> {
    when_open(app, &window, CommandError::FileFailed, |_| {
        ext::open_notification_settings()
    })
    .await
}

/// 시스템 영역 매니페스트를 Finder에서 보여 줍니다("폴더 열기"). 보여 주지 못하면 `file_failed`입니다.
#[tauri::command]
pub(crate) async fn ext_reveal_system_manifest<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
) -> Result<(), CommandError> {
    when_open(
        app,
        &window,
        CommandError::FileFailed,
        ext::reveal_system_manifest,
    )
    .await
}
