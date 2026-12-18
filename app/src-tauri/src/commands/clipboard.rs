//! 복사와 클립보드 상태 명령. 값을 만드는 판단은 `crate::vault_view`, 넣고 비우는 일은
//! `crate::clipboard`가 합니다.
//!
//! # Security
//!
//! 두 복사 명령은 부른 창이 지금 main 창이고 볼트가 열려 있을 때만 받습니다(`AppState::with_open`). 아니면
//! `vault_locked`입니다. 값은 세션 잠금 안에서 클립보드에 넣습니다(`AppState::copy`). 그래서 잠금과 섞이면 잠근
//! 뒤에 넣지 않거나, 넣은 값을 잠금이 비웁니다. 값을 화면에 돌려주지 않고 비울 때까지 남은 초만 돌려줍니다. 인자는
//! isolation 훅이 확인했어도 여기서 다시 검증합니다(항목 ID 형식, 칸 경로 목록).

use std::time::Instant;

use tauri::{AppHandle, Manager, Runtime, WebviewWindow};

use super::{CommandError, session};
use crate::clipboard::{ClipboardStatus, Copied};
use crate::state::AppState;
use crate::vault_view;

/// 칸 하나(공개·비밀)를 클립보드에 넣습니다. 충돌한 칸과 파일 칸은 넣지 않습니다(`invalid_argument`).
#[tauri::command]
pub(crate) async fn vault_copy<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
    id: String,
    path: Vec<String>,
) -> Result<Copied, CommandError> {
    let id = vault_view::entry_id(&id)?;
    let path = vault_view::copy_path(path)?;
    let label = window.label().to_owned();
    session(move || {
        app.state::<AppState>().copy(&label, |open, put| {
            vault_view::with_field_text(&open.unlocked.keys, &open.body, &id, &path, put)
        })
    })
    .await
}

/// 환경변수 항목 전체를 `.env` 형식으로 클립보드에 넣습니다. 충돌한 변수가 있으면 넣지 않습니다(`invalid_argument`).
#[tauri::command]
pub(crate) async fn vault_copy_env<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
    id: String,
) -> Result<Copied, CommandError> {
    let id = vault_view::entry_id(&id)?;
    let label = window.label().to_owned();
    session(move || {
        app.state::<AppState>().copy(&label, |open, put| {
            vault_view::with_env_text(&open.unlocked.keys, &open.body, &id, put)
        })
    })
    .await
}

/// 우리가 넣은 값이 아직 클립보드에 있으면 비울 때까지 남은 초, 없거나 다른 내용으로 바뀌었으면 `null`입니다.
/// 화면의 Toast가 1초마다 부릅니다. 비밀값도 볼트 상태도 담지 않으므로 창·잠금을 보지 않습니다.
#[tauri::command]
pub(crate) async fn clipboard_status<R: Runtime>(
    app: AppHandle<R>,
) -> Result<ClipboardStatus, CommandError> {
    Ok(ClipboardStatus {
        seconds: app
            .state::<AppState>()
            .clipboard()
            .remaining(Instant::now()),
    })
}
