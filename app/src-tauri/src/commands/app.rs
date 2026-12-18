//! 앱 시작 명령.

use tauri::{AppHandle, Manager, Runtime};

use super::CommandError;
use crate::state::{AppState, AppStatus};

/// 볼트가 있는지 돌려줍니다. 시작 화면(`desktop-splash`)이 다음 화면을 고를 때 부릅니다.
/// 폴더를 만들고 파일을 읽으므로 블로킹 스레드에서 돕니다.
#[tauri::command]
pub(crate) async fn app_status<R: Runtime>(app: AppHandle<R>) -> Result<AppStatus, CommandError> {
    super::blocking(CommandError::VaultFolderFailed, move || {
        app.state::<AppState>().status().map_err(CommandError::from)
    })
    .await
}
