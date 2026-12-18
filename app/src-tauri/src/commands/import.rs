//! 메모장 텍스트 가져오기 명령. 나누기와 쓰기는 `crate::import`, 파일 대화상자는
//! `crate::attachment`가 합니다.
//!
//! # Security
//!
//! 네 명령 모두 부른 창이 지금 main 창이고 볼트가 열려 있을 때만 받습니다(`AppState::with_open`, `edit`). 아니면
//! `vault_locked`입니다. 입력 글은 isolation 훅이 길이를 확인했어도 core가 다시 봅니다(512KiB, 줄 64KiB, 후보
//! 20,000개, UTF-8, 제어 문자). 파일 경로는 화면에서 받지도 화면에 돌려주지도 않습니다. 대화상자는 Rust가 엽니다.
//! 파일에서 읽은 글은 화면으로 보내지 않고 잠금 상태에 둡니다.

use passvault_core::limits::MAX_IMPORT_TEXT;
use tauri::{AppHandle, Manager, Runtime, WebviewWindow};

use super::{CommandError, blocking, edit_open};
use crate::attachment;
use crate::edit::SecretText;
use crate::import::{self, ImportFile, ImportPick, ImportPreview, ImportSaved};
use crate::state::AppState;

/// 글을 나눠 미리보기 줄을 돌려줍니다. 값은 담지 않습니다.
#[tauri::command]
pub(crate) async fn import_preview<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
    mut text: SecretText,
) -> Result<ImportPreview, CommandError> {
    let label = window.label().to_owned();
    blocking(CommandError::InvalidArgument, move || {
        import::preview_in(&app.state::<AppState>(), &label, &mut text)
    })
    .await
}

/// 붙여 넣은 글(`text`) 또는 파일 열기로 읽어 둔 글(`text`가 `null`)을 다시 나눠 고른 줄을 항목으로 만들고 한 번에
/// 저장합니다.
#[tauri::command]
pub(crate) async fn import_save<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
    mut text: Option<SecretText>,
    picks: Vec<ImportPick>,
    total: usize,
) -> Result<ImportSaved, CommandError> {
    let label = window.label().to_owned();
    blocking(CommandError::SaveFailed, move || {
        import::save_in(
            &app.state::<AppState>(),
            &label,
            text.as_mut(),
            &picks,
            total,
        )
    })
    .await
}

/// 파일 열기 대화상자를 Rust가 열고 고른 텍스트 파일을 읽어 둡니다. 화면에는 파일 이름과
/// 미리보기 줄만 돌려주고 글은 보내지 않습니다. 닫으면 `null`입니다. 붙여넣기와 같은 검사(크기, UTF-8, 제어 문자, 줄
/// 길이, 후보 수)를 통과한 글만 둡니다. 새로 열면 앞의 것을 버립니다.
#[tauri::command]
pub(crate) async fn import_open_file<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
) -> Result<Option<ImportFile>, CommandError> {
    let label = window.label().to_owned();
    blocking(CommandError::FileFailed, move || {
        // 대화상자를 열기 전에 열린 창인지 봅니다(잠긴 창에서 대화상자를 띄우지 않음).
        app.state::<AppState>().with_open(&label, |_| Ok(()))?;
        let Some(path) = attachment::pick(&app)? else {
            return Ok(None);
        };
        // 대화상자가 열린 사이 잠갔으면(창이 바뀜) 고른 파일을 읽지 않습니다.
        app.state::<AppState>().with_open(&label, |_| Ok(()))?;
        let bytes = attachment::read_bounded(&path, MAX_IMPORT_TEXT).map_err(|error| {
            if error == CommandError::FileTooLarge {
                CommandError::ImportTooLarge
            } else {
                error
            }
        })?;
        let name = Some(attachment::file_name_of(&path))
            .filter(|name| !name.is_empty())
            .ok_or(CommandError::FileFailed)?;
        let (file, shown) = import::open_file(name, bytes)?;
        // 둘 때 창·잠금을 다시 봅니다(읽는 사이 잠갔으면 두지 않음).
        app.state::<AppState>().edit(&label, |_, slot| {
            slot.import = Some(file);
            Ok(Some(shown))
        })
    })
    .await
}

/// 파일 열기로 읽어 둔 글을 버립니다(칸에 붙여 넣거나 화면을 떠남). 없어도 성공입니다.
#[tauri::command]
pub(crate) async fn import_close_file<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
) -> Result<(), CommandError> {
    edit_open(app, &window, |_, slot| {
        slot.import = None;
        Ok(())
    })
    .await
}
