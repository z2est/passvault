//! 열린 볼트의 읽기 명령. 판단은 모두 `crate::vault_view`가 합니다.
//!
//! 세션은 저장하는 동안 기다리므로(`AppState::with_open`) 블로킹 스레드에서 잡습니다(tokio 작업 스레드가
//! 기다리며 쌓여 `lock`이 돌지 못하는 일을 막음).
//!
//! # Security
//!
//! 다섯 명령 모두 부른 창이 지금 main 창이고 볼트가 열려 있을 때만 받습니다(`AppState::with_open`). 아니면
//! `vault_locked`입니다. 인자는 isolation 훅이 확인했어도 여기서 다시 검증합니다(검색어 길이, 항목 ID 형식, 비밀 칸
//! 경로). 비밀값을 돌려주는 것은 `vault_reveal` 하나이고 "보기"를 누른 칸 하나만 풉니다.

use tauri::{AppHandle, Manager, Runtime, WebviewWindow};
use zeroize::Zeroize;

use super::{CommandError, read_open, session};
use crate::external::FileChange;
use crate::state::AppState;
use crate::vault_view::{self, Detail, Revealed, SearchResult, VaultList};

/// 목록(공개 정보만, 최근 수정순)과 자동 잠금 시간을 돌려줍니다.
#[tauri::command]
pub(crate) async fn vault_list<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
) -> Result<VaultList, CommandError> {
    read_open(app, &window, |open| {
        Ok(VaultList {
            items: vault_view::list(&open.body),
            auto_lock_secs: open.auto_lock_secs,
        })
    })
    .await
}

/// 공개 정보에서 찾은 항목 ID를 돌려줍니다.
#[tauri::command]
pub(crate) async fn vault_search<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
    mut query: String,
) -> Result<SearchResult, CommandError> {
    let label = window.label().to_owned();
    session(move || {
        let result = app
            .state::<AppState>()
            .with_open(&label, |open| vault_view::search(&open.body, &query));
        // 검색어는 공개 정보를 찾는 말이지만, 비밀값을 칸에 잘못 붙여 넣었을 수 있어 받은 사본을 지웁니다.
        query.zeroize();
        result
    })
    .await
}

/// 항목 하나의 상세(공개 칸의 값, 비밀 칸의 경로, 충돌한 비밀 칸의 끝 네 글자)를 돌려줍니다.
#[tauri::command]
pub(crate) async fn vault_entry<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
    id: String,
) -> Result<Detail, CommandError> {
    let id = vault_view::entry_id(&id)?;
    read_open(app, &window, move |open| {
        vault_view::detail(&open.unlocked.keys, &open.body, &id, &open.blobs.unreadable)
    })
    .await
}

/// "보기"를 누른 비밀 칸 하나를 풀어 돌려줍니다.
#[tauri::command]
pub(crate) async fn vault_reveal<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
    id: String,
    path: Vec<String>,
) -> Result<Revealed, CommandError> {
    let id = vault_view::entry_id(&id)?;
    let path = vault_view::secret_path(path)?;
    read_open(app, &window, move |open| {
        vault_view::reveal(&open.unlocked.keys, &open.body, &id, &path)
    })
    .await
}

/// 앱 밖에서 바뀐 볼트 파일을 다룬 마지막 결과(알림)입니다. 없으면 `null`입니다. 화면은 볼트가
/// 열린 동안 몇 초마다, 저장한 뒤에 부르고 `seq`가 바뀌면 알림을 바꾸고 목록을 다시 받습니다.
#[tauri::command]
pub(crate) async fn vault_file_change<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
) -> Result<Option<FileChange>, CommandError> {
    read_open(app, &window, |open| Ok(open.file_change)).await
}
