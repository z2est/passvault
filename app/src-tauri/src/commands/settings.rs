//! 설정 화면의 명령. 판단은 `crate::settings`와 `crate::rotate`가
//! 합니다.
//!
//! # Security
//!
//! 모든 명령은 부른 창이 지금 main 창이고 볼트가 열려 있을 때만 받습니다(`AppState::with_open`, `edit`). 아니면
//! `vault_locked`입니다. 비밀번호 인자는 받자마자 `SecretString::copy_from`으로 옮기고 받은 `String`을 지웁니다.
//! 인자는 isolation 훅이 확인했어도 여기서 다시 검증합니다(설정 값은 고를 수 있는 목록, 비밀번호 길이는
//! `MasterPassword::new`, 단어 번호는 `WordQuiz::check_word`). Argon2와 디스크는 블로킹 스레드에서 돌고, 그동안 열린
//! 볼트는 세션 밖에 있어 잠금이 기다리지 않습니다. 24단어는 `rotate_recovery_words`가 한 번만 돌려줍니다.

use passvault_core::{KdfCost, SecretString, VaultId};
use tauri::{AppHandle, Manager, Runtime, WebviewWindow};

use super::{CommandError, blocking, edit_open, read_open};
use crate::ext;
use crate::keychain::KdfStore;
use crate::rotate::{self, RotateResult};
use crate::settings::{self, SettingInput, SettingKey, SettingsView};
use crate::setup::{RecoveryWords, WordCheck};
use crate::state::AppState;

/// 비밀번호 변경과 키 교체가 새로 만드는 비밀번호 wrap의 KDF 비용(처음 설정과 같음).
const NEW_COST: KdfCost = super::setup::SETUP_COST;

/// 받은 비밀번호 인자를 지우는 버퍼로 옮깁니다(`null`이면 없음).
fn secret(value: Option<String>) -> Option<SecretString> {
    value.map(|mut text| SecretString::copy_from(&mut text))
}

/// 새 비밀번호 wrap을 저장한 뒤 이 기기의 `last_kdf`를 그 비용으로 둡니다(무거운 KDF 확인의 기준).
/// 키체인 오류는 무시합니다(잠금 해제가 기본값과 비교할 뿐).
fn remember_cost(vault: &VaultId) {
    let _ = KdfStore::APP.save(vault, NEW_COST);
}

/// 설정 화면의 값(지금 자동 잠금·클립보드 시간, 키 교체를 막는 옛 키, 확장 설정 두 개와 호스트 등록 상태)을
/// 돌려줍니다. 등록 상태는 설정 화면을 열 때마다 다시 봅니다. 등록 확인(디스크, 서명 확인)은 세션
/// 잠금 밖에서 합니다.
#[tauri::command]
pub(crate) async fn settings_get<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
) -> Result<SettingsView, CommandError> {
    let view = read_open(app, &window, |open| Ok(settings::view(open))).await?;
    blocking(CommandError::VaultLocked, move || {
        // 알림 줄은 연결이 켜져 있을 때만 보이므로 그때만 알림 센터에 묻습니다.
        let notifications = view.extension_connection.then(ext::notifications_allowed);
        Ok(SettingsView {
            extension_registration: Some(ext::registration()),
            extension_notifications: notifications,
            ..view
        })
    })
    .await
}

/// 보안 설정 하나를 바꿉니다. 시간 키는 `seconds`, 확장 키는 `enabled`를 받습니다. 약하게 바꾸면 `password`로 마스터
/// 비밀번호를 다시 확인합니다. "브라우저 확장 연결"을 끄면 열린 확장 연결을 모두 닫고 확인 대기 요청을 버리며, 켜면
/// 호스트 등록을 보고 그 상태를 함께 돌려줍니다.
#[tauri::command]
pub(crate) async fn settings_set<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
    key: SettingKey,
    seconds: Option<u64>,
    enabled: Option<bool>,
    password: Option<String>,
) -> Result<SettingsView, CommandError> {
    let password = secret(password);
    let input = match (seconds, enabled) {
        (Some(seconds), None) => SettingInput::Seconds(seconds),
        (None, Some(enabled)) => SettingInput::Enabled(enabled),
        _ => return Err(CommandError::InvalidArgument),
    };
    let label = window.label().to_owned();
    blocking(CommandError::SaveFailed, move || {
        let state = app.state::<AppState>();
        let mut view = state.with_dir(|dir| {
            state.edit(&label, |open, slot| {
                settings::set(dir, open, slot, key, input, password)
            })
        })?;
        if key == SettingKey::ExtensionConnection {
            view.extension_registration = ext::connection_changed(&app, view.extension_connection);
            view.extension_notifications =
                view.extension_connection.then(ext::notifications_allowed);
        }
        Ok(view)
    })
    .await
}

/// 마스터 비밀번호를 바꿉니다(키는 그대로).
#[tauri::command]
pub(crate) async fn password_change<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
    mut current: String,
    mut password: String,
    mut confirm: String,
) -> Result<(), CommandError> {
    let current = SecretString::copy_from(&mut current);
    let password = SecretString::copy_from(&mut password);
    let confirm = SecretString::copy_from(&mut confirm);
    let label = window.label().to_owned();
    blocking(CommandError::SaveFailed, move || {
        let state = app.state::<AppState>();
        let vault = state.with_dir(|dir| {
            state.edit(&label, |open, slot| {
                settings::change_password(dir, open, slot, current, password, confirm, NEW_COST)?;
                Ok(*open.unlocked.keys.vault_id())
            })
        })?;
        remember_cost(&vault);
        Ok(())
    })
    .await
}

/// 키 교체를 시작합니다(복구 키 재발급: `password`·`confirm`이 `null`, "유출이 의심됩니다": 새 비밀번호 두 칸).
/// 디스크에는 아직 쓰지 않습니다.
#[tauri::command]
pub(crate) async fn rotate_begin<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
    mut current: String,
    password: Option<String>,
    confirm: Option<String>,
) -> Result<(), CommandError> {
    let current = SecretString::copy_from(&mut current);
    let new = match (secret(password), secret(confirm)) {
        (Some(password), Some(confirm)) => Some((password, confirm)),
        (None, None) => None,
        _ => return Err(CommandError::InvalidArgument),
    };
    let label = window.label().to_owned();
    blocking(CommandError::UnlockError, move || {
        app.state::<AppState>().edit(&label, |open, slot| {
            // 앞의 교체가 남아 있으면 먼저 버립니다(키가 지워짐).
            slot.rotation = None;
            slot.rotation = Some(rotate::begin(open, current, new, NEW_COST)?);
            Ok(())
        })
    })
    .await
}

/// 새 복구 키의 24단어와 물을 번호를 한 번만 돌려줍니다.
#[tauri::command]
pub(crate) async fn rotate_recovery_words<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
) -> Result<RecoveryWords, CommandError> {
    edit_open(app, &window, |_, slot| {
        slot.rotation
            .as_mut()
            .ok_or(CommandError::RotateState)?
            .quiz()
            .take_words()
    })
    .await
}

/// 물은 번호의 단어가 맞는지 봅니다.
#[tauri::command]
pub(crate) async fn rotate_check_word<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
    position: u8,
    mut word: String,
) -> Result<WordCheck, CommandError> {
    let word = SecretString::copy_from(&mut word);
    edit_open(app, &window, move |_, slot| {
        let quiz = slot
            .rotation
            .as_mut()
            .ok_or(CommandError::RotateState)?
            .quiz();
        word.expose(|w| quiz.check_word(position, w))
    })
    .await
}

/// 세 단어를 확인했으면 키 교체를 저장하고 첨부를 새 키로 옮깁니다.
#[tauri::command]
pub(crate) async fn rotate_finish<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
) -> Result<RotateResult, CommandError> {
    let label = window.label().to_owned();
    blocking(CommandError::SaveFailed, move || {
        let state = app.state::<AppState>();
        let (result, vault) = state.with_dir(|dir| {
            state.edit(&label, |open, slot| {
                let result = rotate::finish(dir, open, slot)?;
                Ok((result, *open.unlocked.keys.vault_id()))
            })
        })?;
        remember_cost(&vault);
        Ok(result)
    })
    .await
}

/// 확인을 기다리는 키 교체를 버립니다(새 키와 복구 키가 지워짐). 없거나 잠겨 있어도 성공입니다.
#[tauri::command]
pub(crate) async fn rotate_cancel<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
) -> Result<(), CommandError> {
    let cancelled = edit_open(app, &window, |_, slot| {
        slot.rotation = None;
        Ok(())
    })
    .await;
    match cancelled {
        Err(CommandError::VaultLocked) | Ok(()) => Ok(()),
        Err(error) => Err(error),
    }
}
