//! Tauri 명령(IPC). 명령은 이 폴더에만 둡니다.
//!
//! 명령을 더하거나 바꾸면 아래를
//! 함께 고치고, 이 모듈과 `app/src/lib/ipc.test.ts`의 테스트가 같은 목록인지 확인합니다.
//!
//! - 이 파일의 `commands!` 목록
//! - `build.rs`의 `COMMANDS`(명령마다 `allow-<명령>` 권한을 만듦)와 `capabilities/main.json`
//! - `isolation/index.js`(명령 이름과 인자 모양 확인, 보조 장치)
//! - `app/src/lib/ipc.ts`(화면 쪽에서 `invoke`를 부르는 유일한 곳)
//!
//! # Security
//!
//! 명령의 관문은 여기입니다. 어떤 명령을 부를 수 있는지는 Tauri ACL(`capabilities/main.json`)이
//! 정하고, 인자는 각 명령이 직접 검증합니다(길이, 형식, 범위). isolation 훅의 명령·인자 확인은
//! 보조 장치이고 보안 경계가 아닙니다. Tauri는 `payload`만 암호화하고 `cmd`·`options`는 암호문과
//! 묶지 않으므로, 화면에 들어온 스크립트는 훅을 통과한 인자를 다른 명령 이름에 붙여 보낼 수
//! 있습니다. 인자를 받는 명령은 훅이 확인한 인자도 다시 검증합니다.
//!
//! 오류는 [`CommandError`]의 고정 코드로만 돌려줍니다. 경로, OS 오류 문구, 비밀값을 화면에 보내지
//! 않습니다.

mod app;
mod backup;
mod clipboard;
pub(crate) mod edit;
mod ext;
mod import;
mod settings;
mod setup;
mod unlock;
mod vault;

use std::io;

use passvault_core::CoreError;
use serde::Serialize;

/// 명령이 화면에 돌려주는 오류. 화면에는 `{ "code": "vault_folder_unsafe" }` 모양으로 갑니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, thiserror::Error)]
#[serde(tag = "code", rename_all = "snake_case")]
pub(crate) enum CommandError {
    /// 볼트 폴더나 그 안의 파일이 링크·정션이거나 폴더·일반 파일이 아닙니다.
    #[error("vault folder unsafe")]
    VaultFolderUnsafe,
    /// 볼트 폴더를 만들거나 권한을 고칠 수 없습니다(다른 사용자 소유 등).
    #[error("vault folder access denied")]
    VaultFolderDenied,
    /// 그 밖에 볼트 폴더를 확인하지 못했습니다(OS 오류, 크기 초과).
    #[error("vault folder check failed")]
    VaultFolderFailed,
    /// 인자가 범위 밖입니다(물은 번호가 아닌 단어 번호 등).
    #[error("invalid argument")]
    InvalidArgument,
    /// 새 비밀번호가 입력 상한(1024바이트)을 넘습니다.
    #[error("password too long")]
    PasswordTooLong,
    /// 새 비밀번호가 10자 미만이거나 zxcvbn 점수가 3 미만입니다.
    #[error("password too weak")]
    PasswordWeak,
    /// 새 비밀번호와 확인 칸이 다릅니다.
    #[error("passwords differ")]
    PasswordMismatch,
    /// 새 비밀번호의 NFKC 결과에 미할당 글자가 있습니다.
    #[error("password has unassigned characters")]
    PasswordUnassigned,
    /// 처음 설정의 순서가 맞지 않습니다(설정 없음, 단어를 이미 보여 줌, 단어 확인 전 저장).
    #[error("setup step out of order")]
    SetupState,
    /// 볼트 파일이나 `vault.bak`이 이미 있어 새 볼트를 쓰지 않습니다.
    #[error("vault already exists")]
    VaultExists,
    /// 볼트 폴더에 옛 볼트의 스냅샷이나 첨부가 남아 있어 새 볼트를 쓰지 않습니다.
    #[error("old vault remnants in folder")]
    VaultRemnants,
    /// 그 밖에 볼트를 만들지 못했습니다(키 메모리, 난수, 본문 만들기).
    #[error("setup failed")]
    SetupFailed,
    /// 볼트 파일도 `vault.bak`도 없습니다.
    #[error("vault missing")]
    VaultMissing,
    /// 볼트 파일을 해석하거나 인증하지 못했습니다(깨진 파일, 지원하지 않는 포맷, 범위 밖 KDF, 헤더·본문 인증 실패).
    #[error("vault unreadable")]
    VaultUnreadable,
    /// 저장하려는 사이 디스크의 볼트 파일이 바뀌었습니다.
    #[error("vault changed on disk")]
    VaultChanged,
    /// 비밀번호나 복구 키가 맞지 않습니다.
    #[error("unlock failed")]
    UnlockFailed,
    /// 복구 키의 단어 수·단어·체크섬이 맞지 않습니다.
    #[error("recovery key invalid")]
    RecoveryInvalid,
    /// 잠금 해제의 순서가 맞지 않습니다(이미 열림, 확인할 것 없음, 도는 사이 잠김).
    #[error("unlock step out of order")]
    UnlockState,
    /// 그 밖에 잠금 해제나 재설정을 하지 못했습니다(키 메모리, 난수, 스레드).
    #[error("unlock error")]
    UnlockError,
    /// 볼트가 열려 있지 않거나 부른 창이 지금 main 창이 아닙니다(목록·검색·상세·한 칸 보기).
    #[error("vault locked")]
    VaultLocked,
    /// 항목이나 칸이 없습니다(지워졌거나 다른 기기의 병합으로 사라짐).
    #[error("entry missing")]
    EntryMissing,
    /// 클립보드에 넣지 못했습니다(OS 오류, 유출 차단 형식을 아직 만들지 않은 플랫폼).
    #[error("clipboard failed")]
    ClipboardFailed,
    /// 저장하지 못했습니다(디스크 오류, 키 메모리, 난수). 열린 볼트와 디스크 파일은 그대로입니다.
    #[error("save failed")]
    SaveFailed,
    /// 항목·칸·태그 수나 값 길이가 볼트 상한을 넘습니다.
    #[error("limit exceeded")]
    LimitExceeded,
    /// 첨부가 20MiB를 넘습니다.
    #[error("file too large")]
    FileTooLarge,
    /// 고른 파일을 읽거나 내보낼 곳에 쓰지 못했습니다(대화상자를 아직 만들지 않은 플랫폼 포함).
    #[error("file failed")]
    FileFailed,
    /// 붙여 넣은 `.env`에 환경변수가 아닌 줄이 있습니다.
    #[error("env paste invalid")]
    EnvPasteInvalid,
    /// 가져올 글이 512KiB를 넘습니다(core `MAX_IMPORT_TEXT`).
    #[error("import text too large")]
    ImportTooLarge,
    /// 가져올 글의 한 줄이 64KiB를 넘습니다(core `MAX_IMPORT_LINE`).
    #[error("import line too long")]
    ImportLineTooLong,
    /// 가져올 글에서 나온 후보가 20,000개를 넘습니다(core `MAX_IMPORT_CANDIDATES`).
    #[error("too many import candidates")]
    ImportTooMany,
    /// 가져올 글에 쓸 수 없는 제어 문자나 NUL이 있습니다.
    #[error("import text has control characters")]
    ImportControl,
    /// 가져올 글이 UTF-8이 아닙니다.
    #[error("import text is not UTF-8")]
    ImportNotUtf8,
    /// 키 교체의 순서가 맞지 않습니다(시작하지 않음, 단어를 이미 돌려줌, 세 단어 확인 전 저장).
    #[error("rotation step out of order")]
    RotateState,
    /// 옛 키가 4개 남아 키를 교체할 수 없습니다.
    #[error("rotation blocked by old keys")]
    RotateBlocked,
    /// 고른 파일이 PassVault 백업이 아니거나 손상되었습니다(틀·볼트 파일·인증 오류, 일반 파일이 아님).
    #[error("backup invalid")]
    BackupInvalid,
    /// 백업의 최소 앱 버전이 이 앱보다 높습니다.
    #[error("backup needs a newer app")]
    BackupAppTooOld,
    /// 백업의 KDF 설정이 상한 밖입니다. Argon2를 돌리지 않았습니다.
    #[error("backup kdf out of range")]
    BackupKdfOutOfRange,
    /// 백업 파일이 읽는 도중 바뀌었습니다(두 번째 읽기가 검증과 다름). 볼트 파일을 쓰지 않았습니다.
    #[error("backup changed while reading")]
    BackupChanged,
    /// 백업이 이 볼트의, 이 기기가 모르는 키 세대입니다. 가져오지 않습니다.
    #[error("backup key generation unknown")]
    BackupKeyUnknown,
    /// 합쳐도 지금 볼트와 같습니다.
    #[error("backup has nothing new")]
    BackupNothingNew,
    /// 이 백업은 합칠 수 없습니다(다른 볼트, 옛 키 세대, 기준선 이전 사본, 설치 ID 복제, 옛 키 충돌, 상한 초과).
    #[error("backup cannot be merged")]
    BackupCannotMerge,
    /// 고른 저장 폴더가 볼트 폴더나 그 안입니다.
    #[error("backup target in vault folder")]
    BackupInVaultFolder,
    /// 내보낼 묶음이 상한(블롭 40,000개, 16GiB)을 넘습니다. 쓰지 않았습니다.
    #[error("backup too large")]
    BackupTooLarge,
    /// 복원의 순서가 맞지 않습니다(시작하지 않음, 단계가 다름, 잠가서 버림, 부른 창이 지금 main 창이 아님).
    #[error("restore step out of order")]
    RestoreState,
}

impl From<CoreError> for CommandError {
    fn from(error: CoreError) -> Self {
        match error {
            CoreError::UnsafePath => Self::VaultFolderUnsafe,
            CoreError::Io(io::ErrorKind::PermissionDenied) => Self::VaultFolderDenied,
            _ => Self::VaultFolderFailed,
        }
    }
}

/// 블로킹 스레드에서 `f`를 부릅니다(Argon2, 디스크). 스레드가 끝나지 못하면 `failed`입니다.
async fn blocking<T: Send + 'static>(
    failed: CommandError,
    f: impl FnOnce() -> Result<T, CommandError> + Send + 'static,
) -> Result<T, CommandError> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|_| failed)?
}

/// 지금 시각(유닉스 초: 항목의 표시용 시각, 백업 묶음 머리의 `created_at`). 시계가 1970년 전이면 0입니다.
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// 세션을 잡는 일(`AppState::with_open`, `edit`, `copy`)을 블로킹 스레드에서 부릅니다. 저장하는 동안 세션은 끝날 때까지
/// 기다리므로, tokio 작업 스레드에서 부르면 기다리는 명령이 쌓여 `lock`(async)이 돌지 못할 수 있습니다.
/// 스레드가 끝나지 못하면 `vault_locked`입니다.
async fn session<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, CommandError> + Send + 'static,
) -> Result<T, CommandError> {
    blocking(CommandError::VaultLocked, f).await
}

/// 부른 창의 열린 볼트로 `f`를 블로킹 스레드에서 부릅니다(`AppState::with_open`, [`session`]).
async fn read_open<R: tauri::Runtime, T: Send + 'static>(
    app: tauri::AppHandle<R>,
    window: &tauri::WebviewWindow<R>,
    f: impl FnOnce(&crate::unlock::OpenVault) -> Result<T, CommandError> + Send + 'static,
) -> Result<T, CommandError> {
    use tauri::Manager;
    let label = window.label().to_owned();
    session(move || app.state::<crate::state::AppState>().with_open(&label, f)).await
}

/// 부른 창의 열린 볼트를 꺼내 `f`를 블로킹 스레드에서 부릅니다(`AppState::edit`, [`session`]).
async fn edit_open<R: tauri::Runtime, T: Send + 'static>(
    app: tauri::AppHandle<R>,
    window: &tauri::WebviewWindow<R>,
    f: impl FnOnce(
        &mut crate::unlock::OpenVault,
        &mut crate::state::EditSlot,
    ) -> Result<T, CommandError>
    + Send
    + 'static,
) -> Result<T, CommandError> {
    use tauri::Manager;
    let label = window.label().to_owned();
    session(move || app.state::<crate::state::AppState>().edit(&label, f)).await
}

/// 명령 목록 하나에서 이름 목록과 Tauri 처리기를 함께 만듭니다. 이름이 어긋나지 않게 합니다.
macro_rules! commands {
    ($($module:ident :: $name:ident),+ $(,)?) => {
        /// 명령 이름 목록.
        #[cfg(test)]
        const NAMES: &[&str] = &[$(stringify!($name)),+];

        /// 앱의 명령 처리기(`Builder::invoke_handler`).
        pub(crate) fn handler<R: tauri::Runtime>()
        -> impl Fn(tauri::ipc::Invoke<R>) -> bool + Send + Sync + 'static {
            tauri::generate_handler![$($module::$name),+]
        }
    };
}

commands!(
    app::app_status,
    setup::setup_password_strength,
    setup::setup_begin,
    setup::setup_recovery_words,
    setup::setup_check_word,
    setup::setup_finish,
    setup::setup_cancel,
    unlock::unlock_password,
    unlock::unlock_confirm_kdf,
    unlock::unlock_cancel,
    unlock::recover_check,
    unlock::recover_reset,
    unlock::lock,
    unlock::note_activity,
    vault::vault_list,
    vault::vault_search,
    vault::vault_entry,
    vault::vault_reveal,
    vault::vault_file_change,
    clipboard::vault_copy,
    clipboard::vault_copy_env,
    clipboard::clipboard_status,
    edit::vault_save_entry,
    edit::vault_delete_entry,
    edit::vault_resolve,
    edit::vault_pick_file,
    edit::vault_unpick_file,
    edit::vault_export_file,
    edit::vault_export_confirm,
    import::import_open_file,
    import::import_preview,
    import::import_save,
    import::import_close_file,
    settings::settings_get,
    settings::settings_set,
    settings::password_change,
    settings::rotate_begin,
    settings::rotate_recovery_words,
    settings::rotate_check_word,
    settings::rotate_finish,
    settings::rotate_cancel,
    backup::backup_export,
    backup::backup_export_confirm,
    backup::backup_reveal,
    backup::backup_progress,
    backup::restore_open,
    backup::restore_remnants,
    backup::restore_confirm_kdf,
    backup::restore_password,
    backup::restore_recovery,
    backup::restore_new_password,
    backup::restore_verify,
    backup::restore_continue,
    backup::restore_mode,
    backup::restore_pick,
    backup::restore_import,
    backup::restore_open_copy,
    backup::restore_finish,
    backup::restore_cancel,
    ext::ext_confirm_get,
    ext::ext_confirm_answer,
    ext::ext_reregister,
    ext::ext_open_notification_settings,
    ext::ext_reveal_system_manifest,
);

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::state::{AppStatus, VaultPresence};

    /// 모든 오류와 화면으로 가는 코드. 오류를 더하면 여기에도 더합니다.
    const ALL_ERRORS: [(CommandError, &str); 44] = [
        (CommandError::VaultFolderUnsafe, "vault_folder_unsafe"),
        (CommandError::VaultFolderDenied, "vault_folder_denied"),
        (CommandError::VaultFolderFailed, "vault_folder_failed"),
        (CommandError::InvalidArgument, "invalid_argument"),
        (CommandError::PasswordTooLong, "password_too_long"),
        (CommandError::PasswordWeak, "password_weak"),
        (CommandError::PasswordMismatch, "password_mismatch"),
        (CommandError::PasswordUnassigned, "password_unassigned"),
        (CommandError::SetupState, "setup_state"),
        (CommandError::VaultExists, "vault_exists"),
        (CommandError::VaultRemnants, "vault_remnants"),
        (CommandError::SetupFailed, "setup_failed"),
        (CommandError::VaultMissing, "vault_missing"),
        (CommandError::VaultUnreadable, "vault_unreadable"),
        (CommandError::VaultChanged, "vault_changed"),
        (CommandError::UnlockFailed, "unlock_failed"),
        (CommandError::RecoveryInvalid, "recovery_invalid"),
        (CommandError::UnlockState, "unlock_state"),
        (CommandError::UnlockError, "unlock_error"),
        (CommandError::VaultLocked, "vault_locked"),
        (CommandError::EntryMissing, "entry_missing"),
        (CommandError::ClipboardFailed, "clipboard_failed"),
        (CommandError::SaveFailed, "save_failed"),
        (CommandError::LimitExceeded, "limit_exceeded"),
        (CommandError::FileTooLarge, "file_too_large"),
        (CommandError::FileFailed, "file_failed"),
        (CommandError::EnvPasteInvalid, "env_paste_invalid"),
        (CommandError::ImportTooLarge, "import_too_large"),
        (CommandError::ImportLineTooLong, "import_line_too_long"),
        (CommandError::ImportTooMany, "import_too_many"),
        (CommandError::ImportControl, "import_control"),
        (CommandError::ImportNotUtf8, "import_not_utf8"),
        (CommandError::RotateState, "rotate_state"),
        (CommandError::RotateBlocked, "rotate_blocked"),
        (CommandError::BackupInvalid, "backup_invalid"),
        (CommandError::BackupAppTooOld, "backup_app_too_old"),
        (CommandError::BackupKdfOutOfRange, "backup_kdf_out_of_range"),
        (CommandError::BackupChanged, "backup_changed"),
        (CommandError::BackupKeyUnknown, "backup_key_unknown"),
        (CommandError::BackupNothingNew, "backup_nothing_new"),
        (CommandError::BackupCannotMerge, "backup_cannot_merge"),
        (CommandError::BackupInVaultFolder, "backup_in_vault_folder"),
        (CommandError::BackupTooLarge, "backup_too_large"),
        (CommandError::RestoreState, "restore_state"),
    ];

    /// 화면의 IPC 모듈(`app/src/lib/ipc.ts`)에서 `export const <name> = [`부터 `] as const;`까지의 문자열 항목들.
    fn screen_list(name: &str) -> Vec<String> {
        let ts = include_str!("../../../src/lib/ipc.ts");
        let start = format!("export const {name} = [\n");
        let body = ts
            .split_once(&start)
            .and_then(|(_, rest)| rest.split_once("] as const;"))
            .expect("ipc.ts에 `export const <name> = [` … `] as const;` 목록이 있어야 합니다")
            .0;
        body.lines()
            .filter_map(|line| line.trim().strip_prefix('\''))
            .filter_map(|rest| rest.split_once('\''))
            .map(|(item, _)| item.to_owned())
            .collect()
    }

    /// 명령 파일에서 세션을 잡는 부름(`with_open`, `edit`, `copy`)이 모두 블로킹 스레드 안(`blocking`, `session`, 복원의
    /// `step`)에 있습니다. 명령 하나(`#[tauri::command]`부터 다음 명령 전까지)마다, 그 부름이 처음 나오기
    /// 전에 블로킹 스레드로 넘기는 부름이 있는지 봅니다. 명령이 아닌 도움 함수는 블로킹 스레드 안에서만 불립니다.
    #[test]
    fn session_calls_run_on_blocking_threads() {
        let files = [
            ("backup.rs", include_str!("backup.rs")),
            ("clipboard.rs", include_str!("clipboard.rs")),
            ("edit.rs", include_str!("edit.rs")),
            ("ext.rs", include_str!("ext.rs")),
            ("import.rs", include_str!("import.rs")),
            ("settings.rs", include_str!("settings.rs")),
            ("unlock.rs", include_str!("unlock.rs")),
            ("vault.rs", include_str!("vault.rs")),
        ];
        for (name, source) in files {
            let code = source.split("#[cfg(test)]").next().unwrap();
            for command in code.split("#[tauri::command]").skip(1) {
                // 다음 명령이 아닌 도움 함수가 이어질 수 있어 그 함수의 끝(맨 앞 줄의 `}`)까지만 봅니다.
                let body = command.split("\n}\n").next().unwrap();
                let first_wait = [".with_open(", ".edit(", ".copy("]
                    .iter()
                    .filter_map(|call| body.find(call))
                    .min();
                let Some(wait) = first_wait else { continue };
                let handed = ["blocking(", "session(", "step(", "read_open(", "edit_open("]
                    .iter()
                    .filter_map(|call| body.find(call))
                    .min();
                assert!(
                    handed.is_some_and(|at| at < wait),
                    "{name}: 블로킹 스레드 밖에서 세션을 잡습니다:\n{}",
                    &body[..body.len().min(200)]
                );
            }
        }
    }

    #[test]
    fn names_match_screen_commands() {
        assert_eq!(screen_list("COMMANDS"), NAMES);
    }

    #[test]
    fn capability_opens_exactly_these_commands() {
        let capability: serde_json::Value =
            serde_json::from_str(include_str!("../../capabilities/main.json")).unwrap();
        let permissions: Vec<&str> = capability["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap())
            .collect();
        // 명령 밖의 권한은 확장 이벤트 듣기(ext-confirm, ext-copied) 둘뿐입니다.
        let expected: Vec<String> = NAMES
            .iter()
            .map(|name| format!("allow-{}", name.replace('_', "-")))
            .chain([
                "core:event:allow-listen".into(),
                "core:event:allow-unlisten".into(),
            ])
            .collect();
        assert_eq!(permissions, expected);
    }

    #[test]
    fn errors_serialize_as_fixed_codes() {
        let cases = [
            (CoreError::UnsafePath, "vault_folder_unsafe"),
            (
                CoreError::Io(io::ErrorKind::PermissionDenied),
                "vault_folder_denied",
            ),
            (
                CoreError::Io(io::ErrorKind::NotFound),
                "vault_folder_failed",
            ),
            (CoreError::TooLarge { limit: 1 }, "vault_folder_failed"),
        ];
        for (core, code) in cases {
            let value = serde_json::to_value(CommandError::from(core)).unwrap();
            assert_eq!(value, json!({ "code": code }));
        }
        for (error, code) in ALL_ERRORS {
            assert_eq!(
                serde_json::to_value(error).unwrap(),
                json!({ "code": code })
            );
        }
    }

    /// 화면의 오류 코드 목록(`app/src/lib/ipc.ts`의 `ERROR_CODES`)이 이 열거형과 같습니다.
    #[test]
    fn error_codes_match_screen_codes() {
        let codes: Vec<&str> = ALL_ERRORS.iter().map(|(_, code)| *code).collect();
        assert_eq!(screen_list("ERROR_CODES"), codes);
    }

    #[test]
    fn setup_results_serialize_as_documented() {
        use crate::setup::{Strength, WordCheck};
        let value = serde_json::to_value(Strength {
            level: 3,
            acceptable: true,
        })
        .unwrap();
        assert_eq!(value, json!({ "level": 3, "acceptable": true }));
        for (check, text) in [
            (WordCheck::Correct, "correct"),
            (WordCheck::Wrong, "wrong"),
            (WordCheck::NotInList, "not_in_list"),
        ] {
            assert_eq!(serde_json::to_value(check).unwrap(), json!(text));
        }
    }

    #[test]
    fn unlock_results_serialize_as_documented() {
        use crate::unlock::UnlockResult;
        let cases = [
            (
                UnlockResult::Unlocked {
                    settings_rejected: true,
                    from_backup: false,
                    set_aside: false,
                },
                json!({
                    "result": "unlocked",
                    "settingsRejected": true,
                    "fromBackup": false,
                    "setAside": false
                }),
            ),
            (
                UnlockResult::RecoveryVerified,
                json!({ "result": "recovery_verified" }),
            ),
            (
                UnlockResult::AppTooOld {
                    required: "1.4".into(),
                    current: "1.2".into(),
                },
                json!({ "result": "app_too_old", "required": "1.4", "current": "1.2" }),
            ),
        ];
        for (result, expected) in cases {
            assert_eq!(serde_json::to_value(result).unwrap(), expected);
        }
    }

    #[test]
    fn status_serializes_as_documented() {
        for (vault, text) in [
            (VaultPresence::None, "none"),
            (VaultPresence::Locked, "locked"),
            (VaultPresence::Unlocked, "unlocked"),
            (VaultPresence::Remnants, "remnants"),
        ] {
            let value = serde_json::to_value(AppStatus { vault }).unwrap();
            assert_eq!(value, json!({ "vault": text }));
        }
    }
}
