//! Tauri 빌드 스크립트.
//!
//! 앱 명령의 권한(ACL)을 만듭니다. 앱 매니페스트가 있으면 Tauri는 앱 명령도 권한(capabilities)에
//! 연 것만 받습니다(tauri 2.13 `webview/mod.rs`의 `has_app_acl_manifest`). 명령마다 `allow-<명령>`
//! 권한이 생기고 `capabilities/main.json`이 그것을 엽니다.

use tauri_build::{AppManifest, Attributes};

/// `src/commands/mod.rs`의 명령 목록과 같게 둡니다. 권한 파일이 없는 이름을 열면 빌드가
/// 실패하고, 권한 파일과 명령 목록이 같은지는 `commands` 테스트가 확인합니다.
const COMMANDS: &[&str] = &[
    "app_status",
    "setup_password_strength",
    "setup_begin",
    "setup_recovery_words",
    "setup_check_word",
    "setup_finish",
    "setup_cancel",
    "unlock_password",
    "unlock_confirm_kdf",
    "unlock_cancel",
    "recover_check",
    "recover_reset",
    "lock",
    "note_activity",
    "vault_list",
    "vault_search",
    "vault_entry",
    "vault_reveal",
    "vault_file_change",
    "vault_copy",
    "vault_copy_env",
    "clipboard_status",
    "vault_save_entry",
    "vault_delete_entry",
    "vault_resolve",
    "vault_pick_file",
    "vault_unpick_file",
    "vault_export_file",
    "vault_export_confirm",
    "import_open_file",
    "import_preview",
    "import_save",
    "import_close_file",
    "settings_get",
    "settings_set",
    "password_change",
    "rotate_begin",
    "rotate_recovery_words",
    "rotate_check_word",
    "rotate_finish",
    "rotate_cancel",
    "backup_export",
    "backup_export_confirm",
    "backup_reveal",
    "backup_progress",
    "restore_open",
    "restore_remnants",
    "restore_confirm_kdf",
    "restore_password",
    "restore_recovery",
    "restore_new_password",
    "restore_verify",
    "restore_continue",
    "restore_mode",
    "restore_pick",
    "restore_import",
    "restore_open_copy",
    "restore_finish",
    "restore_cancel",
    "ext_confirm_get",
    "ext_confirm_answer",
    "ext_reregister",
    "ext_open_notification_settings",
    "ext_reveal_system_manifest",
];

fn main() -> Result<(), String> {
    tauri_build::try_build(Attributes::new().app_manifest(AppManifest::new().commands(COMMANDS)))
        .map_err(|error| format!("{error:#}"))
}
