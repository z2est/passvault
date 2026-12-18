//! PassVault 데스크톱 진입점.

// 릴리스 빌드의 Windows에서 콘솔 창을 띄우지 않습니다.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() -> Result<(), tauri::Error> {
    passvault_app_lib::run()
}
