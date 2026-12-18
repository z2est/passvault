//! PassVault Tauri 앱.
//!
//! # Security
//!
//! [`run`]은 다른 일보다 먼저 프로세스 보호(디버거 차단, 코어 덤프·OS 오류 보고 끄기, Windows DLL
//! 검색 경로와 프로세스 DACL)를 겁니다. 창은 설정 파일이 아니라 `window` 모듈에서만
//! 숨긴 채 만들고, WebView 보안 설정을 건 뒤에 첫 페이지를 열어 보입니다. 화면이
//! 부르는 명령은 `commands` 모듈에만 있습니다.

// `tauri build`는 `tauri/custom-protocol` 기능을 켜서 `cfg(dev)`를 끕니다. `cargo build --release`로
// 만든 바이너리는 앱 자산 대신 devUrl을 불러오므로 만들지 못하게 합니다.
#[cfg(all(dev, not(debug_assertions)))]
compile_error!("릴리스는 `pnpm tauri build`로 만듭니다(cargo build --release 금지).");

mod attachment;
mod backup;
mod clipboard;
mod commands;
mod csp;
mod edit;
mod ext;
mod external;
mod file_watch;
mod import;
mod keychain;
mod lock;
mod pick;
mod process_guard;
mod rotate;
mod save;
mod settings;
mod setup;
mod single_instance;
mod site;
mod state;
#[cfg(test)]
mod test_support;
mod unlock;
mod vault_view;
#[cfg(windows)]
mod webview2;
mod window;

use passvault_core::AppVersion;
use tauri::{Manager, RunEvent};

use crate::state::AppState;

/// 이 앱의 버전. 볼트를 열고 저장할 때 core에 넘깁니다.
///
/// 앱 크레이트의 `CARGO_PKG_VERSION_MAJOR`·`_MINOR`·`_PATCH`에서 숫자 세 개만 씁니다. 사전 릴리스
/// 표시(`-beta`)는 버리고, `AppVersion::parse`는 그 표시를 거부하므로 쓰지 않습니다.
pub const APP_VERSION: AppVersion = AppVersion::new(
    version_part(env!("CARGO_PKG_VERSION_MAJOR")),
    version_part(env!("CARGO_PKG_VERSION_MINOR")),
    version_part(env!("CARGO_PKG_VERSION_PATCH")),
);

/// 버전의 한 부분을 `u16`으로 읽습니다. 상수 평가에서만 부르므로 읽지 못하면 컴파일 오류가 됩니다.
#[expect(clippy::panic, reason = "상수 평가 중의 panic은 컴파일 오류입니다")]
const fn version_part(part: &str) -> u16 {
    match u16::from_str_radix(part, 10) {
        Ok(value) => value,
        Err(_) => panic!("앱 버전의 각 부분은 0~65535입니다"),
    }
}

/// 앱을 실행합니다.
///
/// # Errors
///
/// 프로세스 보호를 걸지 못하거나 Tauri가 앱이나 창을 만들지 못하면 오류를 돌려줍니다.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() -> Result<(), tauri::Error> {
    process_guard::protect().map_err(tauri::Error::Io)?;
    let mut context = tauri::generate_context!();
    csp::fit_isolation(&mut context);
    tauri::Builder::default()
        .invoke_handler(commands::handler())
        .setup(|app| {
            let root = app.path().local_data_dir()?.join(state::VAULT_FOLDER_NAME);
            // 두 번째 실행은 창을 만들기 전에 처음 실행을 깨웁니다. 처음 실행이 끝나는 중이면 잠금이 풀리기를 잠깐 기다려
            // 이어서 처음 실행이 되고, 아니면 끝냅니다(single_instance.rs). 아직 비밀값이 없습니다.
            // 확장 소켓(`ext/`)은 중복 실행 방지 잠금을 쥔 처음 실행만 둡니다.
            let first = match single_instance::claim(&root) {
                single_instance::Claim::Second => {
                    single_instance::wake(&root);
                    let Some(held) =
                        single_instance::wait_release(&root, single_instance::EXITING_WAIT)
                    else {
                        process_guard::terminate(0);
                    };
                    app.manage(held);
                    true
                }
                single_instance::Claim::First(held) => {
                    app.manage(held);
                    true
                }
                single_instance::Claim::Unavailable => false,
            };
            let state = AppState::new(root);
            // 읽기·복사·저장이 자동 잠금 시간이 지난 세션을 그 자리에서 잠그면 main 창도 새로 만듭니다.
            let expired = app.handle().clone();
            state.set_on_expire(move || lock::replace_window_later(&expired));
            app.manage(state);
            app.manage(ext::Hub::default());
            // panic하면 process_guard의 훅이 곧바로 끝내므로(RunEvent::Exit을 거치지 않음) 그 훅을 감싸 끝내기 전에
            // 우리 클립보드 값을 비웁니다. 기다리지 않는 비우기입니다.
            let handle = app.handle().clone();
            let terminate = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                handle.state::<AppState>().clipboard().clear_on_panic();
                attachment::remove_unfinished_export();
                terminate(info);
            }));
            window::build_main(app)?;
            lock::watch(app.handle())?;
            clipboard::watch(app.handle())?;
            file_watch::watch(app.handle())?;
            if first {
                ext::start(app.handle());
            }
            Ok(())
        })
        .build(context)?
        .run(|app, event| match event {
            // 잠글 때 창을 바꾸는 동안 창이 하나도 없어도 끝내지 않습니다(window::replace_main).
            RunEvent::ExitRequested {
                code: None, api, ..
            } if window::replacing() => {
                api.prevent_exit();
            }
            // 끝낼 때도 키와 비밀번호를 지우고, 우리가 넣은 클립보드 값이 남아 있으면 비웁니다.
            //
            // macOS는 정리를 마치면 곧바로 끝냅니다. 끝나는 프로세스가 살아 있는 동안 Dock·Finder로 다시 열면 macOS가 그
            // 프로세스로 보내 창이 뜨지 않고(-600), 볼트 잠금 파일을 쥔 채라 새로 띄운 실행은 두 번째 실행이 됩니다
            // (single_instance.rs). 그 시간을 줄이려고 Tauri·WebKit 정리와 종료 처리기(atexit)를 기다리지 않습니다. 남은
            // 정리(`cleanup_before_exit`)는 Tauri 리소스 표 비우기뿐입니다.
            RunEvent::Exit => {
                app.state::<AppState>().lock();
                ext::stop(app);
                attachment::remove_unfinished_export();
                #[cfg(target_os = "macos")]
                process_guard::terminate(0);
            }
            // Dock 아이콘을 누르면 창이 숨었거나 내려가 있어도 앞으로 가져옵니다(창 교체 중이면 기다림, window.rs).
            // macOS 기본 처리는 보이는 창이 없을 때 내려간 창을 올리지 않습니다(tao가 보이는 창 여부를 그대로 돌려줌).
            #[cfg(target_os = "macos")]
            RunEvent::Reopen { .. } => window::reopen(app),
            // 창이 초점을 받으면 자동 잠금 시간이 지났는지 보고(숨긴 동안 감시 스레드가 늦게 깬 경우, lock.rs), 디스크의
            // 볼트 파일을 곧바로 다시 봅니다(감시가 없는 플랫폼, 놓친 알림, file_watch.rs).
            RunEvent::WindowEvent {
                event: tauri::WindowEvent::Focused(true),
                ..
            } => {
                let state = app.state::<AppState>();
                if state.idle_expired(std::time::Instant::now()) {
                    lock::lock_from_main_thread(app);
                }
                state.request_check();
            }
            _ => {}
        });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_version_is_crate_version_numbers() {
        let text = format!(
            "{}.{}.{}",
            APP_VERSION.major, APP_VERSION.minor, APP_VERSION.patch
        );
        assert!(env!("CARGO_PKG_VERSION").starts_with(&text));
        assert_eq!(AppVersion::parse(&text), Ok(APP_VERSION));
    }
}

#[cfg(test)]
mod version_tests {
    /// 화면이 적는 앱 버전(`app/src/lib/version.ts`, 업데이트 방법 대화상자)이 이 크레이트의 버전과 같습니다.
    #[test]
    fn screen_version_matches_the_crate() {
        let ts = include_str!("../../src/lib/version.ts");
        let expected = format!(
            "export const APP_VERSION = '{}';",
            env!("CARGO_PKG_VERSION")
        );
        assert!(ts.lines().any(|line| line == expected), "{expected}");
    }
}
