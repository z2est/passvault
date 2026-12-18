//! 잠금.
//!
//! [`lock_now`]가 잠금 하나를 맡습니다. 키와 비밀번호를 버리고(`AppState::lock`) main 창을 폐기한 뒤 새로 만듭니다
//! (`window::replace_main`). 새 창은 스플래시부터 다시 시작해 잠금 화면으로 갑니다. 부르는 곳은 다음과 같습니다.
//!
//! - 화면의 "지금 잠그기"(`lock` 명령)
//! - 자동 잠금: 마지막으로 앱을 쓴 뒤 보안 설정의 시간(기본 10분)이 지나면([`watch`]의 감시 스레드). 감시
//!   스레드는 [`CHECK_EVERY`]마다 보다가 남은 시간이 그보다 짧으면 마감에 맞춰 깹니다. 그래서 메인 화면의 남은 시간이
//!   0이 될 때 잠급니다. 마감 뒤 감시 스레드보다 먼저 온 입력은 시계를 되돌리지 않고 잠급니다(`note_activity` 명령).
//!   창이 초점을 받을 때도 시간이 지났으면 곧바로 잠급니다(`lib.rs`, 숨긴 동안 타이머가 늦게 깨는 경우).
//! - macOS 시스템 알림: 잠들기 직전(`NSWorkspaceWillSleepNotification`), 깨어남(놓친 잠들기 알림을 대신함),
//!   사용자 전환(`NSWorkspaceSessionDidResignActiveNotification`), 화면 잠금(분산 알림 `com.apple.screenIsLocked`)
//! - 처음 설정을 마친 뒤(`setup_finish`): 새 비밀번호와 24단어가 지나간 WebView를 버립니다
//!
//! Windows의 절전·세션 알림(`WM_POWERBROADCAST`, `WTSRegisterSessionNotification`)은 Windows 판에서 더합니다.
//!
//! # 스레드 규칙
//!
//! 창 교체(`window::replace_main`)는 **main 스레드가 아닌 곳에서만** 부릅니다. 창 교체는 교체를 하나씩 하도록
//! 잠금(`REPLACE_LOCK`)을 잡은 채 창 크기 읽기와 새 창 만들기를 하고, Tauri는 main 스레드가 아닌 호출을 이벤트
//! 루프에 보내 main 스레드의 답을 기다립니다. main 스레드가 그 잠금을 기다리면 둘이 서로를 기다리며 멈춥니다.
//!
//! - 자동 잠금 스레드, `lock` 명령, `setup_finish`(Tauri 비동기 스레드)는 그 자리에서 [`lock_now`]·[`replace_window`]를
//!   부릅니다.
//! - macOS 시스템 알림은 main 스레드에서 옵니다. 그 자리에서는 [`AppState::lock`]만 하고(키 지우기는 창 교체를
//!   기다리지 않음), 창 교체는 새 스레드로 넘깁니다([`lock_from_main_thread`]).
//! - 이렇게 하면 창 교체는 늘 main 스레드 밖에서 돌고, 옛 창 폐기와 새 창 만들기가 같은 이벤트 루프 줄에 차례로
//!   들어가 옛 창이 먼저 폐기됩니다.
//!
//! # Security
//!
//! 키를 먼저 버린 뒤 창을 바꿉니다. 잠들기 알림은 잠들기 전에 짧은 시간만 주므로 창 교체가 끝나기 전에 잠들 수
//! 있지만, 키는 이미 지워졌습니다. 창을 바꾸지 못하면 렌더러의 입력 흔적이 남으므로 앱을 끝냅니다.

use std::time::{Duration, Instant};

use tauri::{AppHandle, Manager, Runtime};

use crate::process_guard::{EXIT_FAILED, terminate};
use crate::state::AppState;
use crate::window;

/// 자동 잠금 시간을 확인하는 가장 긴 간격입니다. 남은 시간이 이보다 짧으면 마감에 맞춰 깹니다([`next_check`]).
const CHECK_EVERY: Duration = Duration::from_secs(5);

/// 잠급니다. 키와 비밀번호를 버리고 main 창을 새로 만듭니다. main 스레드에서 부르지 않습니다(모듈 문서).
pub(crate) fn lock_now<R: Runtime>(app: &AppHandle<R>) {
    app.state::<AppState>().lock();
    replace_window(app);
}

/// main 스레드에서 잠급니다. 키와 비밀번호는 그 자리에서 버리고, 창 교체는 새 스레드에서 합니다(모듈 문서).
/// 스레드를 만들지 못하면 옛 렌더러가 남으므로 앱을 끝냅니다(키는 이미 지워짐).
pub(crate) fn lock_from_main_thread<R: Runtime>(app: &AppHandle<R>) {
    app.state::<AppState>().lock();
    replace_window_later(app);
}

/// 이미 잠근 뒤 main 창 교체를 새 스레드에서 합니다. 어느 스레드에서 불러도 됩니다(main 스레드의 시스템 알림, 세션을
/// 쓰는 자리에서 시간이 지난 세션을 잠근 경우 `AppState::set_on_expire`). 스레드를 만들지 못하면 옛 렌더러가 남으므로
/// 앱을 끝냅니다(키는 이미 지워짐).
pub(crate) fn replace_window_later<R: Runtime>(app: &AppHandle<R>) {
    let handle = app.clone();
    let spawned = std::thread::Builder::new()
        .name("passvault-lock-window".into())
        .spawn(move || replace_window(&handle));
    if spawned.is_err() {
        terminate(EXIT_FAILED);
    }
}

/// main 창을 새로 만듭니다. 처음 설정을 마쳤을 때는 상태가 이미 잠김이라 이것만 부릅니다. 옛 창의 이름을 먼저
/// 비워, 새 창이 붙을 때까지 옛 창의 잠금 해제·읽기 명령을 받지 않습니다. main 스레드에서 부르지
/// 않습니다(모듈 문서).
pub(crate) fn replace_window<R: Runtime>(app: &AppHandle<R>) {
    app.state::<AppState>().detach_window();
    if window::replace_main(app).is_err() {
        terminate(EXIT_FAILED);
    }
}

/// 자동 잠금 감시 스레드와 시스템 알림을 겁니다. 앱을 만들 때 한 번 부릅니다.
///
/// # Errors
///
/// 감시 스레드를 만들지 못하면 오류입니다.
pub(crate) fn watch<R: Runtime>(app: &AppHandle<R>) -> std::io::Result<()> {
    let handle = app.clone();
    std::thread::Builder::new()
        .name("passvault-auto-lock".into())
        .spawn(move || {
            let mut wait = CHECK_EVERY;
            loop {
                std::thread::sleep(wait);
                let left = handle.state::<AppState>().idle_left(Instant::now());
                if left == Some(Duration::ZERO) {
                    lock_now(&handle);
                }
                wait = next_check(left);
            }
        })?;
    #[cfg(target_os = "macos")]
    system::observe(app);
    Ok(())
}

/// 다음 확인까지 기다릴 시간입니다. 남은 시간이 [`CHECK_EVERY`]보다 짧으면 그만큼만 기다려 마감에 맞춰 깹니다.
/// 잠글 것이 없거나 방금 잠갔으면(`None`, 0) [`CHECK_EVERY`]입니다.
fn next_check(left: Option<Duration>) -> Duration {
    match left {
        Some(left) if !left.is_zero() => left.min(CHECK_EVERY),
        _ => CHECK_EVERY,
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod system {
    //! macOS 시스템 알림(OS 호출 모듈이라 `unsafe`를 둡니다).

    use std::ptr::NonNull;

    use block2::RcBlock;
    use objc2_app_kit::{
        NSWorkspace, NSWorkspaceDidWakeNotification, NSWorkspaceSessionDidResignActiveNotification,
        NSWorkspaceWillSleepNotification,
    };
    use objc2_foundation::{
        NSDistributedNotificationCenter, NSNotification, NSNotificationCenter, NSNotificationName,
        NSString,
    };
    use tauri::{AppHandle, Runtime};

    /// 화면 잠금의 분산 알림 이름입니다. 공개 상수가 없어 이름으로 받습니다(로그인 창이 보내는 알림).
    const SCREEN_LOCKED: &str = "com.apple.screenIsLocked";

    /// 잠그는 알림을 겁니다. 관찰자는 앱이 끝날 때까지 둡니다.
    pub(super) fn observe<R: Runtime>(app: &AppHandle<R>) {
        let workspace = NSWorkspace::sharedWorkspace().notificationCenter();
        // SAFETY: AppKit이 내보내는 상수 알림 이름입니다. 프레임워크가 프로세스 끝까지 살려 둡니다.
        let names: [&NSNotificationName; 3] = unsafe {
            [
                NSWorkspaceWillSleepNotification,
                NSWorkspaceDidWakeNotification,
                NSWorkspaceSessionDidResignActiveNotification,
            ]
        };
        for name in names {
            add(&workspace, name, app);
        }
        let distributed = NSDistributedNotificationCenter::defaultCenter();
        add(&distributed, &NSString::from_str(SCREEN_LOCKED), app);
    }

    fn add<R: Runtime>(
        center: &NSNotificationCenter,
        name: &NSNotificationName,
        app: &AppHandle<R>,
    ) {
        let handle = app.clone();
        // 알림은 main 스레드에서 옵니다. 창 교체는 다른 스레드로 넘깁니다(모듈 문서 "스레드 규칙").
        let block =
            RcBlock::new(move |_: NonNull<NSNotification>| super::lock_from_main_thread(&handle));
        // SAFETY: object는 없고(None) 큐도 없어(None) 알림을 보낸 스레드(AppKit 알림은 main 스레드)에서 블록이
        // 돕니다. 블록이 붙잡는 AppHandle은 Send·Sync이고 어느 스레드에서 불러도 됩니다.
        let observer = unsafe {
            center.addObserverForName_object_queue_usingBlock(Some(name), None, None, &block)
        };
        // 관찰자 토큰은 앱이 끝날 때까지 둡니다. 참조 하나를 일부러 놓지 않아 등록이 풀리지 않게 합니다.
        std::mem::forget(observer);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 남은 시간이 확인 간격보다 짧으면 마감에 맞춰 깹니다(메인 화면의 남은 시간이 0이 될 때 잠금).
    #[test]
    fn wakes_at_the_deadline() {
        assert_eq!(next_check(None), CHECK_EVERY);
        assert_eq!(next_check(Some(Duration::ZERO)), CHECK_EVERY);
        assert_eq!(next_check(Some(Duration::from_secs(600))), CHECK_EVERY);
        assert_eq!(
            next_check(Some(Duration::from_millis(1200))),
            Duration::from_millis(1200)
        );
    }
}
