//! 클립보드.
//!
//! 복사는 Rust가 OS 클립보드에 직접 넣고 값을 화면에 돌려주지 않습니다. 화면은 JS 클립보드 API와 Tauri 클립보드
//! 플러그인을 쓰지 않습니다.
//!
//! - **넣기**([`Clipboard::place`]): OS별 유출 차단 형식과 함께 넣고([`Board::write`]), 넣은 뒤의 변경 번호와 비울
//!   시각을 기억합니다. 한 번에 하나만 기억하고 새로 넣으면 앞의 것을 잊습니다(앞의 값은 OS가 이미 덮음).
//! - **자동 비우기**([`Clipboard::expire`], [`watch`]의 스레드): 비울 시각이 지나면, 변경 번호가 넣은 뒤와 같을
//!   때만(사용자가 그사이 다른 내용을 복사하지 않았을 때만) 비웁니다.
//! - **잠글 때·끝낼 때**([`Clipboard::clear_ours`]): `AppState::lock`이 부릅니다(잠금, `RunEvent::Exit`). 변경 번호가
//!   같을 때만 비웁니다.
//! - **남은 시간**([`Clipboard::remaining`]): 화면의 Toast가 1초마다 묻습니다. 변경 번호가 바뀌었으면 잊고 `None`을
//!   돌려줘 화면이 Toast를 닫습니다.
//!
//! OS 클립보드는 [`Board`] 뒤에 둡니다. macOS는 `NSPasteboard`([`macos`])이고, Windows의 유출 차단 형식은 나중에
//! 더합니다. 그때까지 macOS 밖에서는 넣지 않고 `clipboard_failed`입니다(차단 형식 없이 넣으면 Windows 클립보드
//! 기록과 클라우드 클립보드에 올라감). 테스트는 OS 클립보드를 흉내 내는 대역([`tests::FakeBoard`])을
//! 쓰고 이 Mac의 실제 클립보드를 건드리지 않습니다.
//!
//! # Security
//!
//! - 값은 [`Board::write`]에 `&str`로 빌려 주기만 하고 여기에 담지 않습니다. 기억하는 것은 변경 번호와 시각뿐입니다.
//! - macOS는 값을 `NSString`으로 옮겨 넣습니다. 그 사본과 클립보드 서버(`pboard`)의 사본은 지울 수 없습니다.
//!   클립보드에 넣는 순간부터 같은 사용자의 다른 프로그램이 읽을 수 있는 것은 이
//!   기능의 남는 한계입니다.
//! - 변경 번호를 확인한 뒤 비우기 전까지의 짧은 사이에 다른 프로그램이 클립보드를 바꾸면 그 내용이 지워질 수
//!   있습니다. OS가 "번호가 같으면 비우기"를 한 번에 하는 API를 주지 않아 남는 틈입니다.

use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde::Serialize;
use tauri::{AppHandle, Manager, Runtime};

use crate::commands::CommandError;
use crate::state::AppState;

/// OS 클립보드 하나. 테스트는 대역을 씁니다.
pub(crate) trait Board: Send + Sync {
    /// `text`를 OS별 유출 차단 형식과 함께 넣고, 넣은 뒤의 변경 번호를 돌려줍니다. 넣지 못하면 `None`입니다.
    fn write(&self, text: &str) -> Option<isize>;
    /// 지금 변경 번호. 내용을 읽지 않습니다(macOS 붙여넣기 허용 알림이 뜨지 않음).
    fn change_count(&self) -> isize;
    /// 비웁니다.
    fn clear(&self);
}

/// 넣은 값 하나의 기억. 값은 담지 않습니다.
#[derive(Debug, Clone, Copy)]
struct Placed {
    /// 넣은 뒤의 변경 번호.
    count: isize,
    /// 비울 시각.
    clear_at: Instant,
}

/// 앱의 클립보드. `AppState`가 하나 둡니다.
pub(crate) struct Clipboard {
    board: Box<dyn Board>,
    /// 우리가 넣은 값. OS 호출도 이 잠금을 잡은 채 해서 넣기·비우기가 섞이지 않게 합니다.
    placed: Mutex<Option<Placed>>,
    /// 넣을 때 비우기 스레드(하나)를 깨웁니다.
    wake: Condvar,
}

/// 복사 명령의 결과(`{ "seconds": 30 }`). 비울 때까지 남은 초입니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct Copied {
    pub(crate) seconds: u64,
}

/// `clipboard_status`의 결과. 우리가 넣은 값이 아직 있으면 비울 때까지 남은 초, 아니면 `null`입니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct ClipboardStatus {
    pub(crate) seconds: Option<u64>,
}

/// 남은 시간을 초로 올립니다(0.2초 남았으면 1초).
fn ceil_secs(left: Duration) -> u64 {
    left.as_secs() + u64::from(left.subsec_nanos() > 0)
}

impl Clipboard {
    pub(crate) fn new(board: Box<dyn Board>) -> Self {
        Self {
            board,
            placed: Mutex::new(None),
            wake: Condvar::new(),
        }
    }

    /// 이 기기의 OS 클립보드. 테스트 빌드는 대역입니다(이 Mac의 클립보드를 건드리지 않음).
    pub(crate) fn system() -> Self {
        #[cfg(all(target_os = "macos", not(test)))]
        let board: Box<dyn Board> = Box::new(macos::General);
        #[cfg(not(all(target_os = "macos", not(test))))]
        let board: Box<dyn Board> = Box::new(Unsupported);
        Self::new(board)
    }

    fn placed(&self) -> MutexGuard<'_, Option<Placed>> {
        self.placed.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `text`를 넣고 `secs`초 뒤에 비웁니다. 넣지 못하면 `clipboard_failed`이고 앞의 기억은 그대로 둡니다.
    pub(crate) fn place(
        &self,
        text: &str,
        secs: u64,
        now: Instant,
    ) -> Result<Copied, CommandError> {
        let mut placed = self.placed();
        let count = self
            .board
            .write(text)
            .ok_or(CommandError::ClipboardFailed)?;
        *placed = Some(Placed {
            count,
            clear_at: now + Duration::from_secs(secs),
        });
        drop(placed);
        self.wake.notify_one();
        Ok(Copied { seconds: secs })
    }

    /// 우리가 넣은 값이 아직 있으면 비울 때까지 남은 초입니다. 다른 내용으로 바뀌었으면 잊고 `None`입니다.
    pub(crate) fn remaining(&self, now: Instant) -> Option<u64> {
        let mut placed = self.placed();
        let current = (*placed)?;
        if self.board.change_count() != current.count {
            *placed = None;
            return None;
        }
        Some(ceil_secs(current.clear_at.saturating_duration_since(now)))
    }

    /// 비울 시각이 지났으면 비웁니다(변경 번호가 같을 때만). 아직이면 비울 시각을 돌려줍니다.
    pub(crate) fn expire(&self, now: Instant) -> Option<Instant> {
        let mut placed = self.placed();
        let current = (*placed)?;
        if now < current.clear_at {
            return Some(current.clear_at);
        }
        *placed = None;
        if self.board.change_count() == current.count {
            self.board.clear();
        }
        None
    }

    /// 잠글 때와 끝낼 때 부릅니다. 우리가 넣은 값이 남아 있으면(변경 번호가 같으면) 비웁니다.
    pub(crate) fn clear_ours(&self) {
        self.clear_if_ours(&mut self.placed());
    }

    /// 기억을 잊고, 클립보드가 우리가 넣은 그대로면(변경 번호가 같으면) 비웁니다. 기억의 잠금을 잡은 채 부릅니다.
    fn clear_if_ours(&self, placed: &mut Option<Placed>) {
        if let Some(current) = placed.take()
            && self.board.change_count() == current.count
        {
            self.board.clear();
        }
    }

    /// panic 훅이 프로세스를 끝내기 전에 부릅니다. 우리가 넣은 값이 남아 있으면(변경 번호가 같으면)
    /// 비웁니다. 기다리지 않습니다. 기억의 잠금을 다른 스레드(panic한 스레드 자신 포함)가 잡고 있으면 건너뜁니다.
    /// 잠금이 독이 들었어도(앞의 panic) 기억은 변경 번호와 시각뿐이라 그대로 씁니다.
    pub(crate) fn clear_on_panic(&self) {
        let mut placed = match self.placed.try_lock() {
            Ok(placed) => placed,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return,
        };
        self.clear_if_ours(&mut placed);
    }

    /// 비우기 스레드의 몸통. 넣은 값이 없으면 넣을 때까지, 있으면 비울 시각까지 기다립니다. 돌아오지 않습니다.
    fn run(&self) -> ! {
        loop {
            self.expire(Instant::now());
            let placed = self.placed();
            // 잠금을 다시 잡은 뒤의 기억으로 기다립니다. expire와 이 잠금 사이에 넣었으면 그 시각까지입니다.
            let deadline = placed.map(|p| p.clear_at);
            drop(match deadline {
                None => self
                    .wake
                    .wait(placed)
                    .unwrap_or_else(PoisonError::into_inner),
                Some(at) => {
                    let left = at.saturating_duration_since(Instant::now());
                    self.wake
                        .wait_timeout(placed, left)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
            });
        }
    }
}

/// 비우기 스레드를 겁니다. 앱을 만들 때 한 번 부릅니다.
///
/// # Errors
///
/// 스레드를 만들지 못하면 오류입니다.
pub(crate) fn watch<R: Runtime>(app: &AppHandle<R>) -> std::io::Result<()> {
    let handle = app.clone();
    std::thread::Builder::new()
        .name("passvault-clipboard".into())
        .spawn(move || handle.state::<AppState>().clipboard().run())?;
    Ok(())
}

/// 유출 차단 형식을 아직 만들지 않은 플랫폼(Windows). 넣지 않습니다.
#[cfg_attr(
    all(target_os = "macos", not(test)),
    expect(dead_code, reason = "macOS 앱 빌드는 NSPasteboard를 씁니다")
)]
struct Unsupported;

impl Board for Unsupported {
    fn write(&self, _text: &str) -> Option<isize> {
        None
    }

    fn change_count(&self) -> isize {
        0
    }

    fn clear(&self) {}
}

#[cfg(target_os = "macos")]
pub(crate) mod macos {
    //! macOS `NSPasteboard`.
    //!
    //! - 값은 `public.utf8-plain-text`로 넣고, 빈 데이터의 표시 형식 `org.nspasteboard.ConcealedType`(클립보드 관리
    //!   앱이 기록하지 않음)과 `org.nspasteboard.TransientType`(잠깐 쓰는 값)을 함께 둡니다(nspasteboard.org).
    //! - 넣기 전에 `prepareForNewContentsWithOptions:`에 `NSPasteboardContentsCurrentHostOnly`를 넘깁니다(macOS
    //!   10.12+). 이 Mac에서만 쓰는 내용으로 표시해 유니버설 클립보드가 다른 기기로 보내지 않게 하는 항목 단위
    //!   옵션입니다. 실제로 막히는지는 수동 확인입니다.
    //! - 내용은 읽지 않고 변경 번호(`changeCount`)만 읽습니다.
    //!
    //! 모든 호출이 objc2의 안전한 API라 `unsafe`가 없습니다. `NSPasteboard`는 어느 스레드에서 불러도 되는 클래스이고,
    //! 앱의 호출은 `Clipboard`의 잠금이 하나씩 줄 세웁니다. 백그라운드 스레드에서 부르므로 autorelease pool을 둡니다.
    //!
    //! 복사는 세션 잠금을 잡은 채 여기를 부르므로(`AppState::copy`), main 스레드의 잠금(시스템 알림의 잠금,
    //! `RunEvent::Exit`)이 복사(클립보드 서버 `pboard`와의 프로세스 간 호출)를 기다릴 수 있습니다. 보통 짧지만
    //! `pboard`가 늦게 답하면 그동안 main 스레드가 멈춥니다(수동 확인 "복사 직후 1초 안 화면 잠금·절전·⌘Q").

    use objc2::rc::autoreleasepool;
    use objc2_app_kit::{NSPasteboard, NSPasteboardContentsOptions};
    use objc2_foundation::{NSData, NSString};

    use super::Board;

    /// 값의 형식(UTI). `NSPasteboardTypeString`과 같은 값이고, 상수를 읽는 `unsafe`를 피하려고 이름으로 씁니다.
    const PLAIN_TEXT: &str = "public.utf8-plain-text";
    /// 클립보드 관리 앱이 기록하지 않는 값(nspasteboard.org).
    const CONCEALED: &str = "org.nspasteboard.ConcealedType";
    /// 잠깐 쓰는 값(nspasteboard.org).
    const TRANSIENT: &str = "org.nspasteboard.TransientType";

    /// `pasteboard`에 넣습니다. 형식 셋 중 하나라도 넣지 못하면 비우고 `None`입니다.
    pub(crate) fn write_to(pasteboard: &NSPasteboard, text: &str) -> Option<isize> {
        autoreleasepool(|_| {
            pasteboard
                .prepareForNewContentsWithOptions(NSPasteboardContentsOptions::CurrentHostOnly);
            let marker = NSData::new();
            let written = pasteboard
                .setString_forType(&NSString::from_str(text), &NSString::from_str(PLAIN_TEXT))
                && [CONCEALED, TRANSIENT].iter().all(|kind| {
                    pasteboard.setData_forType(Some(&marker), &NSString::from_str(kind))
                });
            if written {
                Some(pasteboard.changeCount())
            } else {
                pasteboard.clearContents();
                None
            }
        })
    }

    /// 사용자의 클립보드(`generalPasteboard`).
    #[cfg_attr(test, expect(dead_code, reason = "테스트 빌드는 대역을 씁니다"))]
    pub(crate) struct General;

    impl Board for General {
        fn write(&self, text: &str) -> Option<isize> {
            write_to(&NSPasteboard::generalPasteboard(), text)
        }

        fn change_count(&self) -> isize {
            autoreleasepool(|_| NSPasteboard::generalPasteboard().changeCount())
        }

        fn clear(&self) {
            autoreleasepool(|_| {
                NSPasteboard::generalPasteboard().clearContents();
            });
        }
    }

    /// 실제 `NSPasteboard` 쓰기를 확인합니다. 사용자의 클립보드(`generalPasteboard`)가 아니라 이 테스트만 쓰는 이름의
    /// 클립보드(`pasteboardWithName:`)에 넣고 끝나면 비웁니다. 그래서 이 Mac의 클립보드 내용을 바꾸지 않습니다.
    #[cfg(test)]
    mod tests {
        use objc2_app_kit::NSPasteboard;
        use objc2_foundation::NSString;

        use super::*;

        /// 테스트만 쓰는 클립보드 이름. 실행마다 같은 이름을 다시 써서 클립보드 서버에 이름이 쌓이지 않습니다.
        const TEST_BOARD: &str = "com.passvault.passvault.test.clipboard";

        #[test]
        fn writes_value_with_concealed_and_transient_types() {
            let pasteboard = NSPasteboard::pasteboardWithName(&NSString::from_str(TEST_BOARD));
            let before = pasteboard.changeCount();
            let after = write_to(&pasteboard, "test-secret-0001").unwrap();
            assert_ne!(before, after);
            assert_eq!(pasteboard.changeCount(), after);
            let types: Vec<String> = pasteboard
                .types()
                .unwrap()
                .iter()
                .map(|kind| kind.to_string())
                .collect();
            for kind in [PLAIN_TEXT, CONCEALED, TRANSIENT] {
                assert!(types.iter().any(|t| t == kind), "{kind}: {types:?}");
            }
            let text = pasteboard
                .stringForType(&NSString::from_str(PLAIN_TEXT))
                .unwrap();
            assert_eq!(text.to_string(), "test-secret-0001");
            pasteboard.clearContents();
            assert!(
                pasteboard
                    .stringForType(&NSString::from_str(PLAIN_TEXT))
                    .is_none()
            );
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};

    use super::*;

    /// OS 클립보드 대역. 변경 번호와 마지막 내용을 둡니다. 사용자가 다른 내용을 복사하는 것은
    /// [`FakeBoard::copy_elsewhere`]로 흉내 냅니다.
    #[derive(Default)]
    pub(crate) struct FakeBoard {
        count: AtomicIsize,
        text: Mutex<Option<String>>,
        /// 참이면 넣기가 실패합니다.
        pub(crate) broken: AtomicBool,
    }

    impl FakeBoard {
        pub(crate) fn text(&self) -> Option<String> {
            self.text.lock().unwrap().clone()
        }

        /// 다른 프로그램이나 사용자가 다른 내용을 복사했습니다.
        pub(crate) fn copy_elsewhere(&self, text: &str) {
            self.count.fetch_add(1, Ordering::SeqCst);
            *self.text.lock().unwrap() = Some(text.to_owned());
        }
    }

    impl Board for Arc<FakeBoard> {
        fn write(&self, text: &str) -> Option<isize> {
            if self.broken.load(Ordering::SeqCst) {
                // macOS `write_to`는 실패하기 전에 이미 앞 내용을 지우고(`prepareForNewContentsWithOptions:`,
                // `clearContents`) 변경 번호를 올립니다. 대역도 같게 번호를 올립니다.
                self.count.fetch_add(2, Ordering::SeqCst);
                *self.text.lock().unwrap() = None;
                return None;
            }
            *self.text.lock().unwrap() = Some(text.to_owned());
            Some(self.count.fetch_add(1, Ordering::SeqCst) + 1)
        }

        fn change_count(&self) -> isize {
            self.count.load(Ordering::SeqCst)
        }

        fn clear(&self) {
            self.count.fetch_add(1, Ordering::SeqCst);
            *self.text.lock().unwrap() = None;
        }
    }

    pub(crate) fn fake() -> (Clipboard, Arc<FakeBoard>) {
        let board = Arc::new(FakeBoard::default());
        (Clipboard::new(Box::new(Arc::clone(&board))), board)
    }

    const VALUE: &str = "test-secret-0001";

    /// 30초가 지나면 비웁니다. 그 전에는 남은 초를 올려 알립니다.
    #[test]
    fn clears_after_timeout() {
        let (clipboard, board) = fake();
        let now = Instant::now();
        assert_eq!(clipboard.place(VALUE, 30, now), Ok(Copied { seconds: 30 }));
        assert_eq!(board.text().as_deref(), Some(VALUE));
        assert_eq!(clipboard.remaining(now), Some(30));
        let later = now + Duration::from_millis(2_500);
        assert_eq!(clipboard.remaining(later), Some(28));
        assert_eq!(clipboard.expire(later), Some(now + Duration::from_secs(30)));
        assert_eq!(board.text().as_deref(), Some(VALUE));
        let done = now + Duration::from_secs(30);
        assert_eq!(clipboard.expire(done), None);
        assert_eq!(board.text(), None);
        assert_eq!(clipboard.remaining(done), None);
    }

    /// 그사이 다른 내용을 복사했으면(변경 번호가 바뀜) 비우지 않고 잊습니다.
    #[test]
    fn leaves_other_content_alone() {
        let (clipboard, board) = fake();
        let now = Instant::now();
        clipboard.place(VALUE, 30, now).unwrap();
        board.copy_elsewhere("copied-elsewhere-0001");
        assert_eq!(clipboard.remaining(now), None);
        clipboard.place(VALUE, 30, now).unwrap();
        board.copy_elsewhere("copied-elsewhere-0002");
        assert_eq!(clipboard.expire(now + Duration::from_secs(31)), None);
        assert_eq!(board.text().as_deref(), Some("copied-elsewhere-0002"));
        clipboard.place(VALUE, 30, now).unwrap();
        board.copy_elsewhere("copied-elsewhere-0003");
        clipboard.clear_ours();
        assert_eq!(board.text().as_deref(), Some("copied-elsewhere-0003"));
    }

    /// 잠글 때·끝낼 때는 시간이 남아 있어도 우리 값을 비웁니다. 넣은 것이 없으면 건드리지 않습니다.
    #[test]
    fn clear_ours_clears_only_our_value() {
        let (clipboard, board) = fake();
        board.copy_elsewhere("copied-elsewhere-0001");
        clipboard.clear_ours();
        assert_eq!(board.text().as_deref(), Some("copied-elsewhere-0001"));
        clipboard.place(VALUE, 30, Instant::now()).unwrap();
        clipboard.clear_ours();
        assert_eq!(board.text(), None);
        assert_eq!(clipboard.remaining(Instant::now()), None);
    }

    /// 새로 넣으면 앞의 기억을 잊고 새 시각을 씁니다. 넣지 못하면 `clipboard_failed`입니다.
    #[test]
    fn newer_copy_replaces_and_failure_reports() {
        let (clipboard, board) = fake();
        let now = Instant::now();
        clipboard.place("test-user-0001", 30, now).unwrap();
        let later = now + Duration::from_secs(20);
        clipboard.place(VALUE, 30, later).unwrap();
        assert_eq!(
            clipboard.expire(now + Duration::from_secs(31)),
            Some(later + Duration::from_secs(30))
        );
        assert_eq!(board.text().as_deref(), Some(VALUE));
        board.broken.store(true, Ordering::SeqCst);
        assert_eq!(
            clipboard.place("test-user-0002", 30, later),
            Err(CommandError::ClipboardFailed)
        );
        // 실패한 넣기가 앞 내용을 지우고 번호를 올렸으므로 앞의 기억은 잊습니다(macOS와 같음).
        assert_eq!(clipboard.remaining(later), None);
        assert_eq!(
            Clipboard::new(Box::new(Unsupported)).place(VALUE, 30, now),
            Err(CommandError::ClipboardFailed)
        );
    }

    /// panic 훅의 비우기: 우리 값이면 비우고, 다른 스레드가 기억을 잡고 있으면 기다리지 않고 건너뜁니다.
    #[test]
    fn clear_on_panic_does_not_wait() {
        let (clipboard, board) = fake();
        clipboard.place(VALUE, 30, Instant::now()).unwrap();
        {
            let _held = clipboard.placed();
            clipboard.clear_on_panic();
        }
        assert_eq!(board.text().as_deref(), Some(VALUE));
        clipboard.clear_on_panic();
        assert_eq!(board.text(), None);
        board.copy_elsewhere("copied-elsewhere-0001");
        clipboard.place(VALUE, 30, Instant::now()).unwrap();
        board.copy_elsewhere("copied-elsewhere-0002");
        clipboard.clear_on_panic();
        assert_eq!(board.text().as_deref(), Some("copied-elsewhere-0002"));
    }

    /// 비우기 스레드가 기다리다 시각이 되면 비웁니다(짧은 시간으로).
    #[test]
    fn worker_clears_on_deadline() {
        let (clipboard, board) = fake();
        let clipboard = Arc::new(clipboard);
        let worker = Arc::clone(&clipboard);
        std::thread::spawn(move || worker.run());
        clipboard.place(VALUE, 0, Instant::now()).unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        while board.text().is_some() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(board.text(), None);
    }
}
