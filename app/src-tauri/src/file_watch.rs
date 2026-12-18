//! 볼트 폴더 감시.
//!
//! 앱이 켜진 동안 스레드 하나가 볼트 폴더를 봅니다. 볼트가 열려 있을 때 `vault.passvault`가 앱 밖에서 바뀌면
//! [`AppState::check_disk`]가 병합하거나 남기고 알립니다(`crate::external`). 판단은 늘 디스크 파일의 `VaultStamp`를
//! 지난번에 읽었거나 쓴 값과 비교해서 하므로, 이 앱의 저장(이름 바꾸기, `vault.bak`, 임시 파일)이 낸 알림은 비교만 하고
//! 지나갑니다.
//!
//! - **macOS**: `kqueue`의 `EVFILT_VNODE`로 볼트 폴더(항목이 생기거나 지워지거나 이름이 바뀜)와 `vault.passvault`
//!   (제자리 쓰기, 지움, 이름 바꾸기)를 봅니다. OS 기본 API이고 이미 쓰는 `libc` 판의 선언만 씁니다(새 크레이트 없음).
//!   두 번째 실행이 단일 실행 잠금 파일에 쓰면(`crate::single_instance`) main 창을 앞으로 가져옵니다.
//! - **그 밖(Windows)**: 감시하지 않습니다. 창이 초점을 받을 때([`AppState::request_check`])와 저장 직전 확인으로
//!   봅니다. `ReadDirectoryChangesW` 감시는 나중에 정합니다.
//!
//! 복사가 끝나기 전의 파일을 깨진 파일로 남기지 않도록, 마지막 알림 뒤 [`QUIET`] 동안 알림이 없을 때 봅니다.
//!
//! # Security
//!
//! 감시는 이름과 알림만 다루고 파일 내용을 읽지 않습니다(읽기와 인증은 `external::check`). 볼트 폴더와 파일은
//! `O_NOFOLLOW`로 엽니다(링크면 감시하지 않음). FIFO로 바뀐 파일을 여는 데서 멈추지 않게 `O_NONBLOCK`으로 엽니다.
//! `O_EVTONLY`라 열어 둔 파일이 볼륨 꺼내기를 막지 않습니다.

use std::time::{Duration, Instant};

use tauri::{AppHandle, Manager, Runtime};

use crate::state::AppState;

/// 마지막 알림 뒤 이만큼 조용하면 디스크 파일을 봅니다(Finder 복사가 끝나기를 기다림).
const QUIET: Duration = Duration::from_millis(1000);

/// 변경 알림을 본 뒤 알림을 기다리는 한 번의 시간. 조용해진 것을 이 간격으로 봅니다.
const TICK: Duration = Duration::from_millis(250);

/// 기다릴 변경이 없을 때 한 번 기다리는 시간. 초점 요청은 이만큼 늦을 수 있습니다(잠든 노트북을 자주 깨우지 않게).
const IDLE: Duration = Duration::from_secs(1);

/// 감시가 알린 것.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Seen {
    /// 볼트 폴더나 볼트 파일이 바뀌었습니다.
    changed: bool,
    /// 두 번째 실행이 창을 앞으로 가져오라고 했습니다.
    wake: bool,
}

/// 감시 스레드를 겁니다. 앱을 만들 때 한 번 부릅니다.
///
/// # Errors
///
/// 스레드를 만들지 못하면 오류입니다.
pub(crate) fn watch<R: Runtime>(app: &AppHandle<R>) -> std::io::Result<()> {
    let handle = app.clone();
    std::thread::Builder::new()
        .name("passvault-file-watch".into())
        .spawn(move || run(&handle))?;
    Ok(())
}

fn run<R: Runtime>(app: &AppHandle<R>) {
    let state = app.state::<AppState>();
    let mut watcher: Option<platform::Watcher> = None;
    // 마지막 변경 알림을 본 때. 조용해지면 봅니다.
    let mut pending: Option<Instant> = None;
    loop {
        if watcher.is_none() {
            watcher = platform::Watcher::new(state.root()).ok();
        }
        let timeout = if pending.is_some() { TICK } else { IDLE };
        let seen = match watcher.as_mut().map(|w| w.wait(timeout)) {
            Some(Ok(seen)) => seen,
            // 폴더를 열지 못했거나(아직 없음, 링크) 감시가 끊겼으면 잠시 뒤 다시 엽니다.
            Some(Err(_)) | None => {
                watcher = None;
                std::thread::sleep(IDLE);
                Seen::default()
            }
        };
        if seen.wake {
            crate::window::bring_to_front(app);
        }
        let now = Instant::now();
        if seen.changed {
            pending = Some(now);
        }
        let due = pending.is_some_and(|at| now.saturating_duration_since(at) >= QUIET);
        if state.take_check_request() || due {
            pending = None;
            // 오류는 다음 변경이나 저장 때 다시 봅니다.
            let _ = state.check_disk();
        }
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod platform {
    //! macOS `kqueue` 감시(OS 호출 모듈이라 `unsafe`를 둡니다).

    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::{Path, PathBuf};
    use std::ptr;
    use std::time::Duration;

    use super::Seen;
    use crate::single_instance::LOCK_FILE;

    /// 볼트 폴더 항목의 변화(생김, 지움, 이름 바꾸기).
    const DIR_EVENTS: u32 =
        libc::NOTE_WRITE | libc::NOTE_DELETE | libc::NOTE_RENAME | libc::NOTE_REVOKE;
    /// 파일 내용·이름의 변화.
    const FILE_EVENTS: u32 = libc::NOTE_WRITE
        | libc::NOTE_EXTEND
        | libc::NOTE_ATTRIB
        | libc::NOTE_DELETE
        | libc::NOTE_RENAME
        | libc::NOTE_REVOKE;
    /// 두 번째 실행이 쓴 것(잠금 파일 내용).
    const WAKE_EVENTS: u32 = libc::NOTE_WRITE | libc::NOTE_EXTEND;

    /// 알림의 출처(`udata`에 넣는 번호).
    const FOLDER: usize = 1;
    const VAULT: usize = 2;
    const LOCK: usize = 3;

    pub(super) struct Watcher {
        queue: OwnedFd,
        root: PathBuf,
        /// 볼트 폴더. 지워지거나 이름이 바뀌면 감시를 처음부터 다시 엽니다.
        folder: File,
        /// 지금 `vault.passvault`. 바뀔 때마다 다시 엽니다(이름 바꾸기로 저장하면 옛 파일을 가리킴).
        vault: Option<File>,
        /// 단일 실행 잠금 파일.
        lock: Option<File>,
    }

    /// 알림만 받으려고 엽니다. 링크는 따라가지 않고 FIFO에서 멈추지 않습니다.
    fn open_for_events(path: &Path) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_EVTONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
    }

    impl Watcher {
        pub(super) fn new(root: &Path) -> io::Result<Self> {
            // SAFETY: 인자가 없고 새 fd나 -1을 돌려줍니다.
            let fd = unsafe { libc::kqueue() };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: 방금 만든 fd이고 다른 곳이 갖지 않습니다. 버리면 닫힙니다.
            let queue = unsafe { OwnedFd::from_raw_fd(fd) };
            let folder = open_for_events(root)?;
            if !folder.metadata()?.is_dir() {
                return Err(io::Error::from(io::ErrorKind::InvalidInput));
            }
            let mut watcher = Self {
                queue,
                root: root.to_path_buf(),
                folder,
                vault: None,
                lock: None,
            };
            watcher.add(&watcher.folder, DIR_EVENTS, FOLDER)?;
            watcher.reopen_files();
            Ok(watcher)
        }

        /// `file`의 알림을 겁니다. 파일을 닫으면 커널이 지웁니다.
        fn add(&self, file: &File, fflags: u32, tag: usize) -> io::Result<()> {
            let change = libc::kevent {
                ident: file.as_raw_fd() as libc::uintptr_t,
                filter: libc::EVFILT_VNODE,
                flags: libc::EV_ADD | libc::EV_CLEAR,
                fflags,
                data: 0,
                udata: tag as *mut libc::c_void,
            };
            // SAFETY: `queue`와 `file`은 살아 있는 fd입니다. 바꿀 것 하나를 넘기고 받을 칸은 없습니다(0개).
            let result = unsafe {
                libc::kevent(
                    self.queue.as_raw_fd(),
                    &change,
                    1,
                    ptr::null_mut(),
                    0,
                    ptr::null(),
                )
            };
            if result < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        /// 볼트 폴더의 일반 파일 `name`을 열어 알림을 겁니다. 없거나 일반 파일이 아니면 `None`입니다.
        fn watch_file(&self, name: &str, fflags: u32, tag: usize) -> Option<File> {
            let file = open_for_events(&self.root.join(name)).ok()?;
            (file.metadata().is_ok_and(|meta| meta.is_file())
                && self.add(&file, fflags, tag).is_ok())
            .then_some(file)
        }

        /// 볼트 파일과 잠금 파일을 다시 엽니다. 없으면 폴더 알림이 생길 때를 기다립니다. 옛 파일을 먼저 닫아 그 알림을
        /// 지웁니다.
        fn reopen_files(&mut self) {
            self.vault = None;
            self.lock = None;
            self.vault = self.watch_file("vault.passvault", FILE_EVENTS, VAULT);
            self.lock = self.watch_file(LOCK_FILE, WAKE_EVENTS, LOCK);
        }

        /// 알림을 `timeout`까지 기다립니다.
        ///
        /// # Errors
        ///
        /// 볼트 폴더가 지워지거나 이름이 바뀌었으면(다시 열어야 함) 또는 `kevent`가 실패하면 오류입니다.
        pub(super) fn wait(&mut self, timeout: Duration) -> io::Result<Seen> {
            const EMPTY: libc::kevent = libc::kevent {
                ident: 0,
                filter: 0,
                flags: 0,
                fflags: 0,
                data: 0,
                udata: ptr::null_mut(),
            };
            let mut events = [EMPTY; 8];
            // 초 부분도 넘깁니다(1초 대기가 0초가 되어 바쁘게 돌지 않게).
            let wait = libc::timespec {
                tv_sec: libc::time_t::try_from(timeout.as_secs()).unwrap_or(libc::time_t::MAX),
                tv_nsec: i64::from(timeout.subsec_nanos()),
            };
            // SAFETY: 받을 칸은 `events`(8개)이고 그 길이를 넘깁니다. 바꿀 것은 없습니다(0개). `wait`는 살아 있는 값입니다.
            let count = unsafe {
                libc::kevent(
                    self.queue.as_raw_fd(),
                    ptr::null(),
                    0,
                    events.as_mut_ptr(),
                    events.len() as libc::c_int,
                    &wait,
                )
            };
            if count < 0 {
                let error = io::Error::last_os_error();
                return if error.kind() == io::ErrorKind::Interrupted {
                    Ok(Seen::default())
                } else {
                    Err(error)
                };
            }
            let mut seen = Seen::default();
            let received = usize::try_from(count).unwrap_or(0).min(events.len());
            for event in &events[..received] {
                match event.udata as usize {
                    FOLDER
                        if event.fflags
                            & (libc::NOTE_DELETE | libc::NOTE_RENAME | libc::NOTE_REVOKE)
                            != 0 =>
                    {
                        return Err(io::Error::from(io::ErrorKind::NotFound));
                    }
                    FOLDER | VAULT => seen.changed = true,
                    LOCK => seen.wake = true,
                    _ => {}
                }
            }
            if seen.changed {
                self.reopen_files();
            }
            Ok(seen)
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod platform {
    //! 감시가 없는 플랫폼: 초점 요청만 기다립니다(모듈 문서).

    use std::io;
    use std::path::Path;
    use std::time::Duration;

    use super::Seen;

    pub(super) struct Watcher;

    impl Watcher {
        pub(super) fn new(_root: &Path) -> io::Result<Self> {
            Ok(Self)
        }

        pub(super) fn wait(&mut self, timeout: Duration) -> io::Result<Seen> {
            std::thread::sleep(timeout);
            Ok(Seen::default())
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use std::fs;
    use std::time::Instant;

    use super::*;

    /// 원하는 알림을 볼 때까지(최대 3초) 기다립니다.
    fn wait_for(watcher: &mut platform::Watcher, want: impl Fn(Seen) -> bool) -> bool {
        let until = Instant::now() + Duration::from_secs(3);
        while Instant::now() < until {
            if watcher.wait(TICK).is_ok_and(&want) {
                return true;
            }
        }
        false
    }

    /// 볼트 파일을 이름 바꾸기로 덮거나, 제자리에서 고치거나, 지우면 알리고, 잠금 파일에 쓰면 깨우기를 알립니다.
    #[test]
    fn sees_replace_write_delete_and_wake() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::write(root.join("vault.passvault"), b"test-vault-0001").unwrap();
        fs::write(root.join(crate::single_instance::LOCK_FILE), b"").unwrap();
        let mut watcher = platform::Watcher::new(root).unwrap();
        // 조용한 동안은 아무것도 알리지 않습니다.
        assert_eq!(watcher.wait(TICK).unwrap(), Seen::default());

        // Finder 복사처럼 다른 파일로 바꿈(이름 바꾸기).
        fs::write(root.join("copy.tmp"), b"test-vault-0002").unwrap();
        fs::rename(root.join("copy.tmp"), root.join("vault.passvault")).unwrap();
        assert!(wait_for(&mut watcher, |seen| seen.changed));
        // 바꾼 뒤의 새 파일을 제자리에서 고침.
        fs::write(root.join("vault.passvault"), b"test-vault-0003").unwrap();
        assert!(wait_for(&mut watcher, |seen| seen.changed));
        // 지움.
        fs::remove_file(root.join("vault.passvault")).unwrap();
        assert!(wait_for(&mut watcher, |seen| seen.changed));
        // 두 번째 실행의 깨우기.
        fs::write(root.join(crate::single_instance::LOCK_FILE), b"w").unwrap();
        assert!(wait_for(&mut watcher, |seen| seen.wake));
    }

    /// 조용하면 기다리라고 한 만큼(1초 이상) 기다립니다. 초 단위를 버리면 감시 스레드가 쉬지 않고 돕니다.
    #[test]
    fn idle_wait_blocks_for_whole_seconds() {
        let tmp = tempfile::tempdir().unwrap();
        let mut watcher = platform::Watcher::new(tmp.path()).unwrap();
        let start = Instant::now();
        assert_eq!(watcher.wait(IDLE).unwrap(), Seen::default());
        assert!(start.elapsed() >= IDLE - Duration::from_millis(50));
    }

    /// 볼트 폴더가 링크면 감시하지 않습니다.
    #[test]
    fn refuses_linked_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real");
        fs::create_dir(&real).unwrap();
        let link = tmp.path().join("PassVault");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(platform::Watcher::new(&link).is_err());
    }
}
