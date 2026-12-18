//! 중복 실행 방지.
//!
//! 한 볼트 폴더에는 앱 하나만 씁니다(core `VaultDir` 문서). 앱을 시작할 때 볼트 폴더의 잠금 파일 [`LOCK_FILE`]에
//! 배타 잠금(`File::try_lock`, unix `flock`, Windows `LockFileEx`)을 겁니다. 잠금은 프로세스가 끝나면 OS가 풉니다
//! (강제 종료 포함).
//!
//! - **처음 실행**: 잠금을 끝날 때까지 쥡니다.
//! - **두 번째 실행**: 창을 만들기 전에 처음 실행을 깨웁니다. macOS는 잠금 파일에 한 바이트를 써서 깨우고, 처음
//!   실행의 감시 스레드(`crate::file_watch`)가 main 창을 앞으로 가져옵니다. Windows는 `LockFileEx`가 다른
//!   프로세스의 쓰기를 막아 깨우지 못합니다. 그다음 [`EXITING_WAIT`]까지 잠금이 풀리기를 기다립니다
//!   ([`wait_release`]). 처음 실행이 끝나는 중이었으면(X로 닫은 직후 다시 열기) 잠금이 풀리고 이어서 처음 실행이
//!   됩니다. 풀리지 않으면 끝냅니다. Finder·Dock에서 다시 열면 macOS가 이미 켜진 앱을 앞으로 가져오므로 이 길은
//!   실행 파일을 직접 부르거나 `open -n`으로 연 경우, 그리고 처음 실행이 끝나는 중에 macOS가 새로 띄운 경우입니다.
//! - **잠금 파일을 쓸 수 없음**(폴더가 링크, 권한): 막지 않고 시작합니다. 그 폴더는 `VaultDir::open`이 다시 거부합니다.
//!
//! 같은 볼트를 연 앱 둘이 같은 설치 ID로 같은 도트를 다른 내용으로 내는 경우를 막습니다.
//!
//! # Security
//!
//! 볼트 폴더를 `VaultDir::open`보다 먼저 만지지만, 두 번째 실행이 처음 실행의 임시 파일을 지우지 않도록
//! `VaultDir::open`(남은 임시 파일 정리)을 부르지 않습니다. 폴더가 링크면 잠그지 않고, 잠금 파일은 링크를 따라가지
//! 않고(`O_NOFOLLOW`) FIFO에서 멈추지 않게(`O_NONBLOCK`) 엽니다. 잠금 파일에는 비밀값도 경로도 쓰지 않습니다.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

/// 볼트 폴더의 잠금 파일 이름. 백업·복원·스냅샷은 이 파일을 보지 않습니다.
pub(crate) const LOCK_FILE: &str = "app.lock";

/// 두 번째 실행이 처음 실행의 잠금이 풀리기를 기다리는 상한입니다. 처음 실행은 끝낼 때 정리만 하고 곧바로 끝나므로
/// (`lib.rs`의 `RunEvent::Exit`) 보통 수십 밀리초 안에 풀립니다. 처음 실행이 살아 있으면 두 번째 실행은 창 없이
/// 이만큼 더 있다가 끝납니다.
pub(crate) const EXITING_WAIT: Duration = Duration::from_secs(3);

/// 기다리는 동안 다시 잠가 보는 간격입니다.
const RETRY_EVERY: Duration = Duration::from_millis(50);

/// 쥔 잠금. 앱 상태로 끝날 때까지 둡니다(버리면 잠금이 풀림).
pub(crate) struct Held(#[expect(dead_code, reason = "잠금을 쥐려고 둡니다")] File);

/// 시작할 때 잠근 결과.
pub(crate) enum Claim {
    /// 처음 실행입니다.
    First(Held),
    /// 다른 실행이 이미 잠갔습니다.
    Second,
    /// 잠그지 못했습니다(폴더가 링크, 권한, OS 오류). 막지 않고 시작합니다.
    Unavailable,
}

/// 볼트 폴더 `root`의 잠금 파일을 잠급니다. 폴더가 없으면 사용자 전용으로 만듭니다.
pub(crate) fn claim(root: &Path) -> Claim {
    let Ok(file) = open_lock(root, true) else {
        return Claim::Unavailable;
    };
    match file.try_lock() {
        Ok(()) => Claim::First(Held(file)),
        Err(TryLockError::WouldBlock) => Claim::Second,
        Err(TryLockError::Error(_)) => Claim::Unavailable,
    }
}

/// 처음 실행을 깨웁니다(main 창을 앞으로). macOS는 잠금 파일에 한 바이트를 쓰고, 그 밖은 아무것도 하지 않습니다
/// (모듈 문서). 실패해도 두 번째 실행은 그대로 끝납니다.
pub(crate) fn wake(root: &Path) {
    #[cfg(target_os = "macos")]
    if let Ok(mut file) = open_lock(root, false) {
        use std::io::Write;
        let _ = file.write_all(b"w");
    }
    #[cfg(not(target_os = "macos"))]
    let _ = root;
}

/// 처음 실행이 잠금을 놓을 때까지 `limit`만큼 기다립니다(모듈 문서 "두 번째 실행"). 놓으면 그 잠금을 쥐고 돌려줍니다.
/// 기다리는 동안 풀리지 않았거나 잠금 파일을 열지 못하면 `None`입니다. 잠금은 처음 실행이 끝나야 풀리므로 두 실행이
/// 같은 볼트를 함께 쓰지 않습니다.
pub(crate) fn wait_release(root: &Path, limit: Duration) -> Option<Held> {
    let file = open_lock(root, false).ok()?;
    let deadline = Instant::now() + limit;
    loop {
        if file.try_lock().is_ok() {
            return Some(Held(file));
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(RETRY_EVERY);
    }
}

/// 잠금 파일을 엽니다. `create`이면 폴더와 파일이 없을 때 만듭니다. 폴더가 링크거나 폴더가 아니면 열지 않습니다.
fn open_lock(root: &Path, create: bool) -> io::Result<File> {
    match fs::symlink_metadata(root) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Err(io::Error::from(io::ErrorKind::InvalidInput)),
        Err(error) if create && error.kind() == io::ErrorKind::NotFound => {
            create_private_dir(root)?
        }
        Err(error) => return Err(error),
    }
    let mut options = OpenOptions::new();
    options.write(true).create(create).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(root.join(LOCK_FILE))?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    Ok(file)
}

/// 볼트 폴더를 사용자 전용으로 만듭니다(unix `0o700`). Windows의 소유자 전용 DACL은 뒤의 `VaultDir::open`이 겁니다.
fn create_private_dir(root: &Path) -> io::Result<()> {
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder
    };
    #[cfg(not(unix))]
    let builder = fs::DirBuilder::new();
    match builder.create(root) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => Err(error),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 처음 실행이 잠금을 쥐는 동안 두 번째 실행은 `Second`이고, 처음 실행이 끝나면 다시 처음 실행이 됩니다. 두 번째
    /// 실행의 깨우기는 잠금 파일에 씁니다(완료 기준 "두 번째 실행").
    #[test]
    fn second_claim_is_refused_until_the_first_ends() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("PassVault");
        let first = claim(&root);
        assert!(matches!(first, Claim::First(_)));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&root), 0o700);
            assert_eq!(mode(&root.join(LOCK_FILE)), 0o600);
        }
        assert!(matches!(claim(&root), Claim::Second));
        wake(&root);
        #[cfg(target_os = "macos")]
        assert_eq!(fs::read(root.join(LOCK_FILE)).unwrap(), b"w");
        drop(first);
        assert!(matches!(claim(&root), Claim::First(_)));
    }

    /// 두 번째 실행은 처음 실행이 끝나는 중이면 잠금이 풀린 뒤 이어서 처음 실행이 되고, 처음 실행이 살아 있으면 상한까지
    /// 기다린 뒤 `None`입니다(X로 닫은 직후 다시 열기).
    #[test]
    fn second_takes_over_when_the_first_exits() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("PassVault");
        let first = claim(&root);
        assert!(matches!(first, Claim::First(_)));
        let started = Instant::now();
        assert!(wait_release(&root, Duration::from_millis(200)).is_none());
        assert!(started.elapsed() >= Duration::from_millis(200));

        let exiting = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            drop(first);
        });
        let held = wait_release(&root, EXITING_WAIT);
        exiting.join().unwrap();
        assert!(held.is_some());
        assert!(matches!(claim(&root), Claim::Second));
        drop(held);
        assert!(matches!(claim(&root), Claim::First(_)));
    }

    /// 볼트 폴더나 잠금 파일이 링크면 잠그지 않습니다(막지 않고 시작, 폴더는 `VaultDir::open`이 거부).
    #[cfg(unix)]
    #[test]
    fn links_are_not_followed() {
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real");
        fs::create_dir(&real).unwrap();
        let root = tmp.path().join("PassVault");
        std::os::unix::fs::symlink(&real, &root).unwrap();
        assert!(matches!(claim(&root), Claim::Unavailable));
        assert!(!real.join(LOCK_FILE).exists());

        let dir = tmp.path().join("Other");
        fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink(real.join("target"), dir.join(LOCK_FILE)).unwrap();
        assert!(matches!(claim(&dir), Claim::Unavailable));
        assert!(!real.join("target").exists());
    }
}
