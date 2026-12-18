//! 앱 소켓과 토큰 파일: 볼트 폴더 안 `ext/`의 `host.sock`과 `token`.
//!
//! # Security
//!
//! - `ext/`는 `lstat`으로 봅니다. 링크면 듣지 않고, 없으면 0700으로 만들고, 소유자가 현재 사용자가 아니면 듣지 않고,
//!   권한이 넓으면 0700으로 고칩니다(볼트 폴더와 같은 규칙).
//! - 남은 `host.sock`은 소켓이고 소유자가 현재 사용자일 때만 지웁니다. 다른 종류면 듣지 않습니다.
//! - `bind` 뒤 소켓을 0600으로 바꿉니다. 표준 라이브러리는 `bind`와 `listen`을 함께 하므로 그 사이 잠깐 umask의
//!   권한이지만, 그 위 `ext/`가 0700이라 다른 사용자는 닿지 못합니다.
//! - 토큰은 실행마다 OS 난수 32바이트를 `SecretBytes`(core의 메모리 보호)에 만들고, 무작위 이름 임시 파일
//!   (`O_EXCL`·`O_NOFOLLOW`, 0600)에 쓴 뒤 이름을 바꿉니다. 바꾼 뒤 `token`이 일반 파일이고 소유자가 현재 사용자이며
//!   0600인지 다시 봅니다.
//! - 끝낼 때 소켓과 토큰 파일을 지웁니다. 지우기 전에 같은 규칙(종류, 소유자)으로 봅니다.

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use passvault_core::SecretBytes;
use passvault_host::auth::TOKEN_LEN;
use passvault_host::identity::{EXT_DIR, MAX_SOCKET_PATH, SOCKET_FILE, TOKEN_FILE};

/// 듣는 소켓과 이번 실행의 토큰.
pub(crate) struct Listening {
    pub(crate) listener: UnixListener,
    pub(crate) token: SecretBytes,
    pub(crate) files: Files,
}

/// 끝낼 때 지울 파일.
#[derive(Debug, Clone)]
pub(crate) struct Files {
    socket: PathBuf,
    token: PathBuf,
    uid: u32,
}

/// `root`(볼트 폴더) 안에 `ext/`를 준비하고 토큰을 쓴 뒤 소켓을 엽니다. 실패하면 종류만 돌려줍니다(로그용, 경로 없음).
pub(crate) fn open(root: &Path, uid: u32) -> Result<Listening, &'static str> {
    let dir = root.join(EXT_DIR);
    prepare_dir(&dir, uid)?;
    let socket = dir.join(SOCKET_FILE);
    if socket.as_os_str().len() > MAX_SOCKET_PATH {
        return Err("socket_path_too_long");
    }
    remove_stale(&socket, uid)?;
    let token_path = dir.join(TOKEN_FILE);
    let token = SecretBytes::random(TOKEN_LEN).map_err(|_| "rng")?;
    write_token(&token_path, &token, uid)?;
    let listener = UnixListener::bind(&socket).map_err(|_| "bind")?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).map_err(|_| "chmod")?;
    Ok(Listening {
        listener,
        token,
        files: Files {
            socket,
            token: token_path,
            uid,
        },
    })
}

/// `ext/`.
fn prepare_dir(dir: &Path, uid: u32) -> Result<(), &'static str> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(dir)
                .map_err(|_| "ext_create")?;
            fs::symlink_metadata(dir).map_err(|_| "ext_create")?
        }
        Err(_) => return Err("ext_io"),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("ext_not_dir");
    }
    if meta.uid() != uid {
        return Err("ext_owner");
    }
    if meta.mode() & 0o077 != 0 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|_| "ext_chmod")?;
    }
    Ok(())
}

/// 남은 소켓 파일.
fn remove_stale(socket: &Path, uid: u32) -> Result<(), &'static str> {
    match fs::symlink_metadata(socket) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("socket_io"),
        Ok(meta) if meta.file_type().is_socket() && meta.uid() == uid => {
            fs::remove_file(socket).map_err(|_| "socket_remove")
        }
        Ok(_) => Err("socket_occupied"),
    }
}

/// 토큰 파일.
fn write_token(path: &Path, token: &SecretBytes, uid: u32) -> Result<(), &'static str> {
    super::write_replacing(path, 0o600, |file| {
        token.expose(|bytes| file.write_all(bytes))
    })
    .map_err(|_| "token_write")?;
    let meta = fs::symlink_metadata(path).map_err(|_| "token_write")?;
    let private = meta.is_file()
        && meta.uid() == uid
        && meta.mode() & 0o777 == 0o600
        && meta.len() == TOKEN_LEN as u64;
    private.then_some(()).ok_or("token_write")
}

impl Files {
    /// 끝낼 때 소켓과 토큰 파일을 지웁니다. 우리가 둔 종류이고 소유자가 현재 사용자일 때만입니다.
    pub(crate) fn remove(&self) {
        let remove_if = |path: &Path, kind: fn(&fs::Metadata) -> bool| {
            if fs::symlink_metadata(path).is_ok_and(|meta| meta.uid() == self.uid && kind(&meta)) {
                let _ = fs::remove_file(path);
            }
        };
        remove_if(&self.socket, |meta| meta.file_type().is_socket());
        remove_if(&self.token, fs::Metadata::is_file);
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;

    use super::*;

    /// 현재 사용자(새로 만든 파일의 소유자).
    fn uid() -> u32 {
        tempfile::tempfile().unwrap().metadata().unwrap().uid()
    }

    /// 없는 `ext/`를 0700으로 만들고, 토큰(0600, 32바이트)과 소켓(0600)을 둡니다. 끝낼 때 둘을 지웁니다.
    #[test]
    fn opens_private_socket_and_token() {
        let tmp = tempfile::tempdir().unwrap();
        let listening = open(tmp.path(), uid()).unwrap();
        let ext = tmp.path().join(EXT_DIR);
        let mode = |path: &Path| fs::symlink_metadata(path).unwrap().mode() & 0o777;
        assert_eq!(mode(&ext), 0o700);
        assert_eq!(mode(&ext.join(TOKEN_FILE)), 0o600);
        assert_eq!(mode(&ext.join(SOCKET_FILE)), 0o600);
        let on_disk = fs::read(ext.join(TOKEN_FILE)).unwrap();
        assert!(listening.token.expose(|bytes| bytes == on_disk.as_slice()));
        assert!(UnixStream::connect(ext.join(SOCKET_FILE)).is_ok());
        // 임시 파일이 남지 않습니다.
        assert_eq!(fs::read_dir(&ext).unwrap().count(), 2);

        listening.files.remove();
        assert_eq!(fs::read_dir(&ext).unwrap().count(), 0);
    }

    /// 다시 열면 남은 소켓을 지우고 토큰을 새로 씁니다(실행마다 바뀜). 넓은 권한은 0700으로 고칩니다.
    #[test]
    fn reopening_replaces_socket_and_token() {
        let tmp = tempfile::tempdir().unwrap();
        let first = open(tmp.path(), uid()).unwrap();
        drop(first.listener);
        let ext = tmp.path().join(EXT_DIR);
        fs::set_permissions(&ext, fs::Permissions::from_mode(0o755)).unwrap();
        let second = open(tmp.path(), uid()).unwrap();
        assert!(!first.token.expose(|a| second.token.expose(|b| a == b)));
        assert_eq!(fs::symlink_metadata(&ext).unwrap().mode() & 0o777, 0o700);
    }

    /// 링크인 `ext/`, 다른 소유자, 소켓 자리의 다른 파일, 너무 긴 경로는 듣지 않습니다.
    #[test]
    fn refuses_unsafe_places() {
        let tmp = tempfile::tempdir().unwrap();
        let elsewhere = tmp.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        let root = tmp.path().join("root");
        fs::create_dir(&root).unwrap();
        std::os::unix::fs::symlink(&elsewhere, root.join(EXT_DIR)).unwrap();
        assert_eq!(open(&root, uid()).err(), Some("ext_not_dir"));

        let root = tmp.path().join("owner");
        fs::create_dir(&root).unwrap();
        assert_eq!(open(&root, uid() + 1).err(), Some("ext_owner"));

        let root = tmp.path().join("occupied");
        fs::create_dir_all(root.join(EXT_DIR)).unwrap();
        fs::write(root.join(EXT_DIR).join(SOCKET_FILE), b"not a socket").unwrap();
        assert_eq!(open(&root, uid()).err(), Some("socket_occupied"));

        let root = tmp.path().join("x".repeat(120));
        fs::create_dir(&root).unwrap();
        assert_eq!(open(&root, uid()).err(), Some("socket_path_too_long"));
    }
}
