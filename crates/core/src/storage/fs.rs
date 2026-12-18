//! 볼트 폴더 안의 파일 연산.
//!
//! 저장 순서(임시 파일 → fsync → 이름 바꾸기 → 폴더 fsync)는 [`write_atomic`] 한 곳에만 있습니다.
//! 읽기는 [`read_checked`]가 링크를 따라가지 않고 크기 상한을 내용보다 먼저 봅니다.
//!
//! # Security
//!
//! - 경로는 이 모듈 밖에서 넘긴 폴더와 고정 이름(또는 형식을 검사한 이름)으로만 만듭니다.
//! - 오류에는 [`std::io::ErrorKind`]만 담고 경로와 OS 오류 번호를 담지 않습니다.
//! - unix는 `std`만으로 씁니다(`unsafe` 없음). 링크 검사는 `lstat` 결과와 연 파일의 `fstat`이 같은
//!   장치·아이노드인지로 확인합니다. Windows는 재분석 지점을 따라가지 않고 열어 핸들의 속성으로
//!   확인합니다. `unsafe`가 필요한 Windows 호출은 `super::windows`에만 있습니다.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use crate::CoreError;
use crate::crypto::random_bytes;

#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
};

/// 임시 파일 이름의 표시: `<대상 이름>.tmp-<16자리 소문자 16진수>`.
const TEMP_MARK: &str = ".tmp-";
/// 임시 파일 이름의 무작위 부분 자릿수(8바이트).
const TEMP_HEX_LEN: usize = 16;

/// 새로 만드는 파일의 권한(unix): 사용자 읽기·쓰기만.
#[cfg(unix)]
const FILE_MODE: u32 = 0o600;
/// 새로 만들거나 고치는 폴더의 권한(unix): 사용자만.
#[cfg(unix)]
const DIR_MODE: u32 = 0o700;

/// OS 오류를 종류만 남긴 [`CoreError::Io`]로 바꿉니다.
pub(super) fn io_err(e: io::Error) -> CoreError {
    CoreError::Io(e.kind())
}

/// `NotFound`는 `None`으로, 다른 OS 오류는 종류만 남긴 오류로 바꿉니다.
pub(super) fn found<T>(r: io::Result<T>) -> Result<Option<T>, CoreError> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_err(e)),
    }
}

/// 무작위 이름 조각(소문자 16진수 16자리).
pub(super) fn random_suffix() -> Result<String, CoreError> {
    Ok(format!("{:016x}", u64::from_be_bytes(random_bytes()?)))
}

/// 이 모듈이 만드는 임시 파일 이름인지. 표시 앞에 이름이 있고 뒤가 정확히 16자리 소문자
/// 16진수여야 합니다. 그 밖의 파일은 지우지 않습니다.
pub(super) fn is_temp_name(name: &str) -> bool {
    name.rsplit_once(TEMP_MARK).is_some_and(|(stem, rand)| {
        !stem.is_empty()
            && rand.len() == TEMP_HEX_LEN
            && rand.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// 링크(심볼릭 링크, Windows의 정션 등 재분석 지점)인지. `lstat`이나 따라가지 않고 연 핸들의
/// 메타데이터에 씁니다.
fn is_link(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

/// 링크가 아닌 일반 파일인지. 아니면 `UnsafePath`.
fn check_regular(meta: &Metadata) -> Result<(), CoreError> {
    if is_link(meta) || !meta.is_file() {
        return Err(CoreError::UnsafePath);
    }
    Ok(())
}

/// 링크가 아닌 폴더인지. 아니면 `UnsafePath`.
pub(super) fn check_dir(meta: &Metadata) -> Result<(), CoreError> {
    if is_link(meta) || !meta.is_dir() {
        return Err(CoreError::UnsafePath);
    }
    Ok(())
}

/// 파일의 정체(unix: 장치, 아이노드). 같은 값이면 같은 파일입니다. Windows는 따라가지 않고 연
/// 핸들의 속성을 [`check_regular`]로 보므로 늘 `(0, 0)`입니다.
pub(super) fn file_id(meta: &Metadata) -> (u64, u64) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        (0, 0)
    }
}

/// 링크를 따라가지 않고 메타데이터를 읽습니다. 없으면 `None`.
pub(super) fn lstat(path: &Path) -> Result<Option<Metadata>, CoreError> {
    found(fs::symlink_metadata(path))
}

/// 링크를 따라가지 않고 메타데이터를 읽습니다. 없으면 사용자 전용 폴더로 만든 뒤 읽습니다(부모는
/// 있어야 함). 폴더인지는 호출한 쪽이 [`check_dir`]로 봅니다.
pub(super) fn lstat_or_create_dir(path: &Path) -> Result<Metadata, CoreError> {
    if let Some(meta) = lstat(path)? {
        return Ok(meta);
    }
    create_private_dir(path)?;
    fs::symlink_metadata(path).map_err(io_err)
}

/// 읽기 전용으로 엽니다. Windows는 재분석 지점을 따라가지 않고 그 자체를 엽니다.
fn open_read(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    opts.open(path)
}

/// 파일을 읽습니다. 없으면 `None`.
///
/// 링크이거나 일반 파일이 아니면 `UnsafePath`, 검사(`lstat`)와 연 파일(`fstat`)이 다르면(그 사이에
/// 바뀜) `UnsafePath`입니다. 크기가 `limit`을 넘으면 내용을 읽기 전에 `TooLarge`이고, 읽는 중에도
/// `limit + 1`바이트까지만 읽어 넘으면 `TooLarge`입니다.
pub(super) fn read_checked(path: &Path, limit: usize) -> Result<Option<Vec<u8>>, CoreError> {
    let Some((file, len)) = open_checked(path, limit)? else {
        return Ok(None);
    };
    read_up_to(file, len, limit + 1)
        .and_then(|out| {
            if out.len() > limit {
                Err(too_large(limit))
            } else {
                Ok(out)
            }
        })
        .map(Some)
}

/// [`read_checked`]와 같은 검사를 하고 앞 `head`바이트까지만 읽습니다(파일이 짧으면 그만큼).
pub(super) fn read_head(
    path: &Path,
    limit: usize,
    head: usize,
) -> Result<Option<Vec<u8>>, CoreError> {
    let Some((file, len)) = open_checked(path, limit)? else {
        return Ok(None);
    };
    read_up_to(file, len.min(head), head).map(Some)
}

/// 크기 상한 `limit`의 `TooLarge`.
fn too_large(limit: usize) -> CoreError {
    CoreError::TooLarge {
        limit: limit as u64,
    }
}

/// 링크를 따라가지 않고 열어 검사한 파일과 그 크기. 없으면 `None`. 검사와 오류는 [`read_checked`]와
/// 같습니다.
fn open_checked(path: &Path, limit: usize) -> Result<Option<(File, usize)>, CoreError> {
    let Some(before) = lstat(path)? else {
        return Ok(None);
    };
    check_regular(&before)?;
    let Some(file) = found(open_read(path))? else {
        return Ok(None);
    };
    let meta = file.metadata().map_err(io_err)?;
    check_regular(&meta)?;
    if file_id(&before) != file_id(&meta) {
        return Err(CoreError::UnsafePath);
    }
    match usize::try_from(meta.len()) {
        Ok(len) if len <= limit => Ok(Some((file, len))),
        _ => Err(too_large(limit)),
    }
}

/// `reserve`바이트를 미리 잡고 `file`에서 최대 `max`바이트를 읽습니다.
fn read_up_to(file: File, reserve: usize, max: usize) -> Result<Vec<u8>, CoreError> {
    let mut out = Vec::new();
    out.try_reserve_exact(reserve)
        .map_err(|_| CoreError::OutOfMemory)?;
    file.take(max as u64)
        .read_to_end(&mut out)
        .map_err(io_err)?;
    Ok(out)
}

/// `dir/name`을 원자적으로 바꿉니다: 무작위 이름의 임시 파일을 `create_new`
/// (`O_EXCL`/`CREATE_NEW`)로 만들어 쓰고 → fsync → `name`으로 이름 바꾸기 → 폴더 fsync.
///
/// 어느 단계에서 꺼져도 `dir/name`은 바꾸기 전 파일이거나 새 파일 전체입니다. 남은 임시 파일은
/// 다음 [`remove_temp_files`]가 지웁니다. 실패하면 만든 임시 파일을 지우려고 합니다.
///
/// # Security
///
/// - unix는 임시 파일을 `0o600`으로 만듭니다. Windows는 폴더의 소유자 전용 DACL을 이어받습니다.
/// - `create_new`는 같은 이름의 링크가 있어도 따라가지 않고 실패합니다. 이름 바꾸기는 대상이
///   링크면 링크 자체를 바꿉니다.
/// - macOS·iOS의 `File::sync_all`은 `fcntl(F_FULLFSYNC)`입니다(Rust 1.100.1 표준 라이브러리,
///   기계어로 확인). Windows는 이름 바꾸기를 `MoveFileExW(MOVEFILE_WRITE_THROUGH)`로 하고 폴더를
///   따로 fsync하지 않습니다.
pub(super) fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), CoreError> {
    let tmp = dir.join(format!("{name}{TEMP_MARK}{}", random_suffix()?));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(FILE_MODE);
    }
    let file = opts.open(&tmp).map_err(io_err)?;
    let result = fill_and_replace(file, &tmp, &dir.join(name), dir, bytes);
    if result.is_err() && !fault::crashed() {
        // 이름 바꾸기 전에 실패했으면 임시 파일이 남습니다. 지우지 못해도 다음 열기가 지웁니다.
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// [`write_atomic`]의 쓰기, fsync, 이름 바꾸기, 폴더 fsync. 두 번에 나눠 쓰는 것은 테스트가 반쯤
/// 쓴 임시 파일을 흉내 내는 자리입니다.
fn fill_and_replace(
    mut file: File,
    tmp: &Path,
    dst: &Path,
    dir: &Path,
    bytes: &[u8],
) -> Result<(), CoreError> {
    let (head, tail) = bytes.split_at(bytes.len() / 2);
    file.write_all(head).map_err(io_err)?;
    fault::point()?;
    file.write_all(tail).map_err(io_err)?;
    fault::point()?;
    file.sync_all().map_err(io_err)?;
    fault::point()?;
    drop(file);
    rename(tmp, dst)?;
    fault::point()?;
    sync_dir(dir)
}

/// `from`을 `to`로 이름 바꿉니다. `to`가 있으면 바꿉니다. Windows는 디스크에 쓰인 뒤 돌아옵니다.
pub(super) fn rename(from: &Path, to: &Path) -> Result<(), CoreError> {
    #[cfg(windows)]
    {
        super::windows::rename_write_through(from, to)
    }
    #[cfg(not(windows))]
    {
        fs::rename(from, to).map_err(io_err)
    }
}

/// 이름 바꾸기와 지우기가 디스크에 남도록 폴더를 fsync합니다. Windows는 하지 않습니다(폴더 핸들의
/// `FlushFileBuffers`는 쓰기 권한이 필요합니다). 이름 바꾸기는 `MOVEFILE_WRITE_THROUGH`가 디스크에
/// 쓰고, 지우기는 따로 쓰지 않으며 뒤의 write-through 이름 바꾸기가 NTFS의 메타데이터 기록 순서로
/// 함께 남기는 데 기댑니다(저널이 없는 FAT·exFAT는 보장하지 않음).
pub(super) fn sync_dir(dir: &Path) -> Result<(), CoreError> {
    #[cfg(windows)]
    {
        let _ = dir;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        File::open(dir).and_then(|d| d.sync_all()).map_err(io_err)
    }
}

/// `dir`의 파일 `names`를 지우고, 지운 것이 있으면 폴더를 한 번 fsync합니다. 지운 개수를
/// 돌려줍니다. 이미 없는 이름은 건너뜁니다.
pub(super) fn remove_all(
    dir: &Path,
    names: impl IntoIterator<Item = String>,
) -> Result<usize, CoreError> {
    let mut removed = 0;
    for name in names {
        if found(fs::remove_file(dir.join(name)))?.is_some() {
            removed += 1;
            fault::point()?;
        }
    }
    if removed > 0 {
        sync_dir(dir)?;
    }
    Ok(removed)
}

/// `dir`에서 이름을 `parse`가 받는 일반 파일의 목록(정렬). 링크와 폴더는 세지 않습니다. 폴더가
/// 없으면 비어 있습니다.
pub(super) fn list_files<T: Ord>(
    dir: &Path,
    parse: impl Fn(&str) -> Option<T>,
) -> Result<Vec<T>, CoreError> {
    let Some(entries) = found(fs::read_dir(dir))? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.map_err(io_err)?;
        let Some(item) = entry.file_name().to_str().and_then(&parse) else {
            continue;
        };
        if entry.file_type().map_err(io_err)?.is_file() {
            out.push(item);
        }
    }
    out.sort_unstable();
    Ok(out)
}

/// `dir`의 임시 파일([`is_temp_name`])을 지웁니다. 폴더가 없으면 아무것도 하지 않습니다.
///
/// 같은 볼트 폴더에 동시에 쓰는 다른 프로세스가 있으면 그 임시 파일도 지웁니다. 그쪽 저장은 이름
/// 바꾸기에서 실패하고 파일은 깨지지 않습니다. 한 볼트 폴더는 앱 하나가 씁니다.
pub(super) fn remove_temp_files(dir: &Path) -> Result<(), CoreError> {
    let names = list_files(dir, |n| is_temp_name(n).then(|| n.to_owned()))?;
    remove_all(dir, names).map(|_| ())
}

/// 사용자 전용 폴더를 하나 만듭니다(부모는 있어야 함). 이미 있으면 그대로 둡니다.
fn create_private_dir(path: &Path) -> Result<(), CoreError> {
    #[cfg(unix)]
    let created = {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(DIR_MODE).create(path)
    };
    #[cfg(not(unix))]
    let created = fs::create_dir(path);
    match created {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Ok(()),
        Err(e) => return Err(io_err(e)),
    }
    #[cfg(windows)]
    super::windows::restrict_to_owner(path)?;
    Ok(())
}

/// 폴더 권한을 사용자 전용으로 맞춥니다. `meta`는 `path`의 `lstat` 결과입니다.
///
/// - unix: 그룹·기타 권한 비트가 있으면 폴더를 열어 같은 폴더인지(`fstat`) 확인한 뒤 그 핸들로
///   `0o700`으로 고칩니다. 바꿀 수 없으면(다른 사용자 소유) `Io(PermissionDenied)`입니다.
/// - Windows: 현재 사용자 하나만 모든 권한을 갖고 하위 폴더·파일이 이어받는 보호된 DACL을
///   설정합니다.
pub(super) fn restrict_dir(path: &Path, meta: &Metadata) -> Result<(), CoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 == 0 {
            return Ok(());
        }
        let dir = File::open(path).map_err(io_err)?;
        let opened = dir.metadata().map_err(io_err)?;
        check_dir(&opened)?;
        if file_id(meta) != file_id(&opened) {
            return Err(CoreError::UnsafePath);
        }
        dir.set_permissions(fs::Permissions::from_mode(DIR_MODE))
            .map_err(io_err)
    }
    #[cfg(windows)]
    {
        let _ = meta;
        super::windows::restrict_to_owner(path)
    }
}

/// 테스트에서 저장 중간에 꺼지는 것을 흉내 냅니다. 저장 경로의 각 단계 뒤에 [`fault::point`]가
/// 있고, 정해진 번째 지점에서 `Io(Interrupted)`로 멈춥니다. 멈춘 뒤에는 임시 파일을 지우지 않아
/// 꺼진 것과 같은 파일 상태를 남깁니다. 이 스레드의 저장에만 적용합니다. 테스트 밖에서는
/// [`fault::point`]가 늘 `Ok`입니다.
pub(super) mod fault {
    use crate::CoreError;

    #[cfg(test)]
    use std::cell::Cell;

    #[cfg(test)]
    thread_local! {
        /// 멈출 지점 번호(0부터). `None`이면 멈추지 않습니다.
        static AT: Cell<Option<u32>> = const { Cell::new(None) };
        /// 지나온 지점 수.
        static SEEN: Cell<u32> = const { Cell::new(0) };
        /// 이번 `crash_at` 안에서 멈췄는지.
        static CRASHED: Cell<bool> = const { Cell::new(false) };
    }

    /// `f` 안에서 `at`번째(0부터) 지점에서 멈춥니다. 멈췄으면 `true`를 함께 돌려줍니다.
    #[cfg(test)]
    pub(in crate::storage) fn crash_at<R>(at: u32, f: impl FnOnce() -> R) -> (R, bool) {
        struct Restore;
        impl Drop for Restore {
            fn drop(&mut self) {
                AT.set(None);
                SEEN.set(0);
                CRASHED.set(false);
            }
        }
        AT.set(Some(at));
        SEEN.set(0);
        CRASHED.set(false);
        let _restore = Restore;
        let r = f();
        (r, CRASHED.get())
    }

    /// 저장 단계 하나를 지났습니다.
    #[cfg(test)]
    pub(in crate::storage) fn point() -> Result<(), CoreError> {
        let seen = SEEN.get();
        SEEN.set(seen + 1);
        if AT.get() == Some(seen) {
            CRASHED.set(true);
            return Err(CoreError::Io(std::io::ErrorKind::Interrupted));
        }
        Ok(())
    }

    /// 테스트 밖에서는 늘 `Ok`입니다.
    #[cfg(not(test))]
    #[inline]
    pub(in crate::storage) fn point() -> Result<(), CoreError> {
        Ok(())
    }

    /// 흉내 낸 중단이 있었는지. 있었으면 정리하지 않습니다.
    pub(in crate::storage) fn crashed() -> bool {
        #[cfg(test)]
        {
            CRASHED.get()
        }
        #[cfg(not(test))]
        {
            false
        }
    }
}
