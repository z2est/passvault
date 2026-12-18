//! 첨부 파일 고르기·내보내기와 저장 경고.
//!
//! - **고르기**: OS 파일 열기 대화상자(macOS `NSOpenPanel`)를 Rust가 열고, 고른 파일을 Rust가 읽습니다. 화면은 경로를
//!   보내지도 받지도 않고 파일 이름과 크기만 받습니다. 읽은 평문은 [`StagedFile`]에 두었다가 저장할 때 블롭으로
//!   봉인합니다. 20MiB(`MAX_BLOB_PLAINTEXT`)를 넘으면 읽기 전에 거부합니다.
//! - **내보내기**: OS 저장 대화상자(`NSSavePanel`)로 고른 곳에 블롭을 풀어 씁니다. 고른 폴더가 클라우드와
//!   동기화되는 폴더나 다운로드 폴더면([`classify`]) 쓰지 않고 화면에 묻습니다([`PendingExport`]).
//! - **Windows**: 대화상자는 나중에 만듭니다. 그때까지 고르기·내보내기는 `file_failed`입니다. 폴더 판별 규칙은
//!   컴파일되게만 둡니다.
//!
//! # Security
//!
//! - 첨부 평문은 `SecretBytes`에만 둡니다(크기를 먼저 정한 버퍼에 읽음, 재할당 없음). 내보낸 파일은 볼트 밖의 평문
//!   사본이고 PassVault가 지울 수 없습니다(화면이 알림).
//! - 파일 경로는 오류·로그·화면에 보내지 않습니다. 저장 경고에는 동기화 폴더 종류와 그 아래 폴더 이름만 보냅니다.
//! - 내보낸 파일은 같은 폴더의 임시 파일(`create_new`, unix `0o600`)에 쓰고 `sync_all` 뒤 이름을 바꿉니다.
//!   대상이 이미 있으면 저장 대화상자가 바꿀지 물은 뒤입니다.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use passvault_core::limits::MAX_BLOB_PLAINTEXT;
use passvault_core::{EntryId, SecretBytes};
use serde::Serialize;

use crate::commands::CommandError;

/// "파일 고르기"로 읽어 둔 첨부. `Debug`가 없고 버리면 평문이 지워집니다.
pub(crate) struct StagedFile {
    /// 고른 파일의 이름(경로의 마지막 부분, 공개 칸 `file_name`).
    pub(crate) name: String,
    /// 첨부 평문.
    pub(crate) bytes: SecretBytes,
}

/// 확인을 기다리는 내보내기(동기화 폴더·다운로드 폴더). `Debug`가 없습니다.
pub(crate) struct PendingExport {
    /// 내보낼 항목.
    pub(crate) id: EntryId,
    /// 고른 저장 경로.
    pub(crate) path: PathBuf,
}

/// 고른 파일(`vault_pick_file`의 결과). 이름과 크기(바이트 10진수 문자열)만 담습니다.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Picked {
    pub(crate) name: String,
    pub(crate) size: String,
}

/// 동기화 폴더 종류.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SyncFolder {
    /// iCloud Drive(`~/Library/Mobile Documents`, iCloud에 올리는 데스크탑·문서 폴더).
    Icloud,
    /// OneDrive.
    Onedrive,
    /// Dropbox.
    Dropbox,
    /// Google Drive.
    GoogleDrive,
    /// 그 밖의 클라우드 저장소(macOS `~/Library/CloudStorage`).
    Cloud,
    /// 다운로드 폴더.
    Downloads,
}

/// 내보내기 결과(`vault_export_file`, `vault_export_confirm`).
#[derive(Serialize)]
#[serde(
    tag = "result",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub(crate) enum ExportResult {
    /// 썼습니다.
    Saved,
    /// 저장 대화상자를 닫았습니다(쓰지 않음).
    Cancelled,
    /// 동기화 폴더·다운로드 폴더라 묻습니다. `location`은 그 폴더 아래의 폴더 이름들입니다(비어 있으면 그 폴더 자체).
    Confirm {
        folder: SyncFolder,
        file_name: String,
        location: Vec<String>,
    },
}

/// 파일 읽기·쓰기 오류를 화면 코드로 바꿉니다(경로·OS 문구는 버림).
fn file_error(_: io::Error) -> CommandError {
    CommandError::FileFailed
}

/// 사용자가 고른 파일을 읽기로 엽니다. 일반 파일이 아니면 `Ok(None)`입니다(첨부 고르기, 백업 복원).
///
/// unix는 `O_NONBLOCK`으로 엽니다. 고른 뒤 경로가 FIFO로 바뀌어도 여는 데서 멈추지 않고, 연 핸들(`fstat`)로 일반 파일인지
/// 봅니다(확인과 열기 사이 틈 없음). 일반 파일 읽기는 `O_NONBLOCK`과 상관없으므로 되돌리지
/// 않습니다(되돌리려면 `fcntl`이 필요하고 `unsafe` 허용 목록 밖).
pub(crate) fn open_regular(path: &Path) -> io::Result<Option<(fs::File, u64)>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    Ok(meta.is_file().then_some((file, meta.len())))
}

/// 경로의 마지막 부분(파일 이름). 없으면 빈 문자열입니다.
pub(crate) fn file_name_of(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// 고른 파일을 읽습니다. 일반 파일이 아니거나 읽지 못하면 `file_failed`, 20MiB를 넘으면(읽기 전에) `file_too_large`
/// 입니다. 크기를 먼저 정한 지우는 버퍼에 읽고, 읽는 사이 파일이 커졌으면 `file_failed`입니다.
pub(crate) fn read_staged(path: &Path) -> Result<StagedFile, CommandError> {
    let bytes = read_bounded(path, MAX_BLOB_PLAINTEXT)?;
    let name = Some(file_name_of(path))
        .filter(|name| !name.is_empty())
        .ok_or(CommandError::FileFailed)?;
    Ok(StagedFile { name, bytes })
}

/// 고른 파일을 `max`바이트까지 지우는 버퍼에 읽습니다(첨부, 메모장 가져오기의 텍스트 파일). 일반 파일이 아니거나
/// 읽지 못하면 `file_failed`, `max`를 넘으면(읽기 전에) `file_too_large`입니다. 읽는 사이 파일이 커졌으면 `file_failed`입니다.
pub(crate) fn read_bounded(path: &Path, max: usize) -> Result<SecretBytes, CommandError> {
    let (mut file, len) = open_regular(path)
        .map_err(file_error)?
        .ok_or(CommandError::FileFailed)?;
    let len = usize::try_from(len).map_err(|_| CommandError::FileTooLarge)?;
    if len > max {
        return Err(CommandError::FileTooLarge);
    }
    let mut bytes = SecretBytes::zeroed(len);
    bytes
        .expose_mut(|buf| file.read_exact(buf))
        .map_err(file_error)?;
    let mut more = [0u8; 1];
    if file.read(&mut more).map_err(file_error)? != 0 {
        return Err(CommandError::FileFailed);
    }
    Ok(bytes)
}

/// 쓰는 중인 내보내기 임시 파일(첨부 평문, 백업 묶음). 앱이 끝날 때(`RunEvent::Exit`, panic) 남은 것을 지웁니다.
/// 강제 종료(`kill -9`, 전원)는 막지 못합니다.
static UNFINISHED: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

/// 쓰는 중인 임시 파일을 지웁니다. 앱이 끝날 때 부릅니다. 쓰던 스레드는 이름을 바꾸지 못해 실패하고, 이미 연 핸들은
/// 지운 파일에 써서 남지 않습니다. 잠금을 쥔 채 panic한 스레드가 있으면(독) 그대로 씁니다. 다른 스레드가 쥐고 있으면
/// 기다리지 않고 건너뜁니다(panic 훅에서 멈추지 않게).
pub(crate) fn remove_unfinished_export() {
    remove_unfinished(None);
}

/// [`remove_unfinished_export`]. `only`가 있으면 그 폴더의 임시 파일만 지웁니다(테스트가 다른 테스트의 쓰기를 끊지 않게).
fn remove_unfinished(only: Option<&Path>) {
    let list = match UNFINISHED.try_lock() {
        Ok(list) => list,
        Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return,
    };
    for path in list
        .iter()
        .filter(|path| only.is_none_or(|dir| path.parent() == Some(dir)))
    {
        let _ = fs::remove_file(path);
    }
}

/// [`UNFINISHED`]에 넣거나 뺍니다.
fn track(path: &Path, writing: bool) {
    let mut list = UNFINISHED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if writing {
        list.push(path.to_path_buf());
    } else {
        list.retain(|p| p != path);
    }
}

/// 같은 폴더의 임시 파일 이름 꼴.
#[derive(Debug, Clone, Copy)]
pub(crate) enum TempName {
    /// 첨부 내보내기: `.<이름>.passvault-<16 hex>`(숨은 파일).
    Hidden,
    /// 백업 묶음: `<이름>.tmp-<16 hex>`.
    Suffix,
}

/// `path`와 같은 폴더의 임시 파일(`create_new`, unix `0o600`)에 `f`로 쓰고 `sync_all` 뒤 이름을 바꾸고, unix는 폴더를
/// fsync합니다. 실패하면 임시 파일을 지우고 `f`의 오류나 `file_failed`입니다. 대상이 이미 있으면 저장 대화상자가 바꿀지
/// 물은 뒤입니다.
pub(crate) fn write_via_temp<T>(
    path: &Path,
    style: TempName,
    f: impl FnOnce(&mut io::BufWriter<&fs::File>) -> Result<T, CommandError>,
) -> Result<T, CommandError> {
    let dir = path.parent().ok_or(CommandError::FileFailed)?;
    let name = path.file_name().ok_or(CommandError::FileFailed)?;
    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix).map_err(|_| CommandError::FileFailed)?;
    let hex: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
    let mut temp_name = std::ffi::OsString::new();
    match style {
        TempName::Hidden => {
            temp_name.push(".");
            temp_name.push(name);
            temp_name.push(format!(".passvault-{hex}"));
        }
        TempName::Suffix => {
            temp_name.push(name);
            temp_name.push(format!(".tmp-{hex}"));
        }
    }
    let temp = dir.join(temp_name);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(&temp).map_err(file_error)?;
    track(&temp, true);
    let result = (|| {
        let mut out = io::BufWriter::new(&file);
        let value = f(&mut out)?;
        out.flush().map_err(file_error)?;
        drop(out);
        file.sync_all().map_err(file_error)?;
        fs::rename(&temp, path).map_err(file_error)?;
        // 이름 바꾸기를 디스크에 남깁니다(unix). 실패해도 파일은 이미 그 이름입니다.
        #[cfg(unix)]
        if let Ok(parent) = fs::File::open(dir) {
            let _ = parent.sync_all();
        }
        Ok(value)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    track(&temp, false);
    result
}

/// 첨부 평문을 `path`에 씁니다([`write_via_temp`]).
pub(crate) fn write_export(path: &Path, plain: &SecretBytes) -> Result<(), CommandError> {
    write_via_temp(path, TempName::Hidden, |out| {
        plain
            .expose(|bytes| out.write_all(bytes))
            .map_err(file_error)
    })
}

/// 동기화 폴더·다운로드 폴더 하나(판별의 기준).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Root {
    pub(crate) path: PathBuf,
    pub(crate) folder: SyncFolder,
}

/// 고른 폴더 `dir`(정규화한 절대 경로)이 동기화 폴더·다운로드 폴더 안이면 그 종류와, 그 폴더 아래 `dir`까지의 폴더
/// 이름들을 돌려줍니다. 여러 기준에 들면 가장 깊은 기준입니다(`iCloud Drive` 안의 `Downloads`는 iCloud).
/// `ubiquitous`는 OS가 `dir`을 iCloud에 올리는 폴더로 본다는 뜻이고(데스크탑·문서 폴더를 iCloud에 올리는 설정),
/// 이때 다른 기준에 들지 않으면 `home` 아래 경로로 iCloud입니다.
pub(crate) fn classify(
    dir: &Path,
    home: &Path,
    roots: &[Root],
    ubiquitous: bool,
) -> Option<(SyncFolder, Vec<String>)> {
    let found = roots
        .iter()
        .filter(|root| dir.starts_with(&root.path))
        .max_by_key(|root| root.path.components().count())
        .map(|root| (root.folder, root.path.as_path()));
    let (folder, base) = match found {
        Some(found) => found,
        None if ubiquitous && dir.starts_with(home) => (SyncFolder::Icloud, home),
        None => return None,
    };
    let location = dir
        .strip_prefix(base)
        .ok()?
        .components()
        .map(|part| part.as_os_str().to_string_lossy().into_owned())
        .collect();
    Some((folder, location))
}

/// 홈 폴더 바로 아래 이름으로 아는 동기화 폴더(macOS·Windows의 데스크톱 앱이 만드는 기본 이름).
fn home_folder(name: &str) -> Option<SyncFolder> {
    if name == "Downloads" {
        Some(SyncFolder::Downloads)
    } else if name.starts_with("OneDrive") {
        Some(SyncFolder::Onedrive)
    } else if name.starts_with("Dropbox") {
        Some(SyncFolder::Dropbox)
    } else if name == "Google Drive" || name.starts_with("GoogleDrive") {
        Some(SyncFolder::GoogleDrive)
    } else if name == "iCloudDrive" {
        Some(SyncFolder::Icloud)
    } else {
        None
    }
}

/// macOS `~/Library/CloudStorage` 아래 공급자 폴더 이름(`OneDrive-개인`, `Dropbox`, `GoogleDrive-…`)의 종류.
fn cloud_storage_folder(name: &str) -> SyncFolder {
    match home_folder(name) {
        Some(SyncFolder::Downloads) | None => SyncFolder::Cloud,
        Some(folder) => folder,
    }
}

/// 이 기기의 판별 기준들입니다. 홈 바로 아래 폴더와 `~/Library/CloudStorage` 아래 폴더는
/// 그때그때 목록을 읽습니다. 읽지 못하는 폴더는 건너뜁니다.
pub(crate) fn roots(home: &Path) -> Vec<Root> {
    let mut roots = Vec::new();
    let mut listed = |dir: &Path, kind: &dyn Fn(&str) -> Option<SyncFolder>| {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            if let Some(folder) = kind(&name.to_string_lossy()) {
                roots.push(Root {
                    path: entry.path(),
                    folder,
                });
            }
        }
    };
    listed(home, &home_folder);
    if cfg!(target_os = "macos") {
        let library = home.join("Library");
        listed(&library.join("CloudStorage"), &|name| {
            Some(cloud_storage_folder(name))
        });
        let mobile = library.join("Mobile Documents");
        roots.push(Root {
            path: mobile.join("com~apple~CloudDocs"),
            folder: SyncFolder::Icloud,
        });
        roots.push(Root {
            path: mobile,
            folder: SyncFolder::Icloud,
        });
    }
    if cfg!(windows) {
        for var in ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"] {
            if let Some(path) = std::env::var_os(var).filter(|p| !p.is_empty()) {
                roots.push(Root {
                    path: PathBuf::from(path),
                    folder: SyncFolder::Onedrive,
                });
            }
        }
    }
    roots
}

/// 저장할 경로의 폴더를 판별합니다. 폴더를 정규화(링크를 따라감)한 뒤 [`classify`]입니다. 폴더를 정규화하지 못하면
/// 묻는 쪽(다운로드 폴더와 같은 경고는 아님)이 안전하지만 종류를 알 수 없으므로 `Cloud`로 묻습니다.
pub(crate) fn check_target(path: &Path) -> Option<(SyncFolder, Vec<String>)> {
    let dir = path.parent().and_then(|dir| fs::canonicalize(dir).ok());
    let (Some(home), Some(dir)) = (home_dir(), dir) else {
        return Some((SyncFolder::Cloud, Vec::new()));
    };
    let home = fs::canonicalize(&home).unwrap_or(home);
    let mut roots = roots(&home);
    for root in &mut roots {
        if let Ok(path) = fs::canonicalize(&root.path) {
            root.path = path;
        }
    }
    let (folder, location) = classify(&dir, &home, &roots, os::is_ubiquitous(&dir))?;
    Some((folder, os::display_names(&dir, location)))
}

/// 사용자의 홈 폴더.
fn home_dir() -> Option<PathBuf> {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(var)
        .filter(|home| !home.is_empty())
        .map(PathBuf::from)
}

/// OS 파일 대화상자와 폴더 정보.
#[cfg(target_os = "macos")]
mod os {
    use std::path::{Path, PathBuf};
    use std::sync::mpsc;

    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSModalResponseOK, NSOpenPanel, NSSavePanel, NSWorkspace};
    use objc2_foundation::{NSFileManager, NSString, NSURL};
    use tauri::{AppHandle, Runtime};

    use crate::commands::CommandError;

    /// main 스레드에서 `f`를 부르고 결과를 기다립니다. 대화상자(`runModal`)는 main 스레드에서만 열 수 있습니다. 이
    /// 함수는 main 스레드가 아닌 블로킹 스레드에서 부릅니다.
    fn on_main<R: Runtime, T: Send + 'static>(
        app: &AppHandle<R>,
        f: impl FnOnce(MainThreadMarker) -> T + Send + 'static,
    ) -> Result<T, CommandError> {
        let (tx, rx) = mpsc::channel();
        app.run_on_main_thread(move || {
            if let Some(mtm) = MainThreadMarker::new() {
                let _ = tx.send(f(mtm));
            }
        })
        .map_err(|_| CommandError::FileFailed)?;
        rx.recv().map_err(|_| CommandError::FileFailed)
    }

    fn path_of(url: &NSURL) -> Option<PathBuf> {
        url.path().map(|path| PathBuf::from(path.to_string()))
    }

    /// 파일 하나를 고르는 대화상자. 닫으면 `None`입니다.
    pub(crate) fn pick<R: Runtime>(app: &AppHandle<R>) -> Result<Option<PathBuf>, CommandError> {
        on_main(app, |mtm| {
            let panel = NSOpenPanel::openPanel(mtm);
            panel.setCanChooseFiles(true);
            panel.setCanChooseDirectories(false);
            panel.setAllowsMultipleSelection(false);
            panel.setTreatsFilePackagesAsDirectories(false);
            if panel.runModal() != NSModalResponseOK {
                return None;
            }
            panel.URLs().firstObject().and_then(|url| path_of(&url))
        })
    }

    /// 저장할 곳을 고르는 대화상자. 이름 칸에 `name`을 넣어 둡니다. 닫으면 `None`입니다. 같은 이름이 있으면 대화상자가
    /// 바꿀지 묻습니다.
    pub(crate) fn save<R: Runtime>(
        app: &AppHandle<R>,
        name: String,
    ) -> Result<Option<PathBuf>, CommandError> {
        on_main(app, move |mtm| {
            let panel = NSSavePanel::savePanel(mtm);
            panel.setCanCreateDirectories(true);
            panel.setShowsTagField(false);
            panel.setNameFieldStringValue(&NSString::from_str(&name));
            if panel.runModal() != NSModalResponseOK {
                return None;
            }
            panel.URL().and_then(|url| path_of(&url))
        })
    }

    /// Finder에서 `path`(내보낸 백업)를 골라 보여 줍니다("폴더에서 보기"). Finder가 거부하면 `file_failed`입니다.
    pub(crate) fn reveal<R: Runtime>(app: &AppHandle<R>, path: &Path) -> Result<(), CommandError> {
        let text = path.to_str().ok_or(CommandError::FileFailed)?.to_owned();
        let shown = on_main(app, move |_| {
            NSWorkspace::sharedWorkspace().selectFile_inFileViewerRootedAtPath(
                Some(&NSString::from_str(&text)),
                &NSString::from_str(""),
            )
        })?;
        shown.then_some(()).ok_or(CommandError::FileFailed)
    }

    /// 폴더 하나를 Finder가 보이는 이름(사용자 언어, 볼륨 이름)으로 바꿉니다. 내보낸 백업의 "저장한 곳"입니다.
    pub(crate) fn folder_name(dir: &Path) -> String {
        match dir.to_str() {
            Some(text) => NSFileManager::defaultManager()
                .displayNameAtPath(&NSString::from_str(text))
                .to_string(),
            None => dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
        }
    }

    /// OS가 이 폴더를 iCloud에 올리는 항목으로 보는지(`NSFileManager isUbiquitousItemAtURL:`). 데스크탑·문서 폴더를
    /// iCloud에 올리는 설정을 켜면 `~/Documents`가 그렇습니다.
    pub(super) fn is_ubiquitous(dir: &Path) -> bool {
        let Some(text) = dir.to_str() else {
            return false;
        };
        let url = NSURL::fileURLWithPath(&NSString::from_str(text));
        NSFileManager::defaultManager().isUbiquitousItemAtURL(&url)
    }

    /// 폴더 이름들을 Finder가 보이는 이름(사용자 언어, `Documents` → "문서")으로 바꿉니다.
    pub(super) fn display_names(dir: &Path, location: Vec<String>) -> Vec<String> {
        let manager = NSFileManager::defaultManager();
        // 위치의 마지막 이름이 dir 자신이고, 앞의 이름은 dir의 조상입니다.
        let mut full: Vec<&Path> = dir.ancestors().take(location.len()).collect();
        full.reverse();
        full.iter()
            .zip(location)
            .map(|(full, name)| match full.to_str() {
                Some(text) => manager
                    .displayNameAtPath(&NSString::from_str(text))
                    .to_string(),
                None => name,
            })
            .collect()
    }
}

/// macOS 밖: 대화상자는 아직 만들지 않았습니다.
#[cfg(not(target_os = "macos"))]
mod os {
    use std::path::{Path, PathBuf};

    use tauri::{AppHandle, Runtime};

    use crate::commands::CommandError;

    pub(crate) fn pick<R: Runtime>(_: &AppHandle<R>) -> Result<Option<PathBuf>, CommandError> {
        Err(CommandError::FileFailed)
    }

    pub(crate) fn save<R: Runtime>(
        _: &AppHandle<R>,
        _: String,
    ) -> Result<Option<PathBuf>, CommandError> {
        Err(CommandError::FileFailed)
    }

    pub(crate) fn reveal<R: Runtime>(_: &AppHandle<R>, _: &Path) -> Result<(), CommandError> {
        Err(CommandError::FileFailed)
    }

    pub(crate) fn folder_name(dir: &Path) -> String {
        dir.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    pub(super) fn is_ubiquitous(_: &Path) -> bool {
        false
    }

    pub(super) fn display_names(_: &Path, location: Vec<String>) -> Vec<String> {
        location
    }
}

pub(crate) use os::{folder_name, pick, reveal, save};

#[cfg(test)]
mod tests {
    use std::fs::File;

    use super::*;

    fn root(path: &str, folder: SyncFolder) -> Root {
        Root {
            path: PathBuf::from(path),
            folder,
        }
    }

    #[test]
    fn classifies_sync_and_download_folders() {
        let home = Path::new("/Users/dev");
        let roots = [
            root("/Users/dev/Downloads", SyncFolder::Downloads),
            root("/Users/dev/Dropbox", SyncFolder::Dropbox),
            root(
                "/Users/dev/Library/CloudStorage/OneDrive-Personal",
                SyncFolder::Onedrive,
            ),
            root(
                "/Users/dev/Library/Mobile Documents/com~apple~CloudDocs",
                SyncFolder::Icloud,
            ),
            root("/Users/dev/Library/Mobile Documents", SyncFolder::Icloud),
        ];
        type Case<'a> = (&'a str, bool, Option<(SyncFolder, &'a [&'a str])>);
        let cases: [Case<'_>; 7] = [
            (
                "/Users/dev/Downloads",
                false,
                Some((SyncFolder::Downloads, &[])),
            ),
            (
                "/Users/dev/Downloads/keys",
                false,
                Some((SyncFolder::Downloads, &["keys"])),
            ),
            (
                "/Users/dev/Library/CloudStorage/OneDrive-Personal/work",
                false,
                Some((SyncFolder::Onedrive, &["work"])),
            ),
            (
                "/Users/dev/Library/Mobile Documents/com~apple~CloudDocs/a/b",
                false,
                Some((SyncFolder::Icloud, &["a", "b"])),
            ),
            // 문서 폴더를 iCloud에 올리는 설정: OS가 알려 준 값으로 iCloud, 홈 아래 경로.
            (
                "/Users/dev/Documents",
                true,
                Some((SyncFolder::Icloud, &["Documents"])),
            ),
            ("/Users/dev/Documents", false, None),
            ("/Users/dev/Downloadsx", false, None),
        ];
        for (dir, ubiquitous, expected) in cases {
            let got = classify(Path::new(dir), home, &roots, ubiquitous);
            let expected = expected.map(|(folder, location)| {
                (folder, location.iter().map(|s| (*s).to_owned()).collect())
            });
            assert_eq!(got, expected, "{dir}");
        }
    }

    #[test]
    fn home_and_cloud_storage_names() {
        assert_eq!(
            home_folder("OneDrive - Example"),
            Some(SyncFolder::Onedrive)
        );
        assert_eq!(home_folder("Dropbox (Personal)"), Some(SyncFolder::Dropbox));
        assert_eq!(home_folder("Google Drive"), Some(SyncFolder::GoogleDrive));
        assert_eq!(home_folder("Documents"), None);
        assert_eq!(
            cloud_storage_folder("GoogleDrive-dev@example.com"),
            SyncFolder::GoogleDrive
        );
        assert_eq!(cloud_storage_folder("Box-Box"), SyncFolder::Cloud);
        assert_eq!(cloud_storage_folder("Downloads"), SyncFolder::Cloud);
    }

    #[test]
    fn reads_and_writes_files_in_temp_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("example.txt");
        fs::write(&source, b"test-attachment-0001").unwrap();
        let staged = read_staged(&source).unwrap();
        assert_eq!(staged.name, "example.txt");
        staged
            .bytes
            .expose(|b| assert_eq!(b, b"test-attachment-0001"));
        // 폴더는 일반 파일이 아닙니다.
        assert_eq!(
            read_staged(tmp.path()).err(),
            Some(CommandError::FileFailed)
        );
        let target = tmp.path().join("out.txt");
        fs::write(&target, b"old").unwrap();
        write_export(&target, &staged.bytes).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"test-attachment-0001");
        // 임시 파일이 남지 않습니다.
        let names: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    /// 20MiB를 넘는 첨부는 읽기 전에 거부합니다(완료 기준).
    #[test]
    fn rejects_files_over_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let big = tmp.path().join("big.bin");
        let file = File::create(&big).unwrap();
        file.set_len(MAX_BLOB_PLAINTEXT as u64 + 1).unwrap();
        assert_eq!(read_staged(&big).err(), Some(CommandError::FileTooLarge));
        file.set_len(MAX_BLOB_PLAINTEXT as u64).unwrap();
        assert_eq!(read_staged(&big).unwrap().bytes.len(), MAX_BLOB_PLAINTEXT);
    }

    /// 쓰는 중에 앱이 끝나면(`RunEvent::Exit`) 평문 임시 파일을 지우고, 쓰던 쪽은 이름을 바꾸지 못해 실패합니다.
    #[test]
    fn exit_removes_unfinished_export() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("out.txt");
        let result = write_via_temp(&target, TempName::Hidden, |out| {
            out.write_all(b"test-secret-0001").map_err(file_error)?;
            out.flush().map_err(file_error)?;
            assert_eq!(
                fs::read_dir(tmp.path()).unwrap().count(),
                1,
                "쓰는 중인 임시 파일"
            );
            remove_unfinished(Some(tmp.path()));
            Ok(())
        });
        assert_eq!(result, Err(CommandError::FileFailed));
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);
        assert!(
            !UNFINISHED
                .lock()
                .unwrap()
                .iter()
                .any(|path| path.parent() == Some(tmp.path()))
        );
    }
}
