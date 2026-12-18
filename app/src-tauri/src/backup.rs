//! 백업 내보내기·통째 복원·가져오기.
//!
//! 묶음의 틀(이름 규칙, 순서, 상한)은 core `BackupWriter`·`BackupReader`가 맡고, 여기서는 볼트 파일과 블롭을 열어 보고
//! (`VaultFile::parse`, `open_blob`), 사용자 확인을 거쳐 `VaultDir`로만 씁니다. 판단은 모두 여기서 하고 Tauri에 기대지
//! 않아 테스트가 임시 폴더로 돌립니다(명령은 `commands/backup.rs`).
//!
//! - **내보내기**([`export`]): 디스크의 `vault.passvault`를 한 번 읽어 앱이 기대한 파일인지 보고(`VaultStamp`), 그
//!   바이트를 다시 연 본문의 파일 참조로 블롭 집합을 만듭니다(앱 메모리의 본문을 쓰지 않음). 블롭은 열어 본 것만
//!   넣고, 열지 못한 첨부는 결과에 알립니다. 고른 곳의 임시 파일에 쓰고 `sync_all` 뒤 이름을 바꿉니다.
//! - **복원**([`PendingRestore`]): 파일을 고른 뒤 틀과 볼트 파일을 먼저 보고([`Source::open`]), 무거운 KDF 확인 →
//!   비밀번호·복구 키 → 블롭 확인([`PendingRestore::verify`]) → 사용자 확인 → 쓰기 순서입니다. 쓰기는 같은 핸들을 되감아
//!   묶음을 끝까지 다시 읽고(두 번째 읽기), 검증과 다르면 볼트 파일을 쓰기 전에 멈춥니다(`backup_changed`).
//!   - 볼트가 없는 폴더(시작 화면): 통째 복원([`finish_whole`]). 블롭 → `device.json`(새 설치 ID) → `vault.passvault`.
//!   - 볼트가 열려 있음(설정): 같은 볼트·같은 키 세대 백업은 "합치기"와 "골라서 가져오기" 중 고릅니다
//!     ([`PendingRestore::choose`]). 합치기([`finish_import`])는 병합 전 스냅샷 → 없는 블롭 → 저장입니다. 다른 볼트·옛
//!     키 세대는 백업의 비밀번호·복구 키로 연 뒤, 기준선 이전 사본은 합쳐 본 뒤 골라서 가져오기로 갑니다. 설치 ID 복제·옛
//!     키 충돌·상한 초과와 합쳐도 같음은 오류(`backup_cannot_merge`, `backup_nothing_new`)이고 진행 중인 복원을 남겨
//!     Notice의 "골라서 가져오기"([`PendingRestore::pick_instead`])로 이어 갑니다.
//!   - 골라서 가져오기([`finish_pick`]): 고른 항목만 새 도트로 쓰고, 그 첨부는 백업의 키로 열어 지금 키로 새 블롭
//!     ID에 다시 봉인합니다(`crate::pick`). 병합 전 스냅샷 → 두 번째 읽기 중 블롭 → 저장 순서는 합치기와 같습니다.
//! - **남긴 사본**([`Source::open_copy`], [`PendingRestore::begin_copy`]): 볼트 폴더에 다른 이름으로 남긴 볼트 파일(앱 밖
//!   변경으로 거부한 파일)에서도 골라서 가져옵니다. 묶음이 아니므로 첨부는 볼트 폴더의 `blobs/`에서 읽고, 사본의 키로
//!   열리지 않으면 지금 키(옛 키 세대 사본의 첨부는 키 교체 때 지금 키로 다시 봉인됨)로 열어 봅니다.
//!
//! # Security
//!
//! - 비밀번호와 복구 키는 비밀 타입에만 두고, 연 백업의 키(`Unlocked`)는 복원 상태에 두었다가 잠그거나 끝나면 버립니다.
//! - 블롭 평문은 열어 보는 동안 `SecretBytes`에만 있고 바로 지웁니다. 쓰는 것은 봉인된 바이트뿐입니다.
//! - 파일 경로는 화면에 보내지 않습니다. 화면에는 파일 이름, 폴더 표시 이름, 개수만 갑니다.
//! - 오류에는 고정 코드만 담습니다(파일 내용 일부, 경로, 항목 제목 없음).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::Path;

use passvault_core::limits::{BLOB_HEADER_LEN, Limit, MAX_VAULT_FILE};
use passvault_core::{
    BackupEntry, BackupReader, BackupWriter, BlobFile, BlobId, CoreError, EntryId, FieldValue,
    InstallId, KdfCost, KdfGate, LegacyKeys, RecoveryPhrase, SecretBytes, SecretString, Settings,
    Unlocked, VaultDir, VaultFile, VaultKeys, VaultStamp, backup_size,
};
use passvault_crdt::{CrdtError, VaultBody, paths};
use serde::Serialize;

use crate::APP_VERSION;
use crate::attachment::{TempName, file_name_of, open_regular};
use crate::commands::CommandError;
use crate::edit::Writer;
use crate::keychain::KdfStore;
use crate::pick::{self, PickRow};
use crate::save::save_error;
use crate::setup;
use crate::state::{EditSlot, Slot};
use crate::unlock::{self, OpenVault, parse_file};
use crate::vault_view;

/// 백업 묶음 확장자.
pub(crate) const BACKUP_EXT: &str = "passvault-backup";

/// 진행 알림을 받는 쪽: `(확인한 첨부 수, 전체 첨부 수)`.
pub(crate) type Progress<'a> = &'a dyn Fn(u32, u32);

/// 화면에 보이는 첨부 하나: 파일 이름과 그 파일이 든 항목의 제목.
/// 정렬은 제목, 그다음 파일 이름 순입니다(목록의 순서).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BackupAttachment {
    pub(crate) title: String,
    pub(crate) file_name: String,
}

impl BackupAttachment {
    pub(crate) fn of(body: &VaultBody, id: &EntryId) -> Self {
        Self {
            file_name: vault_view::file_name(body, id),
            title: vault_view::title(body, id),
        }
    }
}

// ---- 파일 참조 모으기 ------------------------------------------------------------------------------

/// 본문의 파일 참조. 모든 파일 칸(현재 값과 충돌 값)을 열어 만듭니다.
struct Refs {
    /// 블롭 ID → 참조 `size`. 같은 ID가 다른 `size`로 참조되면 여기 없고 `conflicted`에 있습니다.
    sizes: BTreeMap<BlobId, u64>,
    /// 다른 `size`로 두 번 참조된 블롭. 실패로 둡니다.
    conflicted: BTreeSet<BlobId>,
    /// 블롭 ID → 그 블롭을 처음 참조한 항목의 첨부(화면 표시).
    owners: BTreeMap<BlobId, BackupAttachment>,
    /// 열지 못한(`SealAuth`) 파일 칸의 첨부. 참조로 세지 않습니다.
    unopened: Vec<BackupAttachment>,
}

impl Refs {
    fn collect(keys: &VaultKeys, body: &VaultBody) -> Self {
        let mut refs = Self {
            sizes: BTreeMap::new(),
            conflicted: BTreeSet::new(),
            owners: BTreeMap::new(),
            unopened: Vec::new(),
        };
        let path = paths::file();
        for (id, entry) in body.entries() {
            let Some(register) = entry.field(&path) else {
                continue;
            };
            for (dot, value) in register.values() {
                match crate::edit::open_value(keys, *id, &path, *dot, value) {
                    Ok(FieldValue::File { blob_id, size }) => {
                        refs.owners
                            .entry(blob_id)
                            .or_insert_with(|| BackupAttachment::of(body, id));
                        if refs.conflicted.contains(&blob_id) {
                            continue;
                        }
                        match refs.sizes.get(&blob_id) {
                            Some(known) if *known != size => {
                                refs.sizes.remove(&blob_id);
                                refs.conflicted.insert(blob_id);
                            }
                            _ => {
                                refs.sizes.insert(blob_id, size);
                            }
                        }
                    }
                    _ => refs.unopened.push(BackupAttachment::of(body, id)),
                }
            }
        }
        refs
    }

    /// 참조하는 블롭 수(크기가 충돌한 것 포함). 진행 알림의 전체 수입니다.
    fn total(&self) -> u32 {
        u32::try_from(self.sizes.len() + self.conflicted.len()).unwrap_or(u32::MAX)
    }

    fn owner(&self, id: &BlobId) -> BackupAttachment {
        self.owners.get(id).cloned().unwrap_or(BackupAttachment {
            file_name: String::new(),
            title: String::new(),
        })
    }
}

/// 블롭을 `unlocked`의 키(머리의 키 세대가 옛 것이면 그 본문의 `legacy_keys`)와 참조 `size`로 열어 봅니다. 평문은 바로
/// 지웁니다.
fn blob_opens(
    unlocked: &Unlocked,
    legacy: &LegacyKeys,
    id: &BlobId,
    size: u64,
    file: &BlobFile,
) -> Result<(), CoreError> {
    open_blob_with(unlocked, legacy, id, size, file).map(drop)
}

fn open_blob_with(
    unlocked: &Unlocked,
    legacy: &LegacyKeys,
    id: &BlobId,
    size: u64,
    file: &BlobFile,
) -> Result<SecretBytes, CoreError> {
    if file.key_ref() == unlocked.keys.key_ref() {
        unlocked.keys.open_blob(id, size, file)
    } else {
        legacy
            .open(&unlocked.keys, file.key_ref())?
            .open_blob(id, size, file)
    }
}

/// 사본의 키와 그 옛 키로 열고, 열리지 않으면 `fallback`(남긴 사본에서 가져올 때의 지금 볼트 키와 옛 키)으로 엽니다.
type Keys<'a> = (&'a Unlocked, &'a LegacyKeys);

fn open_blob_any(
    keys: Keys<'_>,
    fallback: Option<Keys<'_>>,
    id: &BlobId,
    size: u64,
    file: &BlobFile,
) -> Result<SecretBytes, CoreError> {
    open_blob_with(keys.0, keys.1, id, size, file).or_else(|error| match fallback {
        Some((unlocked, legacy)) => open_blob_with(unlocked, legacy, id, size, file),
        None => Err(error),
    })
}

// ---- 내보내기 ---------------------------------------------------------------------------------------------------

/// 내보내기 결과(`backup_export`, `backup_export_confirm`).
#[derive(Serialize)]
#[serde(
    tag = "result",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub(crate) enum ExportResult {
    /// 썼습니다.
    Saved {
        file_name: String,
        /// 묶음에 넣은 볼트의 항목 수.
        entries: usize,
        /// 묶음 크기(바이트 10진수).
        size: String,
        /// 저장한 폴더의 표시 이름("USB 드라이브", "문서").
        location: String,
        /// 열 수 없어 넣지 못한 첨부.
        skipped: Vec<BackupAttachment>,
    },
    /// 저장 대화상자를 닫았습니다.
    Cancelled,
    /// 동기화 폴더·다운로드 폴더라 묻습니다(`desktop-save-warning`).
    Confirm {
        folder: crate::attachment::SyncFolder,
        file_name: String,
        location: Vec<String>,
    },
}

/// 내보낸 묶음의 요약.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Exported {
    pub(crate) entries: usize,
    pub(crate) size: u64,
    pub(crate) skipped: Vec<BackupAttachment>,
}

/// 내보낸 파일의 기본 이름 `passvault-2026-12-14.passvault-backup`. 날짜는 UTC입니다
/// (시간대 계산에는 OS 호출이 필요함).
pub(crate) fn default_name(now: u64) -> String {
    let (y, m, d) = civil_from_days(now / 86_400);
    format!("passvault-{y:04}-{m:02}-{d:02}.{BACKUP_EXT}")
}

/// 1970-01-01부터의 날 수를 그레고리력 (연, 월, 일)로 바꿉니다(Howard Hinnant의 `civil_from_days`).
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    (y, m, d)
}

/// 고른 저장 경로의 폴더가 볼트 폴더나 그 안이면 `backup_in_vault_folder`입니다. 폴더를
/// 정규화(링크를 따라감)해 볼트 폴더 경로 아래인지 보고, unix는 장치·아이노드로 볼트 폴더·`blobs/`·`snapshots/`와 같은
/// 폴더인지도 봅니다. 폴더를 정규화하지 못하면 쓰지 못하므로 `file_failed`입니다.
pub(crate) fn check_not_vault_folder(dir: &VaultDir, path: &Path) -> Result<(), CommandError> {
    let parent = path
        .parent()
        .and_then(|p| fs::canonicalize(p).ok())
        .ok_or(CommandError::FileFailed)?;
    let root = fs::canonicalize(dir.path()).unwrap_or_else(|_| dir.path().to_path_buf());
    if parent.starts_with(&root) {
        return Err(CommandError::BackupInVaultFolder);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let id = |p: &Path| fs::metadata(p).ok().map(|m| (m.dev(), m.ino()));
        let chosen = id(&parent);
        for sub in ["", "blobs", "snapshots"] {
            if chosen.is_some() && chosen == id(&root.join(sub)) {
                return Err(CommandError::BackupInVaultFolder);
            }
        }
    }
    Ok(())
}

/// 내보내기 전에 디스크를 열린 볼트에 맞춥니다. 쓰기 명령은 바로 저장하므로 저장하지 않은
/// 변경은 따로 없습니다. 다만 `vault.bak`으로 열어 디스크에 볼트 파일이 없거나 깨졌으면 먼저 저장하고, 지난 저장이
/// 실패했으면 디스크를 따라잡습니다(`save::catch_up`).
///
/// # Errors
///
/// 저장·따라잡기의 오류(`save::save`, `save::catch_up`)입니다.
pub(crate) fn save_before_export(
    dir: &VaultDir,
    open: &mut OpenVault,
    slot: &mut EditSlot,
) -> Result<(), CommandError> {
    if open.expected.is_none() || open.set_aside.is_some() {
        crate::commands::edit::ready(dir, open, slot)?;
        let body = open.body.clone();
        crate::save::save(dir, open, body).inspect_err(|_| slot.unsure = true)?;
    } else if slot.unsure {
        crate::save::catch_up(dir, open)?;
        slot.unsure = false;
    }
    Ok(())
}

/// 열린 볼트를 `path`에 내보냅니다. `now`는 머리의 `created_at`(유닉스 초)입니다.
///
/// # Errors
///
/// 디스크 파일이 기대한 파일이 아니면 `vault_changed`, 상한을 넘으면 `backup_too_large`(쓰지 않음), 고른 곳에 쓰지
/// 못하면 `file_failed`(임시 파일을 지움), 디스크 본문을 열지 못하면 `vault_unreadable`입니다.
pub(crate) fn export(
    dir: &VaultDir,
    open: &OpenVault,
    path: &Path,
    now: u64,
    progress: Progress<'_>,
) -> Result<Exported, CommandError> {
    // 2: 디스크 파일을 한 번 읽고 앱이 기대한 파일인지 봅니다.
    let bytes = dir
        .read_vault()
        .map_err(save_error)?
        .ok_or(CommandError::VaultChanged)?;
    if open.expected != Some(VaultStamp::of(&bytes)) {
        return Err(CommandError::VaultChanged);
    }
    // 3: 그 바이트를 다시 연 본문으로 블롭 집합을 만듭니다.
    let file = parse_file(&bytes).map_err(|_| CommandError::VaultChanged)?;
    let reopened = open
        .unlocked
        .reopen(&file, APP_VERSION)
        .map_err(|_| CommandError::VaultChanged)?;
    let body = reopened
        .body
        .expose(VaultBody::from_json)
        .map_err(|_| CommandError::VaultUnreadable)?;
    let legacy = reopened
        .legacy_keys()
        .map_err(|_| CommandError::VaultUnreadable)?;
    let refs = Refs::collect(&reopened.keys, &body);
    // 4: 상한을 넘으면 쓰지 않습니다. 블롭 파일은 평문 + 머리 56 + 태그 16입니다.
    let blob_lens: Vec<u64> = refs
        .sizes
        .values()
        .map(|size| size + (BLOB_HEADER_LEN as u64) + 16)
        .collect();
    backup_size(bytes.len() as u64, &blob_lens).map_err(|_| CommandError::BackupTooLarge)?;
    // 5: 같은 폴더의 임시 파일에 씁니다.
    let mut skipped: Vec<BackupAttachment> = refs.unopened.clone();
    skipped.extend(refs.conflicted.iter().map(|id| refs.owner(id)));
    let written = crate::attachment::write_via_temp(path, TempName::Suffix, |out| {
        let mut writer = BackupWriter::new(out, now, &bytes).map_err(write_error)?;
        let total = refs.total();
        let mut done = 0;
        progress(done, total);
        for (id, size) in &refs.sizes {
            let blob = dir.read_blob(id).ok().flatten();
            match blob {
                Some(blob) if blob_opens(&reopened, &legacy, id, *size, &blob).is_ok() => {
                    writer.blob(id, blob.as_bytes()).map_err(write_error)?;
                }
                _ => skipped.push(refs.owner(id)),
            }
            done += 1;
            progress(done, total);
        }
        let (_, size) = writer.finish().map_err(write_error)?;
        Ok(size)
    })?;
    skipped.sort();
    Ok(Exported {
        entries: body.entries().count(),
        size: written,
        skipped,
    })
}

/// 묶음을 쓰는 중의 core 오류를 화면 코드로 바꿉니다. 상한은 `backup_too_large`, 나머지는 `file_failed`입니다.
fn write_error(error: CoreError) -> CommandError {
    match error {
        CoreError::LimitExceeded(Limit::BackupBlobs | Limit::BackupFile) => {
            CommandError::BackupTooLarge
        }
        _ => CommandError::FileFailed,
    }
}

// ---- 복원: 묶음 열기 ----------------------------------------------------------------------------------------------

/// 첨부를 어디서 읽는지.
enum Blobs {
    /// 백업 묶음: 고른 파일의 핸들과 `fstat` 크기. 두 번째 읽기는 같은 핸들을 되감습니다.
    Bundle { file: File, len: u64 },
    /// 볼트 폴더에 남긴 볼트 파일: 첨부는 볼트 폴더의 `blobs/`에서 읽습니다.
    Folder,
}

/// 복원할 묶음이나 사본: 첨부를 읽을 곳과 첫 읽기에서 본 볼트 파일. `Debug`가 없습니다(경로를 들지 않음).
pub(crate) struct Source {
    blobs: Blobs,
    /// 고른 파일의 이름(화면 표시). 남긴 사본은 빈 문자열입니다(이름을 보이지 않음).
    name: String,
    /// 묶음을 만든 때(유닉스 초). 남긴 사본은 0입니다.
    created_at: u64,
    /// 볼트 항목의 바이트를 해석한 것과 그 `VaultStamp`.
    vault: VaultFile,
    stamp: VaultStamp,
}

impl Source {
    /// 고른 파일을 열고 틀의 머리와 첫 항목(볼트 파일)을 봅니다.
    ///
    /// unix는 `O_NONBLOCK`으로 엽니다. 고른 경로가 FIFO여도 여는 데서 멈추지 않고, 연 핸들의 `fstat`으로 일반 파일이
    /// 아니면 읽지 않고 거부합니다. 일반 파일 읽기는 `O_NONBLOCK`과 상관없으므로 되돌리지 않습니다
    /// (`attachment::read_staged`와 같음).
    ///
    /// # Errors
    ///
    /// 열지 못하면 `file_failed`, 일반 파일이 아니거나 틀·볼트 파일이 틀리면 `backup_invalid`, KDF가 상한 밖이면
    /// `backup_kdf_out_of_range`입니다.
    pub(crate) fn open(path: &Path) -> Result<Self, CommandError> {
        let (file, len) = open_regular(path)
            .map_err(|_| CommandError::FileFailed)?
            .ok_or(CommandError::BackupInvalid)?;
        let name = file_name_of(path);
        let mut reader = BackupReader::new(&file, len).map_err(backup_error)?;
        let created_at = reader.created_at();
        let first = reader.next_item().map_err(backup_error)?;
        if first.map(|i| i.entry) != Some(BackupEntry::Vault) {
            return Err(CommandError::BackupInvalid);
        }
        let bytes = reader.read_data().map_err(backup_error)?;
        let stamp = VaultStamp::of(&bytes);
        let vault = parse_file(&bytes).map_err(backup_error)?;
        Ok(Self {
            blobs: Blobs::Bundle { file, len },
            name,
            created_at,
            vault,
            stamp,
        })
    }

    /// 볼트 폴더에 다른 이름으로 남긴 볼트 파일(앱 밖 변경으로 거부한 파일, `VaultDir::set_aside_vault`의 결과)을 엽니다.
    /// 한 번 읽어 그 바이트만 씁니다. 파일은 지우거나 고치지 않습니다.
    ///
    /// # Errors
    ///
    /// 일반 파일이 아니거나 읽지 못하면 `file_failed`, 64MiB를 넘거나 볼트 파일이 아니면 `backup_invalid`, KDF가 상한
    /// 밖이면 `backup_kdf_out_of_range`입니다.
    pub(crate) fn open_copy(path: &Path) -> Result<Self, CommandError> {
        let bytes =
            crate::attachment::read_bounded(path, MAX_VAULT_FILE).map_err(|error| match error {
                CommandError::FileTooLarge => CommandError::BackupInvalid,
                other => other,
            })?;
        let (stamp, vault) = bytes.expose(|bytes| (VaultStamp::of(bytes), parse_file(bytes)));
        Ok(Self {
            blobs: Blobs::Folder,
            name: String::new(),
            created_at: 0,
            vault: vault.map_err(backup_error)?,
            stamp,
        })
    }

    /// 남긴 사본(첨부를 볼트 폴더에서 읽음)인지.
    fn is_copy(&self) -> bool {
        matches!(self.blobs, Blobs::Folder)
    }

    /// 묶음을 처음부터 읽습니다. 남긴 사본에는 묶음이 없어 `backup_invalid`입니다(부르지 않음).
    fn reader(&self) -> Result<BackupReader<&File>, CoreError> {
        match &self.blobs {
            Blobs::Bundle { file, len } => BackupReader::new(file, *len),
            Blobs::Folder => Err(CoreError::Malformed("backup.copy")),
        }
    }
}

/// 백업을 열거나 읽는 중의 core 오류를 화면 코드로 바꿉니다.
pub(crate) fn backup_error(error: CoreError) -> CommandError {
    match error {
        CoreError::KdfOutOfRange => CommandError::BackupKdfOutOfRange,
        CoreError::AppTooOld { .. } => CommandError::BackupAppTooOld,
        CoreError::Io(_) => CommandError::FileFailed,
        _ => CommandError::BackupInvalid,
    }
}

// ---- 복원: 단계 ---------------------------------------------------------------------------------------------------

/// 복원의 다음 화면(`restore_*` 명령의 결과).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(
    tag = "step",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub(crate) enum RestoreStep {
    /// 파일 대화상자를 닫았습니다.
    Cancelled,
    /// 볼트 폴더에 이전 볼트의 스냅샷이 남아 있습니다(`desktop-restore-remnants`).
    Remnants,
    /// 백업의 KDF가 기준보다 무겁습니다(`desktop-restore-heavy`).
    Heavy {
        file_name: String,
        memory_mib: u32,
        baseline_mib: u32,
    },
    /// 백업의 마스터 비밀번호를 받습니다(`desktop-restore-password`).
    Password { file_name: String, created_at: u64 },
    /// 복구 키로 연 통째 복원: 새 마스터 비밀번호를 받습니다.
    NewPassword,
    /// 백업이 열렸습니다. `restore_verify`로 블롭을 확인합니다(`desktop-backup-working`).
    Verify,
    /// 열 수 없는 첨부가 있습니다(`desktop-restore-blobs`).
    Blobs {
        whole: bool,
        failed: Vec<BackupAttachment>,
        unreferenced: u32,
    },
    /// 통째 복원 확인(`desktop-restore-whole`).
    Whole {
        file_name: String,
        created_at: u64,
        entries: usize,
        attachments: usize,
    },
    /// 합치기 요약.
    Merge {
        added: usize,
        modified: usize,
        deleted: usize,
        titles: Vec<String>,
    },
    /// 같은 볼트·같은 키 세대 백업: 합치기와 골라서 가져오기 중 고릅니다.
    Mode { file_name: String, created_at: u64 },
    /// 가져올 항목을 고릅니다(`desktop-restore`). `copy`면 남긴 사본이라 파일 이름과 만든 날이 없습니다.
    Pick {
        file_name: String,
        created_at: u64,
        copy: bool,
        reason: PickReason,
        /// 사본의 항목 수(현재 값이 있는 것).
        entries: usize,
        rows: Vec<PickRow>,
    },
}

/// 골라서 가져오기로 온 까닭(`desktop-restore`의 Notice).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PickReason {
    /// 사용자가 골랐습니다(`desktop-restore-mode`, 합칠 수 없다는 Notice의 버튼). Notice가 없습니다.
    Chosen,
    /// 다른 볼트(`VaultMismatch`).
    OtherVault,
    /// 이 볼트의 옛 키 세대(`OldKeyFromFile`).
    OldKey,
    /// 정리 기준선 이전 사본(`BeforeBaseline`).
    BeforeBaseline,
}

/// 복원·가져오기 결과(`restore_finish`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RestoreDone {
    pub(crate) kind: DoneKind,
    /// 합친 항목 수(통째 복원은 볼트의 항목 수).
    pub(crate) count: usize,
    pub(crate) failed: Vec<BackupAttachment>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DoneKind {
    Restored,
    Merged,
    /// 골라서 가져왔습니다(`count`는 고른 항목 수).
    Imported,
}

/// 볼트가 없는 폴더에 통째로 복원하는지, 열린 볼트에 가져오는지.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Whole,
    Import,
}

/// 연 백업: 그 키와 본문.
struct Opened {
    unlocked: Unlocked,
    body: VaultBody,
}

/// 블롭 하나의 검증 결과.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Opened,
    Failed,
    Unreferenced,
}

/// 검증 결과. 두 번째 읽기가 이것과 같아야 씁니다.
struct Plan {
    /// 묶음의 블롭 항목 차례와 결과.
    blobs: Vec<(BlobId, Outcome)>,
    /// 열지 못한 첨부(빠진 블롭, 열리지 않는 블롭, 크기 충돌, 열지 못한 파일 칸).
    failed: Vec<BackupAttachment>,
    unreferenced: u32,
    refs: Refs,
}

impl Plan {
    /// 블롭마다의 결과와 실패한 블롭 ID로 만듭니다. 열지 못한 첨부는 열지 못한 파일 칸과 실패한 블롭의 첨부입니다.
    fn new(refs: Refs, blobs: Vec<(BlobId, Outcome)>, failed_ids: &BTreeSet<BlobId>) -> Self {
        let mut failed: Vec<BackupAttachment> = refs.unopened.clone();
        failed.extend(failed_ids.iter().map(|id| refs.owner(id)));
        failed.sort();
        let unreferenced = blobs
            .iter()
            .filter(|(_, o)| *o == Outcome::Unreferenced)
            .count();
        Self {
            blobs,
            failed,
            unreferenced: u32::try_from(unreferenced).unwrap_or(u32::MAX),
            refs,
        }
    }

    /// 검증에서 실패한 블롭의 ID입니다.
    fn failed_ids(blobs: &[(BlobId, Outcome)]) -> BTreeSet<BlobId> {
        blobs
            .iter()
            .filter(|(_, o)| *o == Outcome::Failed)
            .map(|(id, _)| *id)
            .collect()
    }

    fn opened(&self) -> usize {
        self.blobs
            .iter()
            .filter(|(_, o)| *o == Outcome::Opened)
            .count()
    }
}

/// 복원 단계.
enum Stage {
    /// 스냅샷을 지울지 묻는 중.
    Remnants,
    /// 무거운 KDF 확인을 묻는 중.
    Heavy(KdfCost),
    /// 비밀번호를 기다립니다. `confirmed`는 사용자가 확인한 비용입니다.
    Password { confirmed: Option<KdfCost> },
    /// 같은 볼트·같은 키 세대 백업을 열었고 합치기와 골라서 가져오기 중 고르기를 기다립니다.
    Choose(Box<Opened>),
    /// 복구 키로 열었고 새 비밀번호를 기다립니다(통째 복원).
    NewPassword(RecoveryPhrase),
    /// 백업이 열렸고 검증을 기다립니다.
    Opened(Box<Opened>),
    /// 검증했습니다(열 수 없는 첨부를 보였으면 `restore_continue` 대기).
    Checked(Box<(Opened, Plan)>),
    /// 마지막 확인(통째 복원 확인, 합치기 요약, 고르기 목록)을 보였습니다(`restore_finish`·`restore_import` 대기).
    Ready(Box<(Opened, Plan)>),
}

/// 진행 중인 복원. 앱 상태의 세션에 두고 잠그면 버립니다(키와 비밀번호가 지워짐). `Debug`가 없습니다.
pub(crate) struct PendingRestore {
    pub(crate) mode: Mode,
    source: Source,
    stage: Stage,
    /// 사용자가 스냅샷을 지우기로 확인했습니다.
    erase_snapshots: bool,
    /// 골라서 가져오기로 가면 그 까닭입니다. `None`이면 합치기(가져오기)나 통째 복원입니다.
    pick: Option<PickReason>,
}

/// 통째 복원 대상 폴더의 상태.
fn whole_target(dir: &VaultDir) -> Result<WholeTarget, CommandError> {
    if dir.read_vault().map_err(save_error)?.is_some()
        || dir.read_backup().map_err(save_error)?.is_some()
    {
        return Ok(WholeTarget::HasVault);
    }
    if dir.snapshots().map_err(save_error)?.is_empty() {
        Ok(WholeTarget::Empty)
    } else {
        Ok(WholeTarget::Snapshots)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum WholeTarget {
    /// 볼트 파일·`.bak`·스냅샷이 없음(블롭과 `device.json`은 있어도 됨).
    Empty,
    /// 스냅샷만 남음(`desktop-restore-remnants`).
    Snapshots,
    /// 볼트 파일이나 `.bak`이 있음.
    HasVault,
}

impl PendingRestore {
    /// 고른 묶음으로 복원을 시작합니다. 통째 복원(`open`이 `None`)은 폴더 조건과 무거운 KDF를 보고, 가져오기는 지금
    /// 볼트로 나눕니다(`Unlocked::reopen`, KDF 없음). 같은 볼트·같은 키 세대는
    /// 비밀번호 없이 합치기·골라서 가져오기 고르기(`mode`), 다른 볼트·옛 키 세대는 백업의 비밀번호(무거우면 그 확인이
    /// 먼저)이고 골라서 가져오기로 갑니다.
    ///
    /// # Errors
    ///
    /// 볼트가 있는 폴더에 통째 복원이면 `vault_exists`. 가져오기에서 이 볼트의 모르는 키 세대는 `backup_key_unknown`, 앱이
    /// 낮으면 `backup_app_too_old`, 그 밖은 `backup_invalid`입니다.
    pub(crate) fn begin(
        source: Source,
        dir: &VaultDir,
        store: KdfStore,
        open: Option<&OpenVault>,
    ) -> Result<(Self, RestoreStep), CommandError> {
        let Some(open) = open else {
            let mut pending = Self {
                mode: Mode::Whole,
                source,
                stage: Stage::Remnants,
                erase_snapshots: false,
                pick: None,
            };
            let step = match whole_target(dir)? {
                WholeTarget::HasVault => return Err(CommandError::VaultExists),
                WholeTarget::Snapshots => RestoreStep::Remnants,
                WholeTarget::Empty => pending.after_remnants(store),
            };
            return Ok((pending, step));
        };
        let mut pending = Self {
            mode: Mode::Import,
            source,
            stage: Stage::Remnants,
            erase_snapshots: false,
            pick: None,
        };
        let step = match pending.reopen(open)? {
            Some(opened) => {
                pending.stage = Stage::Choose(Box::new(opened));
                RestoreStep::Mode {
                    file_name: pending.source.name.clone(),
                    created_at: pending.source.created_at,
                }
            }
            None => pending.after_remnants(store),
        };
        Ok((pending, step))
    }

    /// 볼트 폴더에 남긴 사본으로 골라서 가져오기를 시작합니다. 사본은
    /// [`Source::open_copy`]로 엽니다. 여는 키는 core의 길만 씁니다.
    ///
    /// - 같은 볼트·같은 키 세대: 지금 키로 엽니다(`Unlocked::reopen`, KDF 없음). 합쳐 보아 기준선 이전 사본이면 그 까닭을,
    ///   아니면 `chosen`을 적고 첨부 확인(`verify`)으로 갑니다. 합치기를 고르게 하지 않습니다(앱 밖 변경이 이미 합치지
    ///   않기로 한 사본).
    /// - 다른 볼트·옛 키 세대: 사본의 비밀번호나 복구 키로 엽니다(무거우면 그 확인이 먼저, 기준은 사본 볼트 ID의
    ///   `last_kdf`, 없으면 기본값).
    ///
    /// # Errors
    ///
    /// [`Self::begin`]의 가져오기와 같습니다(`backup_key_unknown`, `backup_app_too_old`, `backup_invalid`).
    pub(crate) fn begin_copy(
        source: Source,
        store: KdfStore,
        open: &OpenVault,
    ) -> Result<(Self, RestoreStep), CommandError> {
        let mut pending = Self {
            mode: Mode::Import,
            source,
            stage: Stage::Remnants,
            erase_snapshots: false,
            pick: None,
        };
        let step = match pending.reopen(open)? {
            Some(opened) => {
                let merged = open.body.clone().merge(&opened.body);
                pending.pick = Some(if matches!(merged, Err(CrdtError::BeforeBaseline)) {
                    PickReason::BeforeBaseline
                } else {
                    PickReason::Chosen
                });
                pending.stage = Stage::Opened(Box::new(opened));
                RestoreStep::Verify
            }
            None => pending.after_remnants(store),
        };
        Ok((pending, step))
    }

    /// 지금 볼트의 키로 엽니다. 같은 볼트·같은 키 세대면 연 백업, 다른 볼트·옛 키 세대면 `None`(골라서 가져오기의 까닭을
    /// 적음)입니다.
    fn reopen(&mut self, open: &OpenVault) -> Result<Option<Opened>, CommandError> {
        match open.unlocked.reopen(&self.source.vault, APP_VERSION) {
            Ok(unlocked) => {
                let body = parse_body(&unlocked)?;
                Ok(Some(Opened { unlocked, body }))
            }
            Err(CoreError::VaultMismatch) => {
                self.pick = Some(PickReason::OtherVault);
                Ok(None)
            }
            Err(CoreError::OldKeyFromFile) => {
                self.pick = Some(PickReason::OldKey);
                Ok(None)
            }
            Err(CoreError::UnknownKey) => Err(CommandError::BackupKeyUnknown),
            Err(error) => Err(backup_error(error)),
        }
    }

    /// 같은 볼트·같은 키 세대 백업에서 합치기(`pick` 거짓)나 골라서 가져오기(참)를 골랐습니다(`restore_mode`).
    /// 이어서 첨부를 확인합니다(`verify`).
    pub(crate) fn choose(&mut self, pick: bool) -> Result<RestoreStep, CommandError> {
        let Stage::Choose(opened) = std::mem::replace(&mut self.stage, Stage::Remnants) else {
            return Err(CommandError::RestoreState);
        };
        self.pick = pick.then_some(PickReason::Chosen);
        self.stage = Stage::Opened(opened);
        Ok(RestoreStep::Verify)
    }

    /// 합칠 수 없거나(`backup_cannot_merge`) 합쳐도 같다고(`backup_nothing_new`) 알린 뒤 Notice의 "골라서 가져오기"를
    /// 눌렀습니다(`restore_pick`). 검증한 백업 그대로 고르기 목록으로 갑니다.
    pub(crate) fn pick_instead(
        &mut self,
        current: &OpenVault,
    ) -> Result<RestoreStep, CommandError> {
        if self.mode != Mode::Import || !matches!(self.stage, Stage::Checked(_)) {
            return Err(CommandError::RestoreState);
        }
        self.pick = Some(PickReason::Chosen);
        self.proceed(Some(current))
    }

    /// 첨부를 볼트 폴더에서 읽는 남긴 사본인지. 그 확인은 지금 볼트의 키도 씁니다(`verify`의 `current`).
    pub(crate) fn is_copy(&self) -> bool {
        self.source.is_copy()
    }

    /// 스냅샷을 지우기로 확인했습니다(`restore_remnants`).
    pub(crate) fn accept_remnants(&mut self, store: KdfStore) -> Result<RestoreStep, CommandError> {
        if !matches!(self.stage, Stage::Remnants) {
            return Err(CommandError::RestoreState);
        }
        self.erase_snapshots = true;
        Ok(self.after_remnants(store))
    }

    /// 백업의 비밀번호 앞의 무거운 KDF 확인: 기준은 백업 볼트 ID의 `last_kdf`, 없으면 기본값입니다.
    /// 통째 복원과, 다른 볼트·옛 키 세대 가져오기가 씁니다.
    fn after_remnants(&mut self, store: KdfStore) -> RestoreStep {
        let kdf = &self.source.vault.header.kdf;
        let baseline = store.load(&self.source.vault.vault_id).ok().flatten();
        let cost = kdf.cost();
        if kdf.heavier_than(&baseline.unwrap_or(KdfCost::DEFAULT)) {
            self.stage = Stage::Heavy(cost);
            RestoreStep::Heavy {
                file_name: self.source.name.clone(),
                memory_mib: cost.m_kib.div_ceil(1024),
                baseline_mib: baseline.unwrap_or(KdfCost::DEFAULT).m_kib.div_ceil(1024),
            }
        } else {
            self.stage = Stage::Password { confirmed: None };
            self.password_step()
        }
    }

    fn password_step(&self) -> RestoreStep {
        RestoreStep::Password {
            file_name: self.source.name.clone(),
            created_at: self.source.created_at,
        }
    }

    /// 무거운 KDF를 확인했습니다(`restore_confirm_kdf`). 화면에 보인 비용을 그대로 확인으로 넘깁니다. 비용은 첫 읽기의
    /// 볼트 파일 것이고, 두 번째 읽기가 같은 바이트인지 봅니다.
    pub(crate) fn confirm_kdf(&mut self) -> Result<RestoreStep, CommandError> {
        let Stage::Heavy(cost) = self.stage else {
            return Err(CommandError::RestoreState);
        };
        self.stage = Stage::Password {
            confirmed: Some(cost),
        };
        Ok(self.password_step())
    }

    /// 백업의 마스터 비밀번호로 엽니다(`restore_password`). Argon2를 돌리므로 블로킹 스레드에서 부릅니다. 틀리면 단계를
    /// 그대로 두어 다시 입력하게 합니다(`unlock_failed`).
    pub(crate) fn password(
        &mut self,
        store: KdfStore,
        password: SecretString,
    ) -> Result<RestoreStep, CommandError> {
        let Stage::Password { confirmed } = self.stage else {
            return Err(CommandError::RestoreState);
        };
        let master = unlock::master_password(password)?;
        let gate = match confirmed {
            Some(cost) => KdfGate::UserConfirmed(cost),
            None => KdfGate::Baseline(store.load(&self.source.vault.vault_id).ok().flatten()),
        };
        let unlocked = self
            .source
            .vault
            .unlock_with_password(&master, APP_VERSION, gate)
            .map_err(open_error)?;
        drop(master);
        self.opened(unlocked)
    }

    /// 복구 키로 엽니다(`restore_recovery`, KDF 없음). 통째 복원은 이어서 새 비밀번호를 받습니다.
    pub(crate) fn recovery(&mut self, words: SecretString) -> Result<RestoreStep, CommandError> {
        // 새 비밀번호 화면의 "이전"으로 돌아와 다시 입력해도 받습니다(앞의 복구 키는 버림).
        if !matches!(self.stage, Stage::Password { .. } | Stage::NewPassword(_)) {
            return Err(CommandError::RestoreState);
        }
        let phrase = RecoveryPhrase::parse(words).map_err(|error| match error {
            CoreError::InvalidRecoveryPhrase | CoreError::LimitExceeded(_) => {
                CommandError::RecoveryInvalid
            }
            other => open_error(other),
        })?;
        let cost = self.source.vault.header.kdf.cost();
        let unlocked = self
            .source
            .vault
            .unlock_with_recovery(&phrase, APP_VERSION, KdfGate::UserConfirmed(cost))
            .map_err(open_error)?;
        match self.mode {
            Mode::Whole => {
                drop(unlocked);
                self.stage = Stage::NewPassword(phrase);
                Ok(RestoreStep::NewPassword)
            }
            Mode::Import => self.opened(unlocked),
        }
    }

    /// 복구 키로 연 통째 복원의 새 비밀번호(`restore_new_password`). 처음 설정과 같은 규칙이고 `cost`로 새 헤더를 만듭니다
    /// (`reset_password_with_recovery`, Argon2).
    pub(crate) fn new_password(
        &mut self,
        password: SecretString,
        confirm: SecretString,
        cost: KdfCost,
    ) -> Result<RestoreStep, CommandError> {
        let Stage::NewPassword(phrase) = &self.stage else {
            return Err(CommandError::RestoreState);
        };
        let master = setup::new_password(password, confirm)?;
        let unlocked = Unlocked::reset_password_with_recovery(
            &self.source.vault,
            phrase,
            &master,
            cost,
            APP_VERSION,
        )
        .map_err(|error| match error {
            CoreError::Malformed("master_password.unassigned") => CommandError::PasswordUnassigned,
            other => open_error(other),
        })?;
        drop(master);
        self.opened(unlocked)
    }

    fn opened(&mut self, unlocked: Unlocked) -> Result<RestoreStep, CommandError> {
        let body = parse_body(&unlocked)?;
        self.stage = Stage::Opened(Box::new(Opened { unlocked, body }));
        Ok(RestoreStep::Verify)
    }

    /// 블롭을 모두 열어 봅니다(`restore_verify`). 아무것도 쓰지 않고 열린 볼트도
    /// 쓰지 않으므로 세션 잠금 밖에서 돕니다. 열 수 없는 첨부가 있으면 그 단계(`blobs`)이고, 없으면 `None`이며 호출한
    /// 쪽이 이어서 [`Self::proceed`]로 마지막 확인을 받습니다.
    ///
    /// 남긴 사본은 첨부를 볼트 폴더에서 읽고(`dir`), 사본의 키로 열리지 않으면 `current`(지금 볼트)의 키로 열어 봅니다.
    pub(crate) fn verify(
        &mut self,
        dir: &VaultDir,
        current: Option<&Unlocked>,
        progress: Progress<'_>,
    ) -> Result<Option<RestoreStep>, CommandError> {
        let Stage::Opened(opened) = std::mem::replace(&mut self.stage, Stage::Remnants) else {
            return Err(CommandError::RestoreState);
        };
        let plan = match &self.source.blobs {
            Blobs::Bundle { .. } => check(&self.source, &opened, progress)?,
            Blobs::Folder => check_folder(dir, &opened, current, progress)?,
        };
        let step = (!plan.failed.is_empty()).then(|| RestoreStep::Blobs {
            whole: self.mode == Mode::Whole,
            failed: plan.failed.clone(),
            unreferenced: plan.unreferenced,
        });
        self.stage = Stage::Checked(Box::new((*opened, plan)));
        Ok(step)
    }

    /// 마지막 확인(`restore_verify`에 열 수 없는 첨부가 없을 때, `restore_continue`): 통째 복원은 `whole`, 가져오기는
    /// 지금 볼트 `current`에 합쳐 본 요약 `merge`이거나 고르기 목록 `pick`입니다. 합치기에서 기준선 이전 사본이면
    /// 골라서 가져오기로 보냅니다.
    ///
    /// # Errors
    ///
    /// 합칠 수 없으면 `backup_cannot_merge`, 합쳐도 같으면 `backup_nothing_new`입니다. 이때는 검증한 단계로 남아
    /// [`Self::pick_instead`]를 받습니다.
    pub(crate) fn proceed(
        &mut self,
        current: Option<&OpenVault>,
    ) -> Result<RestoreStep, CommandError> {
        let Stage::Checked(checked) = std::mem::replace(&mut self.stage, Stage::Remnants) else {
            return Err(CommandError::RestoreState);
        };
        let (opened, plan) = *checked;
        let step = match (self.mode, current) {
            (Mode::Whole, _) => Ok(RestoreStep::Whole {
                file_name: self.source.name.clone(),
                created_at: self.source.created_at,
                entries: opened.body.entries().count(),
                attachments: plan.opened(),
            }),
            (Mode::Import, None) => Err(CommandError::VaultLocked),
            (Mode::Import, Some(current)) => self.import_step(&opened, current),
        };
        match step {
            Ok(step) => {
                self.stage = Stage::Ready(Box::new((opened, plan)));
                Ok(step)
            }
            Err(error) => {
                self.stage = Stage::Checked(Box::new((opened, plan)));
                Err(error)
            }
        }
    }

    /// 가져오기의 마지막 확인: 고르기 목록이나 합치기 요약입니다.
    fn import_step(
        &mut self,
        opened: &Opened,
        current: &OpenVault,
    ) -> Result<RestoreStep, CommandError> {
        if self.pick.is_none() {
            match merge_result(&current.body, &opened.body) {
                Ok(next) => {
                    let counts = MergeCounts::of(&current.body, &next);
                    return Ok(RestoreStep::Merge {
                        added: counts.added,
                        modified: counts.modified,
                        deleted: counts.deleted,
                        titles: counts.titles,
                    });
                }
                Err(Unmerged::BeforeBaseline) => self.pick = Some(PickReason::BeforeBaseline),
                Err(other) => return Err(other.code()),
            }
        }
        Ok(RestoreStep::Pick {
            file_name: self.source.name.clone(),
            created_at: self.source.created_at,
            copy: self.source.is_copy(),
            reason: self.pick.unwrap_or(PickReason::Chosen),
            entries: opened.body.entries().count(),
            rows: pick::rows(
                &opened.unlocked.keys,
                &opened.body,
                &current.unlocked.keys,
                &current.body,
            ),
        })
    }

    /// 마지막 확인을 보인 단계의 연 백업과 검증 결과, 스냅샷을 지우기로 했는지입니다. `pick`은 고르기 목록
    /// (`restore_import`)인지 통째 복원 확인·합치기 요약(`restore_finish`)인지이고, 다르면 `restore_state`입니다.
    fn take_ready(self, pick: bool) -> Result<(Source, Opened, Plan, bool), CommandError> {
        match self.stage {
            Stage::Ready(ready) if self.pick.is_some() == pick => {
                let (opened, plan) = *ready;
                Ok((self.source, opened, plan, self.erase_snapshots))
            }
            _ => Err(CommandError::RestoreState),
        }
    }

    /// 마지막 확인을 보였는지. `pick`은 [`Self::take_ready`]와 같습니다.
    pub(crate) fn is_ready(&self, pick: bool) -> bool {
        self.pick.is_some() == pick && matches!(self.stage, Stage::Ready(_))
    }
}

/// 진행 중인 복원을 그대로 둘 오류인지: 다시 입력할 오류(비밀번호·복구 키·새 비밀번호)와, 합칠 수 없거나 합쳐도 같아
/// Notice의 "골라서 가져오기"(`restore_pick`)로 이어 갈 오류입니다. 그 밖의 오류는 복원을 버립니다(화면은 Notice로 끝냄).
pub(crate) fn keeps_restore(error: CommandError) -> bool {
    matches!(
        error,
        CommandError::UnlockFailed
            | CommandError::PasswordTooLong
            | CommandError::RecoveryInvalid
            | CommandError::PasswordWeak
            | CommandError::PasswordMismatch
            | CommandError::PasswordUnassigned
            | CommandError::BackupCannotMerge
            | CommandError::BackupNothingNew
    )
}

/// 백업 열기 중의 core 오류를 화면 코드로 바꿉니다. 비밀번호·복구 키가 틀리면 `unlock_failed`입니다.
fn open_error(error: CoreError) -> CommandError {
    match error {
        CoreError::UnlockFailed => CommandError::UnlockFailed,
        CoreError::LimitExceeded(Limit::MasterPasswordInput) => CommandError::PasswordTooLong,
        CoreError::OutOfMemory | CoreError::Rng => CommandError::UnlockError,
        other => backup_error(other),
    }
}

/// 연 본문 JSON을 해석합니다. 해석하지 못하면 `backup_invalid`입니다.
fn parse_body(unlocked: &Unlocked) -> Result<VaultBody, CommandError> {
    unlocked
        .body
        .expose(VaultBody::from_json)
        .map_err(|_| CommandError::BackupInvalid)
}

/// 검증(첫 번째 읽기): 묶음을 처음부터 끝까지 읽어 블롭마다 결과를 정합니다.
fn check(source: &Source, opened: &Opened, progress: Progress<'_>) -> Result<Plan, CommandError> {
    let refs = Refs::collect(&opened.unlocked.keys, &opened.body);
    let legacy = opened
        .unlocked
        .legacy_keys()
        .map_err(|_| CommandError::BackupInvalid)?;
    let mut reader = source.reader().map_err(backup_error)?;
    read_vault_item(&mut reader, source)?;
    let total = refs.total();
    let mut done = 0;
    progress(done, total);
    let mut blobs = Vec::new();
    let mut seen = BTreeSet::new();
    while let Some(item) = reader.next_item().map_err(backup_error)? {
        let BackupEntry::Blob(id) = item.entry else {
            return Err(CommandError::BackupInvalid);
        };
        let outcome = blob_outcome(&mut reader, &refs, &opened.unlocked, &legacy, &id)
            .map_err(backup_error)?;
        if outcome != Outcome::Unreferenced {
            seen.insert(id);
            done += 1;
            progress(done, total);
        }
        blobs.push((id, outcome));
    }
    let mut failed_ids = Plan::failed_ids(&blobs);
    // 참조 맵에 있는데 묶음에 없는 블롭.
    failed_ids.extend(
        refs.sizes
            .keys()
            .chain(refs.conflicted.iter())
            .filter(|id| !seen.contains(*id)),
    );
    Ok(Plan::new(refs, blobs, &failed_ids))
}

/// 남긴 사본의 검증: 참조하는 첨부를 볼트 폴더에서 읽어 사본의 키로(안 되면 지금 볼트의 키로) 열어 봅니다. 참조 없는
/// 블롭은 없습니다(볼트 폴더의 다른 블롭은 사본의 것이 아님).
fn check_folder(
    dir: &VaultDir,
    opened: &Opened,
    current: Option<&Unlocked>,
    progress: Progress<'_>,
) -> Result<Plan, CommandError> {
    let refs = Refs::collect(&opened.unlocked.keys, &opened.body);
    let legacy = opened
        .unlocked
        .legacy_keys()
        .map_err(|_| CommandError::BackupInvalid)?;
    let current_legacy = current
        .map(Unlocked::legacy_keys)
        .transpose()
        .map_err(|_| CommandError::SaveFailed)?;
    let fallback = current.zip(current_legacy.as_ref());
    let total = refs.total();
    let mut done = 0;
    progress(done, total);
    let mut blobs = Vec::new();
    for (id, size) in &refs.sizes {
        let outcome = match dir.read_blob(id) {
            Ok(Some(file))
                if open_blob_any((&opened.unlocked, &legacy), fallback, id, *size, &file)
                    .is_ok() =>
            {
                Outcome::Opened
            }
            Err(CoreError::Io(_)) => return Err(CommandError::SaveFailed),
            _ => Outcome::Failed,
        };
        blobs.push((*id, outcome));
        done += 1;
        progress(done, total);
    }
    let mut failed_ids = Plan::failed_ids(&blobs);
    failed_ids.extend(refs.conflicted.iter().copied());
    Ok(Plan::new(refs, blobs, &failed_ids))
}

/// 첫 항목(볼트 파일)을 읽고 첫 읽기와 같은 바이트인지 봅니다. 다르면 `backup_changed`입니다.
fn read_vault_item(reader: &mut BackupReader<&File>, source: &Source) -> Result<(), CommandError> {
    let item = reader.next_item().map_err(changed)?;
    if item.map(|i| i.entry) != Some(BackupEntry::Vault) {
        return Err(CommandError::BackupChanged);
    }
    let bytes = reader.read_data().map_err(changed)?;
    if VaultStamp::of(&bytes) != source.stamp {
        return Err(CommandError::BackupChanged);
    }
    Ok(())
}

/// 블롭 항목 하나의 결과. 참조 맵에 없으면 데이터를 읽지 않습니다. `BlobFile::parse`와
/// `open_blob`의 오류와 크기 충돌은 그 블롭만 실패이고, 틀 오류(`Err`)는 묶음 전체 거부입니다.
fn blob_outcome(
    reader: &mut BackupReader<&File>,
    refs: &Refs,
    unlocked: &Unlocked,
    legacy: &LegacyKeys,
    id: &BlobId,
) -> Result<Outcome, CoreError> {
    if refs.conflicted.contains(id) {
        reader.skip_data()?;
        return Ok(Outcome::Failed);
    }
    let Some(size) = refs.sizes.get(id) else {
        reader.skip_data()?;
        return Ok(Outcome::Unreferenced);
    };
    let data = reader.read_data()?;
    let opens = BlobFile::parse(data)
        .and_then(|file| blob_opens(unlocked, legacy, id, *size, &file))
        .is_ok();
    Ok(if opens {
        Outcome::Opened
    } else {
        Outcome::Failed
    })
}

/// 두 번째 읽기의 틀 오류는 "묶음이 바뀌었습니다"입니다.
fn changed(_: CoreError) -> CommandError {
    CommandError::BackupChanged
}

/// 두 번째 읽기: 같은 핸들을 되감아 끝까지 읽으며 검증과 같은지 봅니다. 검증 때 열린 블롭은 다시 열어 본 뒤
/// `write`에 넘깁니다(확인하지 않은 바이트를 쓰지 않음). 볼트 항목, 블롭 차례, 블롭마다의 결과 중 하나라도 다르거나 틀
/// 오류가 나면 `backup_changed`입니다. 끝 표시·항목 수·파일 끝까지 같아야 `Ok`입니다.
fn second_read(
    source: &Source,
    opened: &Opened,
    plan: &Plan,
    progress: Progress<'_>,
    write: &mut dyn FnMut(&BlobId, BlobFile, u64) -> Result<(), CommandError>,
) -> Result<(), CommandError> {
    let legacy = opened
        .unlocked
        .legacy_keys()
        .map_err(|_| CommandError::BackupInvalid)?;
    let mut reader = source.reader().map_err(changed)?;
    read_vault_item(&mut reader, source)?;
    let total = u32::try_from(plan.opened()).unwrap_or(u32::MAX);
    let mut done = 0;
    progress(done, total);
    let mut expected = plan.blobs.iter();
    while let Some(item) = reader.next_item().map_err(changed)? {
        let BackupEntry::Blob(id) = item.entry else {
            return Err(CommandError::BackupChanged);
        };
        let Some((want_id, want)) = expected.next() else {
            return Err(CommandError::BackupChanged);
        };
        if *want_id != id {
            return Err(CommandError::BackupChanged);
        }
        match want {
            Outcome::Unreferenced => reader.skip_data().map_err(changed)?,
            Outcome::Failed => {
                let now = blob_outcome(&mut reader, &plan.refs, &opened.unlocked, &legacy, &id)
                    .map_err(changed)?;
                if now != Outcome::Failed {
                    return Err(CommandError::BackupChanged);
                }
            }
            Outcome::Opened => {
                let size = plan
                    .refs
                    .sizes
                    .get(&id)
                    .copied()
                    .ok_or(CommandError::BackupChanged)?;
                let data = reader.read_data().map_err(changed)?;
                let file = BlobFile::parse(data).map_err(changed)?;
                blob_opens(&opened.unlocked, &legacy, &id, size, &file).map_err(changed)?;
                write(&id, file, size)?;
                done += 1;
                progress(done, total);
            }
        }
    }
    if expected.next().is_some() {
        return Err(CommandError::BackupChanged);
    }
    Ok(())
}

// ---- 복원: 쓰기 ---------------------------------------------------------------------------------------------------

/// 볼트가 없는 폴더에 통째로 복원하고 엽니다. 돌려준 [`Slot`]을
/// 상태에 둡니다.
///
/// 순서: (스냅샷을 지우기로 확인했으면 지움) → 폴더 조건 → ① 두 번째 읽기 중 검증 때 열린 블롭을 씀 → 끝까지
/// 같으면 ② 폴더 조건을 다시 보고 새 설치 ID와 기본값의 `device.json` → ③ 최소 앱 버전을 올려 `save_vault(.., None)`.
/// 저장하면 검증된 헤더의 비용을 `last_kdf`로 둡니다.
///
/// # Errors
///
/// 폴더에 볼트 파일이나 `.bak`이 생겼으면 `vault_exists`, 확인하지 않은 스냅샷이 남았으면 `vault_remnants`, 두 번째
/// 읽기가 다르면 `backup_changed`(③ 전이라 볼트가 없는 폴더로 남음), 쓰지 못하면 `save_failed`·`vault_folder_unsafe`
/// 입니다.
pub(crate) fn finish_whole(
    dir: &VaultDir,
    store: KdfStore,
    pending: PendingRestore,
    progress: Progress<'_>,
) -> Result<(Slot, RestoreDone), CommandError> {
    let (source, opened, plan, erase) = pending.take_ready(false)?;
    let target = |dir: &VaultDir| match whole_target(dir)? {
        WholeTarget::Empty => Ok(()),
        WholeTarget::Snapshots => Err(CommandError::VaultRemnants),
        WholeTarget::HasVault => Err(CommandError::VaultExists),
    };
    if erase {
        dir.remove_snapshots().map_err(|error| match error {
            CoreError::VaultFileChanged => CommandError::VaultExists,
            other => save_error(other),
        })?;
    }
    target(dir)?;
    // ①
    second_read(&source, &opened, &plan, progress, &mut |id, file, _| {
        dir.write_blob(id, &file).map_err(save_error)
    })?;
    // ②
    target(dir)?;
    let install = InstallId::random().map_err(|_| CommandError::SaveFailed)?;
    let signed = opened
        .unlocked
        .keys
        .sign_settings(&install, 1, &Settings::new())
        .map_err(save_error)?;
    dir.write_device(&signed).map_err(save_error)?;
    // ③
    let Opened {
        mut unlocked,
        mut body,
    } = opened;
    body.raise_min_app_version(APP_VERSION);
    let mut json = body.to_json().map_err(|_| CommandError::SaveFailed)?;
    let json = SecretBytes::copy_from(&mut json);
    let stamp = dir
        .save_vault(&unlocked, &json, APP_VERSION, None)
        .map_err(|error| match error {
            CoreError::VaultFileChanged => CommandError::VaultExists,
            other => save_error(other),
        })?;
    unlocked.body = json;
    let count = body.entries().count();
    let (slot, _) = unlock::finish_open(
        dir,
        store,
        None,
        unlocked,
        body,
        unlock::ReadVault::saved(stamp),
    );
    Ok((
        slot,
        RestoreDone {
            kind: DoneKind::Restored,
            count,
            failed: plan.failed,
        },
    ))
}

/// 합치지 않는 까닭.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unmerged {
    /// 기준선 이전 사본: 골라서 가져오기로 보냅니다.
    BeforeBaseline,
    /// 설치 ID 복제, 옛 키 충돌, 상한 초과.
    Cannot,
    /// 합쳐도 지금 상태와 같습니다.
    NothingNew,
    /// 그 밖의 병합 오류.
    Invalid,
}

impl Unmerged {
    fn code(self) -> CommandError {
        match self {
            Self::BeforeBaseline | Self::Cannot => CommandError::BackupCannotMerge,
            Self::NothingNew => CommandError::BackupNothingNew,
            Self::Invalid => CommandError::BackupInvalid,
        }
    }
}

/// 합친 본문입니다.
fn merge_result(current: &VaultBody, backup: &VaultBody) -> Result<VaultBody, Unmerged> {
    let mut next = current.clone();
    next.merge(backup).map_err(|error| match error {
        CrdtError::BeforeBaseline => Unmerged::BeforeBaseline,
        CrdtError::InstallCloned | CrdtError::LegacyKeyConflict | CrdtError::LimitExceeded(_) => {
            Unmerged::Cannot
        }
        _ => Unmerged::Invalid,
    })?;
    if next == *current {
        return Err(Unmerged::NothingNew);
    }
    Ok(next)
}

/// [`merge_result`]의 화면 코드: 기준선 이전 사본, 설치 ID 복제, 옛 키 충돌, 상한 초과는 `backup_cannot_merge`, 지금
/// 상태와 같으면 `backup_nothing_new`입니다(쓰기 직전에 지금 본문이 바뀐 경우, `finish_import`).
fn merged(current: &VaultBody, backup: &VaultBody) -> Result<VaultBody, CommandError> {
    merge_result(current, backup).map_err(Unmerged::code)
}

/// 합치기 요약: 지금 본문과 합친 본문의 항목을 견준 수와 바뀐 항목의 제목(지운 항목은 지우기 전 제목)입니다.
struct MergeCounts {
    added: usize,
    modified: usize,
    deleted: usize,
    titles: Vec<String>,
}

impl MergeCounts {
    fn of(before: &VaultBody, after: &VaultBody) -> Self {
        let mut counts = Self {
            added: 0,
            modified: 0,
            deleted: 0,
            titles: Vec::new(),
        };
        for (id, entry) in after.entries() {
            match before.entry(id) {
                None => counts.added += 1,
                Some(old) if old != entry => counts.modified += 1,
                Some(_) => continue,
            }
            counts.titles.push(vault_view::title(after, id));
        }
        for (id, _) in before.entries() {
            if after.entry(id).is_none() {
                counts.deleted += 1;
                counts.titles.push(vault_view::title(before, id));
            }
        }
        counts.titles.sort();
        counts
    }

    fn total(&self) -> usize {
        self.added + self.modified + self.deleted
    }
}

/// 열린 볼트에 같은 볼트·같은 키 세대 백업을 합칩니다. `ready`는 쓰기 전 준비(설치 ID,
/// 따라잡기, `commands::edit::ready`)이고, `save`는 저장(`save::save`와 블롭 정리)입니다.
///
/// 순서: 1 합침(지금 본문 기준으로 다시) → 3 병합 전 스냅샷 → 4 두 번째 읽기 중 합친 본문이 참조하고 볼트 폴더에 없는
/// 블롭만 씀(지금 키·합친 본문의 옛 키로 열리지 않으면 백업의 키로 열어 지금 키로 같은 ID에 다시 봉인) → 두 번째 읽기가
/// 끝까지 같을 때만 5 저장(헤더는 지금 것, 최소 앱 버전은 저장이 올림). 볼트 폴더에 이미 있는 블롭은 바꾸지 않고, 그 파일이
/// 열리지 않으면(깨짐, 상한 초과, 링크) 합치기를 멈추지 않고 그 첨부를 결과의 `failed`에 더합니다.
///
/// # Errors
///
/// [`merged`]의 오류, 두 번째 읽기가 다르면 `backup_changed`(볼트 그대로, 스냅샷과 쓴 블롭이 남을 수 있음), 볼트 폴더의
/// 블롭을 읽는 OS 오류는 `save_failed`, 저장 오류는 `save::save`와 같습니다.
pub(crate) fn finish_import(
    dir: &VaultDir,
    open: &mut OpenVault,
    pending: PendingRestore,
    progress: Progress<'_>,
    save: &mut dyn FnMut(&VaultDir, &mut OpenVault, VaultBody) -> Result<(), CommandError>,
) -> Result<RestoreDone, CommandError> {
    let (source, opened, plan, _) = pending.take_ready(false)?;
    let next = merged(&open.body, &opened.body)?;
    let count = MergeCounts::of(&open.body, &next).total();
    dir.save_snapshot(&open.unlocked, &open.unlocked.body)
        .map_err(save_error)?;
    let referenced = Refs::collect(&open.unlocked.keys, &next);
    let current = &open.unlocked;
    let current_legacy = current
        .legacy_keys()
        .map_err(|_| CommandError::SaveFailed)?;
    let backup_legacy = opened
        .unlocked
        .legacy_keys()
        .map_err(|_| CommandError::BackupInvalid)?;
    // 볼트 폴더에 이미 있지만 열리지 않는 블롭(깨짐, 상한 초과, 링크): 바꾸지 않고 결과에 알립니다.
    let mut broken: Vec<BackupAttachment> = Vec::new();
    second_read(&source, &opened, &plan, progress, &mut |id, file, size| {
        if !referenced.sizes.contains_key(id) {
            return Ok(());
        }
        match dir.read_blob(id) {
            Ok(None) => {}
            Ok(Some(local)) => {
                let opens = open_blob_any(
                    (current, &current_legacy),
                    Some((&opened.unlocked, &backup_legacy)),
                    id,
                    size,
                    &local,
                )
                .is_ok();
                if !opens {
                    broken.push(referenced.owner(id));
                }
                return Ok(());
            }
            Err(CoreError::Io(_)) => return Err(CommandError::SaveFailed),
            Err(_) => {
                broken.push(referenced.owner(id));
                return Ok(());
            }
        }
        let head = file.key_ref();
        let kept = head == current.keys.key_ref()
            || next
                .legacy_keys()
                .get(&head.key_id)
                .is_some_and(|legacy| legacy.epoch == head.epoch);
        let file = if kept {
            file
        } else {
            // 백업의 옛 키가 지금 볼트에서 이미 정리됨. 두 번째 읽기가 바로 앞에서
            // 백업의 키로 열리는 것을 확인한 블롭이므로 실패하지 않고, 실패하면 묶음이 바뀐 것으로 봅니다.
            let plain = open_blob_with(&opened.unlocked, &backup_legacy, id, size, &file)
                .map_err(changed)?;
            current.keys.seal_blob(id, &plain).map_err(save_error)?
        };
        dir.write_blob(id, &file).map_err(save_error)
    })?;
    let mut failed = plan.failed;
    failed.extend(broken);
    failed.sort();
    save(dir, open, next)?;
    Ok(RestoreDone {
        kind: DoneKind::Merged,
        count,
        failed,
    })
}

/// 고른 항목을 열린 볼트에 가져옵니다(골라서 가져오기). `ids`는 화면이 보낸 사본의 항목 ID이고,
/// `install`·`now`는 새 쓰기의 설치 ID와 표시용 시각, `save`는 저장(`save::save`와 블롭 정리)입니다.
///
/// 순서: 고른 ID 확인 → 첨부마다 새 블롭 ID를 정하고 본문 사본에 고른 항목을 씀(`crate::pick`, 아직 쓰지 않음) → 바뀐
/// 것이 없으면 쓰지 않고 끝 → 병합 전 스냅샷 → 두 번째 읽기 중 고른 항목의 첨부만 백업의 키로 열어 지금 키로 새 ID에
/// 다시 봉인해 씀(남긴 사본은 볼트 폴더에서 다시 읽음) → 두 번째 읽기가 끝까지 같을 때만 저장(헤더는 지금 것, 최소 앱
/// 버전은 저장이 올림). 검증 때 열리지 않은 첨부는 파일 참조를 쓰지 않고 결과의 `failed`에 담습니다.
///
/// # Errors
///
/// 고른 ID가 틀리면 `invalid_argument`, 상한을 넘으면 `limit_exceeded`, 두 번째 읽기가 다르면 `backup_changed`(볼트
/// 그대로, 스냅샷과 쓴 블롭이 남을 수 있음), 저장 오류는 `save::save`와 같습니다.
#[expect(
    clippy::too_many_arguments,
    reason = "열린 볼트, 복원, 고른 ID, 쓰기의 설치·시각, 진행, 저장을 따로 받습니다(finish_import와 같은 꼴)"
)]
pub(crate) fn finish_pick(
    dir: &VaultDir,
    open: &mut OpenVault,
    pending: PendingRestore,
    ids: &[String],
    install: InstallId,
    now: u64,
    progress: Progress<'_>,
    save: &mut dyn FnMut(&VaultDir, &mut OpenVault, VaultBody) -> Result<(), CommandError>,
) -> Result<RestoreDone, CommandError> {
    let (source, opened, plan, _) = pending.take_ready(true)?;
    let picks = pick::parse_picks(ids, &opened.body)?;
    // 검증 때 열린 첨부만 다시 봉인합니다. 새 블롭 ID는 본문을 쓰기 전에 정합니다.
    let opens: BTreeSet<&BlobId> = plan
        .blobs
        .iter()
        .filter(|(_, o)| *o == Outcome::Opened)
        .map(|(id, _)| id)
        .collect();
    let blobs: BTreeMap<BlobId, BlobId> =
        pick::picked_blobs(&opened.unlocked.keys, &opened.body, &picks)
            .into_iter()
            .filter(|old| opens.contains(old))
            .map(|old| Ok((old, BlobId::random().map_err(|_| CommandError::SaveFailed)?)))
            .collect::<Result<_, CommandError>>()?;
    let mut next = open.body.clone();
    let writer = Writer {
        keys: &open.unlocked.keys,
        install,
        now,
    };
    let mut failed = pick::apply(
        &writer,
        &mut next,
        &opened.unlocked.keys,
        &opened.body,
        &picks,
        &blobs,
    )?;
    failed.sort();
    let done = RestoreDone {
        kind: DoneKind::Imported,
        count: picks.len(),
        failed,
    };
    if next == open.body {
        return Ok(done);
    }
    dir.save_snapshot(&open.unlocked, &open.unlocked.body)
        .map_err(save_error)?;
    let current = &open.unlocked;
    let current_legacy = current
        .legacy_keys()
        .map_err(|_| CommandError::SaveFailed)?;
    let backup_legacy = opened
        .unlocked
        .legacy_keys()
        .map_err(|_| CommandError::BackupInvalid)?;
    let theirs = (&opened.unlocked, &backup_legacy);
    // 남긴 사본의 첨부는 키 교체로 지금 키로 다시 봉인되었을 수 있습니다(검증과 같은 순서로 엶).
    let fallback = source.is_copy().then_some((current, &current_legacy));
    let mut reseal = |id: &BlobId, file: BlobFile, size: u64| -> Result<(), CommandError> {
        let Some(new) = blobs.get(id) else {
            return Ok(());
        };
        // 바로 앞에서(두 번째 읽기) 열리는 것을 확인한 블롭입니다. 열리지 않으면 바뀐 것으로 봅니다.
        let plain = open_blob_any(theirs, fallback, id, size, &file).map_err(changed)?;
        let sealed = current.keys.seal_blob(new, &plain).map_err(save_error)?;
        dir.write_blob(new, &sealed).map_err(save_error)
    };
    if source.is_copy() {
        let total = u32::try_from(blobs.len()).unwrap_or(u32::MAX);
        progress(0, total);
        for (done, old) in (1..).zip(blobs.keys()) {
            let size = plan
                .refs
                .sizes
                .get(old)
                .copied()
                .ok_or(CommandError::BackupChanged)?;
            let file = match dir.read_blob(old) {
                Ok(Some(file)) => file,
                Ok(None) => return Err(CommandError::BackupChanged),
                Err(error) => return Err(save_error(error)),
            };
            reseal(old, file, size)?;
            progress(done, total);
        }
    } else {
        second_read(&source, &opened, &plan, progress, &mut reseal)?;
    }
    save(dir, open, next)?;
    Ok(done)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod pick_tests;
