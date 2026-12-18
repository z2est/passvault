//! 골라서 가져오기.
//!
//! 자동으로 합칠 수 없는 사본(다른 볼트, 옛 키 세대, 기준선 이전 사본, 설치 ID 복제, 옛 키 충돌, 상한 초과)이나 사용자가
//! 고르기로 한 같은 볼트 백업에서, 사용자가 고른 항목만 지금 볼트에 **새 쓰기**(새 도트, 지금 키)로 넣습니다. 사본의 도트,
//! 삭제 기록, 확인 벡터는 가져오지 않습니다. 되돌리기와 같은 원리입니다. 흐름(사본 열기, 첨부 확인, 두 번째
//! 읽기, 저장)은 `crate::backup`이 맡고, 여기서는 목록과 본문 쓰기만 합니다. 디스크에 쓰지 않습니다.
//!
//! - **목록**([`rows`]): 사본의 현재 값이 있는 항목마다 공개 칸(종류, 제목, 파일 이름)과 지금 볼트에 대한 상태만 담습니다.
//!   비밀 칸은 비교에만 풀고 화면으로 보내지 않습니다("바꾸지 않음" 원칙). 상태는 CheckRow의 "왜
//!   선택되었거나 선택되지 않았는지"입니다. 볼트에 없는 항목만 미리 고릅니다.
//!   - `new`: 지금 볼트에 같은 ID의 항목이 없고, 지운 기록도 없으며, 지금 볼트가 사본의 그 항목 도트를 본 적이 없습니다.
//!   - `deleted`: 지금 볼트에 현재 값은 없지만 삭제 기록이 있거나, 지금 볼트의 `clock`이 사본의 그 항목 도트를 하나라도
//!     덮습니다(본 뒤에 지움. 혼자 쓰는 볼트의 정리로 삭제 기록이 사라진 경우 포함).
//!   - `same`: 지금 볼트의 항목과 종류, 칸, 값(비밀 칸은 풀어서 비교), 태그가 같습니다. 첨부는 블롭 ID와 크기로 견줍니다.
//!   - `vault_newer`: 다르고, 지금 볼트의 `clock`이 사본의 그 항목 도트를 모두 덮습니다(볼트가 사본의 값을 본 뒤 바꿈).
//!   - `differs`: 다르고, 사본에 지금 볼트가 보지 못한 도트가 있습니다(다른 곳에서 고친 사본, 같은 ID의 다른 볼트 항목).
//! - **쓰기**([`apply`]): 고른 항목마다 사본의 ID를 그대로 씁니다. 그래서 같은 사본을 다시 가져오면 항목이 늘지 않고
//!   (`same`이 되거나 같은 항목을 덮음) 항목 수 상한도 늘지 않습니다. 지금 볼트에 같은 ID의 항목이 있고 종류가 같으면 그
//!   항목을 사본의 값으로 맞춥니다(다른 칸은 새 도트로 쓰고, 사본에 없는 칸과 태그는 지우며, 같은 값은 쓰지 않음). 같은
//!   ID를 쓸 수 없으면(지운 기록이 남음, 종류가 다름) 새 ID로 만듭니다. 이 경우 다시 가져오면 또 새 항목이 됩니다.
//!   - 충돌한 칸(값이 여럿)은 도트 순 첫 값을 씁니다(목록·상세가 보이는 값, `vault_view`). 종류가 충돌한 항목도 종류
//!     레지스터의 도트 순 첫 값으로 씁니다([`kind_of`], 목록의 종류도 같음).
//!   - 첨부는 사본의 키로 연 평문을 지금 키로 **새 블롭 ID**에 다시 봉인한 것을 가리킵니다. 블롭 쓰기는
//!     `crate::backup`이 하고, 여기서는 그 대응표(`옛 ID → 새 ID`)로 파일 참조만 씁니다. 열지 못한 첨부는 파일 참조를
//!     쓰지 않고 결과의 `failed`에 담습니다. 이때 지금 볼트의 항목을 맞추는 중이면 이름·크기 칸도 쓰지 않고(옛 첨부와
//!     어긋나지 않게), 새로 만든 항목이면 무엇을 잃었는지 보이게 이름·크기 칸을 남깁니다.
//!   - `["file_size"]`는 사본의 글자를 옮기지 않고 파일 참조의 `size`로 10진수를 만듭니다. 사본에
//!     파일 참조가 없으면 사본의 값이 10진수일 때만 씁니다.
//!
//! # Security
//!
//! - 화면으로 가는 것은 [`PickRow`](공개 칸과 상태)뿐입니다. 사본의 비밀값은 비교와 다시 봉인하는 동안 core의 비밀 타입에만
//!   있습니다. 목록의 비밀값 비교는 `subtle`로 합니다.
//! - 고른 ID는 사본에 현재 값이 있는 항목이어야 하고 겹치면 안 됩니다(`invalid_argument`). 오류에는 고정 코드만 담습니다.

use std::collections::{BTreeMap, BTreeSet};

use passvault_core::{BlobId, EntryId, FieldPath, FieldValue, SecretString, VaultKeys};
use passvault_crdt::{
    CrdtError, Dot, Entry, EntryKind, FieldContent, MvRegister, VaultBody, VersionVector, paths,
};
use serde::Serialize;
use subtle::ConstantTimeEq;

use crate::backup::BackupAttachment;
use crate::commands::CommandError;
use crate::edit::{Writer, open_value};
use crate::save::crdt_error;
use crate::vault_view;

/// 한 번에 고를 수 있는 항목 수의 상한(볼트 항목 수 상한). isolation 훅도 같은 값을 봅니다.
pub(crate) const MAX_PICKS: usize = 20_000;

/// 사본의 항목이 지금 볼트에 대해 어떤지.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PickStatus {
    /// 볼트에 없는 항목. 미리 고릅니다.
    New,
    /// 볼트의 값과 다르고 사본에 볼트가 보지 못한 변경이 있습니다.
    Differs,
    /// 볼트의 값이 더 새롭습니다.
    VaultNewer,
    /// 볼트에서 지운 항목.
    Deleted,
    /// 볼트와 같은 항목.
    Same,
}

/// 고르기 목록의 한 줄(공개 칸과 상태만). `Debug`는 ID와 상태만 보입니다(제목·파일
/// 이름을 로그에 남기지 않음).
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PickRow {
    /// 사본의 항목 ID(16진 32자). `restore_import`에 그대로 돌려보냅니다.
    pub(crate) id: String,
    /// `login`, `env`, `file`, `note`. 종류가 섞인 항목(정상 사용에서는 없음)은 `None`입니다.
    pub(crate) kind: Option<&'static str>,
    pub(crate) title: Option<String>,
    pub(crate) file_name: Option<String>,
    pub(crate) status: PickStatus,
    /// 처음에 고른 채인지(볼트에 없는 항목만).
    pub(crate) picked: bool,
}

impl std::fmt::Debug for PickRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PickRow")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("status", &self.status)
            .field("picked", &self.picked)
            .finish_non_exhaustive()
    }
}

/// 항목의 현재 값이 쓴 도트(존재, 칸, 태그).
fn live_dots(entry: &Entry) -> impl Iterator<Item = &Dot> {
    entry
        .kind_register()
        .values()
        .map(|(dot, _)| dot)
        .chain(
            entry
                .fields()
                .flat_map(|(_, r)| r.values().map(|(dot, _)| dot)),
        )
        .chain(entry.tag_dots().flat_map(|(_, dots)| dots.keys()))
}

/// 비교에 쓰는 칸 값 하나. 비밀값은 core 비밀 타입에 둡니다.
enum Plain {
    Text(String),
    Secret(SecretString),
    File(BlobId, u64),
}

impl Plain {
    fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Text(a), Self::Text(b)) => a == b,
            (Self::Secret(a), Self::Secret(b)) => secrets_equal(a, b),
            (Self::File(a, n), Self::File(b, m)) => a == b && n == m,
            _ => false,
        }
    }
}

/// 두 비밀값이 같은지(상수 시간).
fn secrets_equal(a: &SecretString, b: &SecretString) -> bool {
    a.expose(|a| b.expose(|b| bool::from(a.as_bytes().ct_eq(b.as_bytes()))))
}

/// 칸 하나의 값을 모두 풉니다(도트 순). 하나라도 열지 못하면 `None`입니다.
fn plain_values(
    keys: &VaultKeys,
    id: EntryId,
    path: &FieldPath,
    register: &MvRegister<FieldContent>,
) -> Option<Vec<Plain>> {
    register
        .values()
        .map(|(dot, value)| match &value.value {
            FieldContent::Text(text) => Some(Plain::Text(text.clone())),
            FieldContent::Sealed(_) => match open_value(keys, id, path, *dot, value).ok()? {
                FieldValue::Secret(secret) => Some(Plain::Secret(secret)),
                FieldValue::File { blob_id, size } => Some(Plain::File(blob_id, size)),
            },
        })
        .collect()
}

/// 두 값 목록이 순서와 상관없이 같은지(충돌한 칸은 값이 여럿).
fn same_values(a: &[Plain], b: &[Plain]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut used = vec![false; b.len()];
    a.iter().all(|x| {
        let found = b
            .iter()
            .enumerate()
            .find(|(i, y)| !used[*i] && x.same(y))
            .map(|(i, _)| i);
        found.inspect(|i| used[*i] = true).is_some()
    })
}

/// 사본과 지금 볼트의 두 항목이 같은 내용인지(종류, 칸과 값, 태그). 값을 열지 못하면 다르다고 봅니다.
fn same_content(
    theirs: (&VaultKeys, EntryId, &Entry),
    ours: (&VaultKeys, EntryId, &Entry),
) -> bool {
    let (their_keys, their_id, their_entry) = theirs;
    let (our_keys, our_id, our_entry) = ours;
    // 같은 키 세대의 같은 항목 기록이면 풀지 않아도 같습니다(같은 볼트 백업의 대부분).
    if their_keys.key_ref() == our_keys.key_ref() && their_entry == our_entry {
        return true;
    }
    if their_entry.kind() != our_entry.kind()
        || !their_entry.tags().eq(our_entry.tags())
        || !their_entry
            .fields()
            .map(|(p, _)| p)
            .eq(our_entry.fields().map(|(p, _)| p))
    {
        return false;
    }
    their_entry
        .fields()
        .zip(our_entry.fields())
        .all(|((path, theirs), (_, ours))| {
            match (
                plain_values(their_keys, their_id, path, theirs),
                plain_values(our_keys, our_id, path, ours),
            ) {
                (Some(a), Some(b)) => same_values(&a, &b),
                _ => false,
            }
        })
}

/// 사본 항목 하나의 상태(모듈 문서).
fn status(
    clock: &VersionVector,
    deleted: &BTreeSet<EntryId>,
    theirs: (&VaultKeys, EntryId, &Entry),
    ours: (&VaultKeys, Option<&Entry>),
) -> PickStatus {
    let (_, id, entry) = theirs;
    let (our_keys, our_entry) = ours;
    match our_entry {
        None if deleted.contains(&id) || live_dots(entry).any(|dot| clock.contains(dot)) => {
            PickStatus::Deleted
        }
        None => PickStatus::New,
        Some(ours) if same_content(theirs, (our_keys, id, ours)) => PickStatus::Same,
        Some(_) if live_dots(entry).all(|dot| clock.contains(dot)) => PickStatus::VaultNewer,
        Some(_) => PickStatus::Differs,
    }
}

/// 고르기 목록을 만듭니다. 상태 순(볼트에 없는 항목, 다른 값, 볼트가 더 새로움, 지운 항목, 같은 항목), 같으면 제목,
/// 그다음 ID 순입니다.
pub(crate) fn rows(
    their_keys: &VaultKeys,
    theirs: &VaultBody,
    our_keys: &VaultKeys,
    ours: &VaultBody,
) -> Vec<PickRow> {
    let deleted: BTreeSet<EntryId> = ours.tombstones().map(|(id, _)| *id).collect();
    let [title, file_name] = [paths::title(), paths::file_name()];
    let mut rows: Vec<PickRow> = theirs
        .entries()
        .map(|(id, entry)| {
            let status = status(
                ours.clock(),
                &deleted,
                (their_keys, *id, entry),
                (our_keys, ours.entry(id)),
            );
            PickRow {
                id: id.to_hex(),
                kind: kind_of(entry).map(EntryKind::as_str),
                title: vault_view::owned_text(entry, &title),
                file_name: vault_view::owned_text(entry, &file_name),
                status,
                picked: status == PickStatus::New,
            }
        })
        .collect();
    // 16진 ID의 순서는 ID의 순서와 같습니다.
    rows.sort_by(|a, b| (a.status, &a.title, &a.id).cmp(&(b.status, &b.title, &b.id)));
    rows
}

/// 화면이 보낸 고른 ID를 읽습니다. 비었거나, 상한을 넘거나, 겹치거나, 사본에 현재 값이 있는 항목이 아니면
/// `invalid_argument`입니다.
pub(crate) fn parse_picks(
    ids: &[String],
    theirs: &VaultBody,
) -> Result<Vec<EntryId>, CommandError> {
    if ids.is_empty() || ids.len() > MAX_PICKS {
        return Err(CommandError::InvalidArgument);
    }
    let mut seen = BTreeSet::new();
    ids.iter()
        .map(|hex| {
            let id = vault_view::entry_id(hex)?;
            if !seen.insert(id) || theirs.entry(&id).is_none() {
                return Err(CommandError::InvalidArgument);
            }
            Ok(id)
        })
        .collect()
}

/// 고른 항목들이 가리키는 첨부(쓸 파일 칸 값, 도트 순 첫 값)의 블롭 ID를 모읍니다. 열지 못한 파일 칸은 뺍니다.
pub(crate) fn picked_blobs(
    their_keys: &VaultKeys,
    theirs: &VaultBody,
    picks: &[EntryId],
) -> BTreeSet<BlobId> {
    let path = paths::file();
    picks
        .iter()
        .filter_map(|id| {
            let (dot, value) = theirs.entry(id)?.field(&path)?.values().next()?;
            match open_value(their_keys, *id, &path, *dot, value) {
                Ok(FieldValue::File { blob_id, .. }) => Some(blob_id),
                _ => None,
            }
        })
        .collect()
}

/// 고른 항목을 지금 볼트의 본문 사본 `next`에 씁니다(모듈 문서 "쓰기"). `blobs`는 다시 봉인한 첨부의 `옛 ID → 새 ID`
/// 입니다. 파일 참조를 쓰지 못한 항목의 첨부를 돌려줍니다.
///
/// # Errors
///
/// 상한을 넘으면 `limit_exceeded`, 사본의 값을 열지 못하면 `backup_invalid`, 그 밖의 쓰기 오류는 `save_failed`입니다.
pub(crate) fn apply(
    w: &Writer<'_>,
    next: &mut VaultBody,
    their_keys: &VaultKeys,
    theirs: &VaultBody,
    picks: &[EntryId],
    blobs: &BTreeMap<BlobId, BlobId>,
) -> Result<Vec<BackupAttachment>, CommandError> {
    let mut failed = Vec::new();
    let [file_path, file_name, file_size] = [paths::file(), paths::file_name(), paths::file_size()];
    for their_id in picks {
        let entry = theirs
            .entry(their_id)
            .ok_or(CommandError::InvalidArgument)?;
        let kind = kind_of(entry).ok_or(CommandError::BackupInvalid)?;
        let (id, matching) = target(w, next, *their_id, kind)?;
        // 사본에 없는 칸은 지웁니다(같은 ID의 항목을 맞출 때).
        let stale: Vec<FieldPath> = next
            .entry(&id)
            .map(|ours| {
                ours.fields()
                    .map(|(p, _)| p)
                    .filter(|p| entry.field(p).is_none())
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        for path in &stale {
            w.remove(next, id, path)?;
        }
        // 파일 참조(있으면)를 먼저 씁니다. 그 결과로 이름·크기 칸을 정합니다.
        let file = match entry.field(&file_path).and_then(|r| r.values().next()) {
            Some((dot, value)) => match open_value(their_keys, *their_id, &file_path, *dot, value)
                .map_err(|_| CommandError::BackupInvalid)?
            {
                FieldValue::File { blob_id, size } => {
                    let written = blobs.get(&blob_id).copied();
                    match written {
                        Some(new) => w.sealed(
                            next,
                            id,
                            &file_path,
                            &FieldValue::File { blob_id: new, size },
                        )?,
                        None => failed.push(BackupAttachment::of(theirs, their_id)),
                    }
                    Some((size, written.is_some()))
                }
                // 파일 칸의 값은 파일 참조뿐입니다(crdt의 칸 분류).
                FieldValue::Secret(_) => return Err(CommandError::BackupInvalid),
            },
            None => None,
        };
        // 첨부를 옮기지 못한 채 지금 볼트의 항목을 맞추는 중이면 이름·크기 칸은 그대로 둡니다.
        let keep_file_text = matching && file.is_some_and(|(_, written)| !written);
        for (path, register) in entry.fields() {
            if *path == file_path {
                continue;
            }
            let Some((dot, value)) = register.values().next() else {
                continue;
            };
            if keep_file_text && (*path == file_name || *path == file_size) {
                continue;
            }
            if let FieldContent::Text(text) = &value.value {
                if *path == file_size {
                    match file {
                        Some((size, _)) => w.text(next, id, path, &size.to_string())?,
                        None if is_decimal(text) => w.text(next, id, path, text)?,
                        None => {}
                    }
                } else {
                    w.text(next, id, path, text)?;
                }
                continue;
            }
            match open_value(their_keys, *their_id, path, *dot, value)
                .map_err(|_| CommandError::BackupInvalid)?
            {
                // 같은 값이면 쓰지 않고, 빈 값도 값입니다(환경변수 `EMPTY=''`).
                FieldValue::Secret(secret) => w.env_value(next, id, path, secret)?,
                // 파일 참조는 `["file"]`에만 있습니다(위에서 씀).
                FieldValue::File { .. } => return Err(CommandError::BackupInvalid),
            }
        }
        sync_tags(w, next, id, entry)?;
    }
    Ok(failed)
}

/// 쓸 항목의 ID와 지금 볼트의 항목을 맞추는지(`true`): 사본의 ID로 지금 볼트에 같은 종류의 항목이 있으면 그 항목, 없으면
/// 그 ID로 만들고, 그 ID를 쓸 수 없으면(지운 기록이 남음, 종류가 다름) 새 ID로 만듭니다.
fn target(
    w: &Writer<'_>,
    next: &mut VaultBody,
    id: EntryId,
    kind: EntryKind,
) -> Result<(EntryId, bool), CommandError> {
    match next.entry(&id).map(Entry::kind) {
        Some(Some(ours)) if ours == kind => return Ok((id, true)),
        Some(_) => return Ok((w.create(next, kind)?, false)),
        None => {}
    }
    match next.create_entry(id, kind, w.install, w.now, &w.keys.content_hasher()) {
        Ok(()) => Ok((id, false)),
        Err(CrdtError::EntryExists) => Ok((w.create(next, kind)?, false)),
        Err(error) => Err(crdt_error(error)),
    }
}

/// 항목 종류. 종류가 충돌했으면(값이 여럿) 종류 레지스터의 도트 순 첫 값입니다(충돌한 칸과 같은 규칙).
fn kind_of(entry: &Entry) -> Option<EntryKind> {
    entry.kind().or_else(|| {
        entry
            .kind_register()
            .values()
            .next()
            .map(|(_, v)| v.value.kind)
    })
}

/// `["file_size"]`에 쓸 수 있는 값인지: 앞자리 0이 없는 10진수, `2^53 - 1` 이하(crdt의 쓰기 규칙).
fn is_decimal(value: &str) -> bool {
    const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
    value.bytes().all(|b| b.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'))
        && value.parse::<u64>().is_ok_and(|n| n <= MAX_SAFE_INTEGER)
}

/// 태그를 사본의 것으로 맞춥니다(없는 것은 더하고 남는 것은 지움).
fn sync_tags(
    w: &Writer<'_>,
    next: &mut VaultBody,
    id: EntryId,
    theirs: &Entry,
) -> Result<(), CommandError> {
    let wanted: BTreeSet<&str> = theirs.tags().collect();
    let have: BTreeSet<String> = next
        .entry(&id)
        .map(|e| e.tags().map(str::to_owned).collect())
        .unwrap_or_default();
    for tag in have.iter().filter(|t| !wanted.contains(t.as_str())) {
        next.remove_tag(id, tag, w.install).map_err(crdt_error)?;
    }
    for tag in wanted.iter().filter(|t| !have.contains(**t)) {
        next.add_tag(id, tag, w.install, w.now, &w.keys.content_hasher())
            .map_err(crdt_error)?;
    }
    Ok(())
}
