//! 열린 볼트의 본문 쓰기: 항목 추가·편집, 삭제, 충돌 해결.
//!
//! 판단은 모두 여기서 하고 화면은 결과만 받습니다. 이 모듈은 본문(`VaultBody`)의 사본만 고치고 디스크에 쓰지
//! 않습니다. 저장은 `crate::save`가 합니다. Tauri에 기대지 않아 테스트가 열린 볼트의 키와 본문으로 돌립니다.
//!
//! - **바꾼 칸만 씁니다**: 화면은 처음 보인 값에서 바뀐 칸만 보내고, 그대로인 칸은 `null`입니다. 받은 값이 지금
//!   값과 같으면(충돌하지 않은 칸) 새 도트를 쓰지 않습니다. 그래서 편집을 열고 저장만 해도 기록이 늘지 않고, 손대지
//!   않은 충돌 칸을 조용히 한쪽으로 정하지 않습니다.
//! - **비밀 칸**: 화면은 편집을 열 때 기존 비밀값을 받지 않습니다. 새 값을 친 칸만 보내고
//!   빈 문자열은 칸 지우기입니다. 값은 core `seal_field`가 새 도트로 봉인합니다.
//! - **환경변수**: 화면이 보낸 목록이 저장 뒤의 변수 전체입니다. 이름만 바꾼 변수는 옛 값을 Rust에서 풀어 새 이름으로
//!   다시 봉인하고, 목록에 없는 변수는 지웁니다. 붙여 넣은 `.env`는 core `parse_import_text`로 나눠 같은 이름을 새
//!   값으로 바꿉니다.
//! - **충돌 해결**([`resolve`]): 고른 값 하나를 새 도트로 다시 써서 그 칸의 값 모두를 덮습니다(crdt
//!   `set_text`·`set_sealed`). 비밀 칸은 고른 값을 풀어 새 도트로 다시 봉인합니다.
//!
//! # Security
//!
//! - 화면이 보낸 비밀값은 [`SecretText`]에 두고 버릴 때 지웁니다. 봉인할 때는 `SecretString`으로 옮깁니다(받은
//!   버퍼를 지움). Tauri가 IPC 메시지를 풀며 만든 사본과 WebView의 입력 값은 지울 수 없습니다(마스터 비밀번호와
//!   같은 한계).
//! - 결과·오류에 비밀값, 제목, 칸 이름을 담지 않습니다. 오류는 고정 코드뿐입니다.

use std::collections::BTreeSet;

use passvault_core::{
    BlobId, EntryId, EnvVarCandidate, FieldContext, FieldPath, FieldValue, ImportCandidate,
    InstallId, SecretBytes, SecretString, VaultKeys, parse_import_text, validate_env_name,
};
use passvault_crdt::{
    CrdtError, Dot, Dotted, EntryKind, FieldClass, FieldContent, VaultBody, paths,
};
use serde::Deserialize;
use zeroize::Zeroize;

use crate::commands::CommandError;
use crate::save::save_error;
use crate::vault_view;

/// 화면이 보낸 비밀값(비밀번호, 메모, 환경변수 값, 붙여 넣은 `.env`). `Debug`가 없고 버릴 때 지웁니다.
#[derive(Deserialize)]
#[serde(transparent)]
pub(crate) struct SecretText(String);

impl SecretText {
    /// 받은 버퍼를 `SecretString`으로 옮기고 지웁니다.
    fn take(&mut self) -> SecretString {
        SecretString::copy_from(&mut self.0)
    }

    /// 받은 버퍼를 `SecretBytes`로 옮기고 지웁니다(가져오기·`.env` 붙여넣기의 입력).
    pub(crate) fn take_bytes(&mut self) -> SecretBytes {
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        SecretBytes::copy_from(&mut bytes)
    }

    #[cfg(test)]
    pub(crate) fn new(text: &str) -> Self {
        Self(text.to_owned())
    }
}

impl Drop for SecretText {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// 항목 종류(화면 문자열).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum KindName {
    Login,
    Env,
    Note,
    File,
}

impl KindName {
    fn kind(self) -> EntryKind {
        match self {
            Self::Login => EntryKind::Login,
            Self::Env => EntryKind::Env,
            Self::Note => EntryKind::Note,
            Self::File => EntryKind::File,
        }
    }
}

/// 환경변수 하나.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct EnvVarEdit {
    /// 저장 뒤의 이름.
    name: String,
    /// 이 줄이 처음 보인 변수의 이름. 새로 더한 줄은 `None`입니다.
    from: Option<String>,
    /// 새 값. `None`이면 `from` 변수의 값을 그대로 씁니다(이름만 바꿨거나 그대로).
    value: Option<SecretText>,
}

/// 항목 하나의 추가·편집. 칸마다 `None`은 "바꾸지 않음"입니다. 공개 칸과 비밀 칸의 빈
/// 문자열은 칸 지우기입니다. `Debug`가 없습니다.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct EntryEdit {
    /// 고칠 항목. `None`이면 새 항목입니다.
    pub(crate) id: Option<String>,
    pub(crate) kind: KindName,
    pub(crate) title: Option<String>,
    /// 저장 뒤의 태그 전체.
    pub(crate) tags: Option<Vec<String>>,
    pub(crate) username: Option<String>,
    pub(crate) url: Option<String>,
    pub(crate) password: Option<SecretText>,
    pub(crate) notes: Option<SecretText>,
    /// 저장 뒤의 환경변수 전체(환경변수 항목).
    pub(crate) vars: Option<Vec<EnvVarEdit>>,
    /// 붙여 넣은 `.env`(환경변수 항목). 목록을 적용한 뒤 같은 이름을 새 값으로 바꿉니다.
    pub(crate) env_paste: Option<SecretText>,
    /// "파일 고르기"로 읽어 둔 첨부를 이 항목의 파일로 씁니다(파일 항목).
    pub(crate) file: bool,
}

#[cfg(test)]
impl EntryEdit {
    /// 저장 비용 측정용: 비밀번호 하나를 쓰는 로그인 편집.
    pub(crate) fn for_cost_test(id: EntryId) -> Self {
        Self {
            id: Some(id.to_hex()),
            kind: KindName::Login,
            title: None,
            tags: None,
            username: None,
            url: None,
            password: Some(SecretText::new("test-password-0001")),
            notes: None,
            vars: None,
            env_paste: None,
            file: false,
        }
    }
}

/// 저장할 첨부의 참조(블롭은 저장 전에 따로 씀, `crate::save`).
pub(crate) struct FileRef<'a> {
    pub(crate) blob_id: BlobId,
    pub(crate) size: u64,
    pub(crate) name: &'a str,
}

/// 한 번의 쓰기에 쓰는 키, 설치, 시각입니다.
pub(crate) struct Writer<'k> {
    pub(crate) keys: &'k VaultKeys,
    pub(crate) install: InstallId,
    /// 표시용 시각(유닉스 초).
    pub(crate) now: u64,
}

/// crdt 오류를 화면 코드로 바꿉니다.
fn crdt_error(error: CrdtError) -> CommandError {
    match error {
        CrdtError::LimitExceeded(_) => CommandError::LimitExceeded,
        CrdtError::NoEntry | CrdtError::NoField => CommandError::EntryMissing,
        CrdtError::InvalidValue
        | CrdtError::PathNotAllowed
        | CrdtError::WrongClass
        | CrdtError::KindUnknown
        | CrdtError::EntryExists => CommandError::InvalidArgument,
        _ => CommandError::SaveFailed,
    }
}

impl Writer<'_> {
    /// 새 항목을 만듭니다(편집의 새 항목, 메모장 가져오기).
    pub(crate) fn create(
        &self,
        body: &mut VaultBody,
        kind: EntryKind,
    ) -> Result<EntryId, CommandError> {
        let id = EntryId::random().map_err(|_| CommandError::SaveFailed)?;
        body.create_entry(
            id,
            kind,
            self.install,
            self.now,
            &self.keys.content_hasher(),
        )
        .map_err(crdt_error)?;
        Ok(id)
    }

    /// 공개 칸에 씁니다. 빈 값은 칸 지우기입니다. 지금 값(충돌하지 않음)과 같으면 쓰지 않습니다.
    pub(crate) fn text(
        &self,
        body: &mut VaultBody,
        id: EntryId,
        path: &FieldPath,
        value: &str,
    ) -> Result<(), CommandError> {
        if value.is_empty() {
            return self.remove(body, id, path);
        }
        let current = vault_view::single(body, &id, path).ok();
        if current.and_then(|(_, v)| v.value.as_text()) == Some(value) {
            return Ok(());
        }
        let dot = body.next_dot(self.install).map_err(crdt_error)?;
        body.set_text(id, path, dot, value, self.now, &self.keys.content_hasher())
            .map_err(crdt_error)
    }

    /// 비밀 칸·파일 참조에 봉인해 씁니다(골라서 가져오기도 씀, `crate::pick`).
    pub(crate) fn sealed(
        &self,
        body: &mut VaultBody,
        id: EntryId,
        path: &FieldPath,
        value: &FieldValue,
    ) -> Result<(), CommandError> {
        let dot = body.next_dot(self.install).map_err(crdt_error)?;
        let install = dot.install();
        let ctx = FieldContext {
            entry_id: &id,
            path,
            dot_install: &install,
            dot_counter: dot.counter(),
        };
        let (sealed, hash) = self.keys.seal_field(&ctx, value).map_err(save_error)?;
        body.set_sealed(
            id,
            path,
            dot,
            hash,
            sealed,
            self.now,
            &self.keys.content_hasher(),
        )
        .map_err(crdt_error)
    }

    /// 비밀 칸에 새 값을 씁니다. 빈 값은 칸 지우기입니다. 지금 값(충돌하지 않음)과 같으면 쓰지 않습니다(편집 화면에서
    /// "보기"로 불러온 값을 그대로 저장한 경우).
    pub(crate) fn secret(
        &self,
        body: &mut VaultBody,
        id: EntryId,
        path: &FieldPath,
        value: SecretString,
    ) -> Result<(), CommandError> {
        if value.expose(str::is_empty) {
            return self.remove(body, id, path);
        }
        if let Some(current) = self.current_secret(body, id, path)?
            && current.expose(|old| value.expose(|new| old == new))
        {
            return Ok(());
        }
        self.sealed(body, id, path, &FieldValue::Secret(value))
    }

    /// 환경변수 값을 씁니다. 빈 값도 변수이므로(`EMPTY=''`) 칸을 지우지 않고 빈 값을 봉인합니다.
    pub(crate) fn env_value(
        &self,
        body: &mut VaultBody,
        id: EntryId,
        path: &FieldPath,
        value: SecretString,
    ) -> Result<(), CommandError> {
        if value.expose(str::is_empty) {
            self.sealed(body, id, path, &FieldValue::Secret(value))
        } else {
            self.secret(body, id, path, value)
        }
    }

    /// 칸의 지금 비밀값(값이 하나일 때). 칸이 없거나 충돌하면 `None`입니다.
    fn current_secret(
        &self,
        body: &VaultBody,
        id: EntryId,
        path: &FieldPath,
    ) -> Result<Option<SecretString>, CommandError> {
        let Ok((dot, value)) = vault_view::single(body, &id, path) else {
            return Ok(None);
        };
        match open_value(self.keys, id, path, dot, value)? {
            FieldValue::Secret(secret) => Ok(Some(secret)),
            FieldValue::File { .. } => Err(CommandError::InvalidArgument),
        }
    }

    /// 칸을 지웁니다. 없으면 아무것도 하지 않습니다.
    pub(crate) fn remove(
        &self,
        body: &mut VaultBody,
        id: EntryId,
        path: &FieldPath,
    ) -> Result<(), CommandError> {
        match body.remove_field(id, path, self.install) {
            Ok(()) | Err(CrdtError::NoField) => Ok(()),
            Err(error) => Err(crdt_error(error)),
        }
    }
}

/// 봉인된 값 하나를 엽니다. 공개 칸이면 `invalid_argument`, 열지 못하면 `vault_unreadable`입니다.
pub(crate) fn open_value(
    keys: &VaultKeys,
    id: EntryId,
    path: &FieldPath,
    dot: Dot,
    value: &Dotted<FieldContent>,
) -> Result<FieldValue, CommandError> {
    let FieldContent::Sealed(sealed) = &value.value else {
        return Err(CommandError::InvalidArgument);
    };
    vault_view::open(keys, &id, path, dot, &value.hash, sealed)
        .map_err(|_| CommandError::VaultUnreadable)
}

/// 이 종류에 없는 칸을 보냈는지 봅니다.
fn check_kind_fields(edit: &EntryEdit) -> Result<(), CommandError> {
    let login = edit.kind == KindName::Login;
    let env = edit.kind == KindName::Env;
    let ok = (login || (edit.username.is_none() && edit.url.is_none() && edit.password.is_none()))
        && (matches!(edit.kind, KindName::Login | KindName::Note) || edit.notes.is_none())
        && (env || (edit.vars.is_none() && edit.env_paste.is_none()))
        && (edit.kind == KindName::File || !edit.file);
    if ok {
        Ok(())
    } else {
        Err(CommandError::InvalidArgument)
    }
}

/// 항목 하나를 만들거나 고칩니다(`vault_save_entry`). `file`은 새로 고른 첨부의 참조이고, `edit.file`이 참일 때만
/// 씁니다. 고친 항목의 ID를 돌려줍니다. 실패하면 `body`가 중간까지 바뀌었을 수 있으므로 호출한 쪽은 사본을 버립니다.
///
/// # Errors
///
/// 항목 ID 형식이 틀리거나, 종류가 다르거나, 종류에 없는 칸을 보냈거나, 환경변수 이름이 규칙에 맞지 않거나 겹치면
/// `invalid_argument`, 붙여 넣은 `.env`에 변수가 아닌 줄이 있으면 `env_paste_invalid`, 고칠 항목·옮길 변수가 없으면
/// `entry_missing`, 상한을 넘으면 `limit_exceeded`, 옛 값을 열지 못하면 `vault_unreadable`입니다.
pub(crate) fn apply(
    w: &Writer<'_>,
    body: &mut VaultBody,
    edit: &mut EntryEdit,
    file: Option<FileRef<'_>>,
) -> Result<EntryId, CommandError> {
    check_kind_fields(edit)?;
    let kind = edit.kind.kind();
    let id = match &edit.id {
        Some(hex) => {
            let id = crate::vault_view::entry_id(hex)?;
            let entry = body.entry(&id).ok_or(CommandError::EntryMissing)?;
            if entry.kind() != Some(kind) {
                return Err(CommandError::InvalidArgument);
            }
            id
        }
        None => {
            if kind == EntryKind::File && file.is_none() {
                return Err(CommandError::InvalidArgument);
            }
            w.create(body, kind)?
        }
    };
    if let Some(title) = &edit.title {
        w.text(body, id, &paths::title(), title)?;
    }
    if let Some(tags) = &edit.tags {
        apply_tags(w, body, id, tags)?;
    }
    if let Some(username) = &edit.username {
        w.text(body, id, &paths::username(), username)?;
    }
    if let Some(url) = &edit.url {
        w.text(body, id, &paths::url(), url)?;
    }
    if let Some(password) = &mut edit.password {
        w.secret(body, id, &paths::password(), password.take())?;
    }
    if let Some(notes) = &mut edit.notes {
        w.secret(body, id, &paths::notes(), notes.take())?;
    }
    if let Some(vars) = &mut edit.vars {
        apply_vars(w, body, id, vars)?;
    }
    if let Some(paste) = &mut edit.env_paste {
        apply_paste(w, body, id, paste)?;
    }
    if edit.file {
        let file = file.ok_or(CommandError::InvalidArgument)?;
        let value = FieldValue::File {
            blob_id: file.blob_id,
            size: file.size,
        };
        w.sealed(body, id, &paths::file(), &value)?;
        w.text(body, id, &paths::file_name(), file.name)?;
        w.text(body, id, &paths::file_size(), &file.size.to_string())?;
    }
    Ok(id)
}

/// 태그를 `tags`(저장 뒤 전체)로 맞춥니다. 빈 태그는 `invalid_argument`입니다.
fn apply_tags(
    w: &Writer<'_>,
    body: &mut VaultBody,
    id: EntryId,
    tags: &[String],
) -> Result<(), CommandError> {
    if tags.iter().any(String::is_empty) {
        return Err(CommandError::InvalidArgument);
    }
    let current: Vec<String> = body
        .entry(&id)
        .ok_or(CommandError::EntryMissing)?
        .tags()
        .filter(|tag| !tags.iter().any(|t| t == tag))
        .map(str::to_owned)
        .collect();
    for tag in current {
        body.remove_tag(id, &tag, w.install).map_err(crdt_error)?;
    }
    for tag in tags {
        body.add_tag(id, tag, w.install, w.now, &w.keys.content_hasher())
            .map_err(crdt_error)?;
    }
    Ok(())
}

/// 환경변수 칸의 경로. 이름이 규칙에 맞지 않으면 `invalid_argument`입니다.
fn env_path(name: &str) -> Result<FieldPath, CommandError> {
    validate_env_name(name).map_err(|_| CommandError::InvalidArgument)?;
    paths::env(name).map_err(|_| CommandError::InvalidArgument)
}

/// 환경변수를 `vars`(저장 뒤 전체)로 맞춥니다.
///
/// 1. 이름과 `from`이 규칙에 맞고 서로 겹치지 않는지, `from`이 있는 변수인지 먼저 봅니다(바꾸기 전에 실패).
/// 2. 이름만 바꾼 변수의 옛 값을 모두 풀어 둡니다(옛 칸을 지우기 전에).
/// 3. 목록의 이름에 없는 변수를 지웁니다.
/// 4. 새 값이나 옮길 값을 씁니다. 이름도 값도 그대로인 변수는 쓰지 않습니다.
fn apply_vars(
    w: &Writer<'_>,
    body: &mut VaultBody,
    id: EntryId,
    vars: &mut [EnvVarEdit],
) -> Result<(), CommandError> {
    let entry = body.entry(&id).ok_or(CommandError::EntryMissing)?;
    let existing: Vec<String> = entry
        .fields()
        .filter(|(path, _)| vault_view::is_env(path))
        .filter_map(|(path, _)| path.parts().get(1).cloned())
        .collect();
    let mut names = Vec::with_capacity(vars.len());
    let mut froms = Vec::new();
    for var in vars.iter() {
        env_path(&var.name)?;
        if names.contains(&var.name.as_str()) {
            return Err(CommandError::InvalidArgument);
        }
        names.push(var.name.as_str());
        match &var.from {
            Some(from) => {
                if froms.contains(&from.as_str()) {
                    return Err(CommandError::InvalidArgument);
                }
                if !existing.contains(from) {
                    return Err(CommandError::EntryMissing);
                }
                froms.push(from.as_str());
            }
            None if var.value.is_none() => return Err(CommandError::InvalidArgument),
            None => {}
        }
    }
    // 2. 이름만 바꾼 변수의 옛 값(충돌한 변수는 고르기 전에 옮길 수 없음).
    let mut moved: Vec<Option<SecretString>> = Vec::with_capacity(vars.len());
    for var in vars.iter() {
        moved.push(match (&var.from, &var.value) {
            (Some(from), None) if *from != var.name => {
                let path = env_path(from)?;
                Some(
                    w.current_secret(body, id, &path)?
                        .ok_or(CommandError::InvalidArgument)?,
                )
            }
            _ => None,
        });
    }
    // 3. 목록에 없는 이름의 변수를 지웁니다.
    for name in &existing {
        if !names.contains(&name.as_str()) {
            w.remove(body, id, &env_path(name)?)?;
        }
    }
    // 4. 새 값과 옮긴 값을 씁니다.
    for (var, moved) in vars.iter_mut().zip(moved) {
        let path = env_path(&var.name)?;
        let value = match (var.value.as_mut(), moved) {
            (Some(value), _) => value.take(),
            (None, Some(value)) => value,
            (None, None) => continue,
        };
        w.env_value(body, id, &path, value)?;
    }
    Ok(())
}

/// 붙여 넣은 `.env`를 나눠 같은 이름은 새 값으로 바꾸고 없는 이름은 더합니다. 빈 줄과 주석(`#`)은 건너뜁니다.
/// 변수가 아닌 줄이 하나라도 있으면 아무것도 쓰지 않고 `env_paste_invalid`입니다(입력 크기·글자 오류 포함).
fn apply_paste(
    w: &Writer<'_>,
    body: &mut VaultBody,
    id: EntryId,
    paste: &mut SecretText,
) -> Result<(), CommandError> {
    let input = paste.take_bytes();
    let candidates = parse_import_text(&input).map_err(|_| CommandError::EnvPasteInvalid)?;
    let mut vars = Vec::new();
    for candidate in candidates {
        match candidate {
            ImportCandidate::Env(env) => vars.extend(env.vars),
            // 주석만 있는 줄 묶음(`.env` 머리의 설명 등)은 건너뜁니다.
            ImportCandidate::Unrecognized(lines) if lines.text.expose(only_comments) => {}
            _ => return Err(CommandError::EnvPasteInvalid),
        }
    }
    write_env_vars(w, body, id, vars)
}

/// core가 나눈 환경변수를 씁니다. 같은 이름은 새 값으로 바꾸고 없는 이름은 더합니다(`.env` 붙여넣기, 메모장 가져오기).
pub(crate) fn write_env_vars(
    w: &Writer<'_>,
    body: &mut VaultBody,
    id: EntryId,
    vars: Vec<EnvVarCandidate>,
) -> Result<(), CommandError> {
    for var in vars {
        let path = var.name.expose(env_path)?;
        w.env_value(body, id, &path, var.value)?;
    }
    Ok(())
}

/// 모든 줄이 주석(`#`으로 시작)입니다.
fn only_comments(text: &str) -> bool {
    text.lines().all(|line| line.trim_start().starts_with('#'))
}

/// 항목을 지웁니다(`vault_delete_entry`). 없으면 `entry_missing`입니다.
pub(crate) fn delete(
    w: &Writer<'_>,
    body: &mut VaultBody,
    id: EntryId,
) -> Result<(), CommandError> {
    body.delete_entry(id, w.install, &w.keys.content_hasher())
        .map_err(crdt_error)
}

/// 충돌한 칸에서 고른 값(`chosen` 도트)을 새 도트로 다시 써서 칸의 값 모두를 덮습니다(`vault_resolve`).
///
/// # Errors
///
/// 칸이 없거나 고른 값이 이미 없으면(다른 저장이 먼저 해결함) `entry_missing`, 충돌하지 않은 칸이면
/// `invalid_argument`, 고른 비밀값을 열지 못하면 `vault_unreadable`입니다.
pub(crate) fn resolve(
    w: &Writer<'_>,
    body: &mut VaultBody,
    id: EntryId,
    path: &FieldPath,
    chosen: Dot,
) -> Result<(), CommandError> {
    let register = body
        .entry(&id)
        .and_then(|entry| entry.field(path))
        .ok_or(CommandError::EntryMissing)?;
    if !register.is_conflict() {
        return Err(CommandError::InvalidArgument);
    }
    let value = register.get(&chosen).ok_or(CommandError::EntryMissing)?;
    match FieldClass::of(path) {
        Some(FieldClass::Text) => {
            let text = value
                .value
                .as_text()
                .ok_or(CommandError::InvalidArgument)?
                .to_owned();
            let dot = body.next_dot(w.install).map_err(crdt_error)?;
            body.set_text(id, path, dot, &text, w.now, &w.keys.content_hasher())
                .map_err(crdt_error)
        }
        Some(FieldClass::Secret | FieldClass::File) => {
            let opened = open_value(w.keys, id, path, chosen, value)?;
            w.sealed(body, id, path, &opened)
        }
        None => Err(CommandError::InvalidArgument),
    }
}

/// 항목의 파일 참조(값이 하나일 때). 파일 항목이 아니거나 충돌하면 `invalid_argument`, 없으면 `entry_missing`입니다.
pub(crate) fn file_ref(
    keys: &VaultKeys,
    body: &VaultBody,
    id: EntryId,
) -> Result<(BlobId, u64), CommandError> {
    let path = paths::file();
    let (dot, value) = vault_view::single(body, &id, &path)?;
    match open_value(keys, id, &path, dot, value)? {
        FieldValue::File { blob_id, size } => Ok((blob_id, size)),
        FieldValue::Secret(_) => Err(CommandError::InvalidArgument),
    }
}

/// 본문이 참조하는 블롭 ID를 모두 모읍니다(블롭 정리, `crate::save`). 파일 칸 값을 하나라도 열지 못하면 `None`
/// 입니다(무엇을 참조하는지 모르므로 지우지 않음).
pub(crate) fn blob_refs(
    keys: &VaultKeys,
    body: &VaultBody,
    into: &mut BTreeSet<BlobId>,
) -> Option<()> {
    blob_files(keys, body, &mut |blob_id, _| {
        into.insert(blob_id);
    })
}

/// 본문의 파일 칸 값마다 블롭 ID와 평문 길이를 `f`에 넘깁니다. 하나라도 열지 못하면 `None`입니다.
pub(crate) fn blob_files(
    keys: &VaultKeys,
    body: &VaultBody,
    f: &mut dyn FnMut(BlobId, u64),
) -> Option<()> {
    let path = paths::file();
    for (id, entry) in body.entries() {
        let Some(register) = entry.field(&path) else {
            continue;
        };
        for (dot, value) in register.values() {
            match open_value(keys, *id, &path, *dot, value).ok()? {
                FieldValue::File { blob_id, size } => f(blob_id, size),
                FieldValue::Secret(_) => return None,
            }
        }
    }
    Some(())
}

/// 화면이 보낸 충돌 값의 도트(설치 ID 16진 32자, 카운터)를 읽습니다.
pub(crate) fn chosen_dot(install: &str, counter: u64) -> Result<Dot, CommandError> {
    let install = InstallId::from_hex(install).map_err(|_| CommandError::InvalidArgument)?;
    Dot::new(install, counter).map_err(|_| CommandError::InvalidArgument)
}
