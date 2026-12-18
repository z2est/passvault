//! 열린 볼트의 읽기.
//!
//! 판단은 모두 여기서 하고 화면은 결과만 받습니다. Tauri에 기대지 않아 테스트가 열린 볼트의 키와 본문으로 돌립니다.
//!
//! - **목록**([`list`]): 항목마다 공개 정보(제목, 아이디, URL, 파일 이름·크기, 태그, 종류, 변수 수, 수정 시각, 충돌
//!   여부)만 담습니다. 비밀 칸(`sealed`)은 담지도 풀지도 않습니다.
//! - **검색**([`search`]): 공개 정보(제목, 아이디, URL, 파일 이름, 태그, 환경변수 이름)에서만 찾습니다. 비밀값은
//!   풀지 않으므로 찾을 수 없습니다. 검색어와 대상은 NFKC로 정규화한 뒤 소문자로 바꿔 부분 문자열로 비교합니다.
//! - **상세**([`detail`]): 공개 칸은 값을, 비밀 칸은 경로만 담습니다(가린 값은 화면이 고정 표시로 그림). 충돌한
//!   비밀 칸만 값마다 끝 네 글자(`tail`)를 풀어 담습니다.
//! - **한 칸 보기**([`reveal`]): "보기"를 누른 비밀 칸 하나만 core `open_field`로 풀어 돌려줍니다.
//! - **복사**([`with_field_text`], [`with_env_text`]): 칸 하나(공개·비밀)나 환경변수 항목 전체(`.env` 형식)의 글자를
//!   만들어 호출한 쪽(클립보드에 넣기)에 빌려 주고 화면에는 돌려주지 않습니다.
//!
//! # Security
//!
//! - 목록·검색·상세의 결과 타입에는 `Debug`가 없습니다. 제목·아이디·URL을 로그와 오류에 남기지 않습니다.
//! - 비밀 칸 평문은 core의 `SecretString` 안에만 있고, 화면으로 가는 사본은 [`Revealed`](한 칸)와 충돌 값의 끝 네
//!   글자([`ConflictValue`])뿐입니다. 둘 다 버릴 때 지웁니다. Tauri가 만드는 응답 JSON과 WebView의 문자열은 지울 수
//!   없습니다(처음 설정의 24단어와 같은 한계).
//! - 끝 네 글자는 값이 [`TAIL_MIN_CHARS`]자 이상일 때만 보입니다. 짧은 값에서 네 글자는 값의 대부분이기 때문입니다.
//! - 복사할 글자는 공개 칸이면 본문의 문자열을 그대로 빌려 주고, 비밀 칸이면 core의 `SecretString`을 빌려 줍니다.
//!   `.env` 전체는 정확한 크기로 한 번 할당한 `Zeroizing<String>`에 쓰고 버릴 때 지웁니다(자라며 버리는 사본 없음).

use std::cmp::Reverse;
use std::collections::BTreeSet;

use passvault_core::{
    BlobId, EntryId, FieldContext, FieldPath, FieldValue, SecretString, VaultKeys,
};
use passvault_crdt::{
    Dot, Entry, EntryKind, FieldClass, FieldContent, MvRegister, VaultBody, paths,
};
use serde::Serialize;
use serde::ser::{SerializeStruct, Serializer};
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

use crate::commands::CommandError;

/// 검색어의 최대 길이(글자 수). 화면의 검색 칸이 넘기는 값입니다. isolation 훅도 같은 값(UTF-16 단위)을 봅니다.
pub(crate) const MAX_QUERY_CHARS: usize = 256;

/// 충돌 값의 끝 네 글자를 보이는 최소 길이(글자 수). 이보다 짧으면 끝 글자를 보이지 않습니다.
pub(crate) const TAIL_MIN_CHARS: usize = 8;

/// 끝에서 보이는 글자 수.
const TAIL_CHARS: usize = 4;

/// 목록의 한 줄(공개 정보만).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ListItem {
    id: String,
    /// `login`, `env`, `file`, `note`. 남은 존재 값의 종류가 서로 다르면(정상 사용에서는 생기지 않음) `None`입니다.
    kind: Option<&'static str>,
    /// 제목. 삭제와 동시에 다른 칸을 고쳐 살아난 항목은 제목이 없을 수 있습니다.
    title: Option<String>,
    username: Option<String>,
    url: Option<String>,
    file_name: Option<String>,
    /// 화면에 보이는 파일 크기(바이트, 10진수 문자열). 형식은 검사하지 않습니다(crdt `paths::file_size`).
    file_size: Option<String>,
    /// 환경변수 수.
    env_count: usize,
    tags: Vec<String>,
    /// 마지막으로 고친 시각(유닉스 초, 표시용).
    updated_at: Option<u64>,
    /// 충돌한 칸이 있습니다.
    conflict: bool,
}

/// `vault_list`의 결과입니다.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VaultList {
    /// 최근 수정순 목록.
    pub(crate) items: Vec<ListItem>,
    /// 자동 잠금 시간(초). 화면이 "지금 잠그기" 옆에 남은 시간을 셉니다.
    pub(crate) auto_lock_secs: u64,
}

/// `vault_search`의 결과입니다.
#[derive(Serialize)]
pub(crate) struct SearchResult {
    /// 찾은 항목 ID. 목록과 같은 순서(최근 수정순)입니다.
    pub(crate) ids: Vec<String>,
}

/// 상세의 칸 하나.
#[derive(Serialize)]
#[serde(
    tag = "class",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub(crate) enum FieldView {
    /// 공개 칸. 값이 둘 이상이면 충돌이고, `conflict`에 값마다 쓴 기기와 도트를 담습니다("이 값 사용").
    Text {
        path: Vec<String>,
        values: Vec<String>,
        conflict: Option<Vec<TextConflict>>,
    },
    /// 비밀 칸. 값은 담지 않습니다. 충돌하면 값마다 끝 네 글자와 쓴 기기를 담습니다.
    Secret {
        path: Vec<String>,
        conflict: Option<Vec<ConflictValue>>,
    },
    /// 파일 참조(블롭). 값을 담지 않습니다. `unreadable`은 키 교체 뒤 첨부를 새 키로 옮기지 못해(블롭이 깨짐) 열 수
    /// 없다는 뜻입니다(`rotate::BlobState`).
    File { path: Vec<String>, unreadable: bool },
}

/// 충돌한 비밀 칸의 값 하나.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ConflictValue {
    /// 쓴 설치 ID(16진 32자). 기기 이름은 동기화(4단계)가 정합니다.
    install: String,
    /// 도트 카운터. "이 값 사용"이 고른 값을 가리킬 때 씁니다.
    counter: u64,
    /// 값의 끝 네 글자. 값이 [`TAIL_MIN_CHARS`]자보다 짧거나 열지 못하면 비어 있습니다.
    tail: String,
    /// 이 값을 쓴 연산의 시각(그 연산의 존재 레코드가 남아 있을 때만).
    updated_at: Option<u64>,
}

impl Drop for ConflictValue {
    fn drop(&mut self) {
        self.tail.zeroize();
    }
}

/// 충돌한 공개 칸의 값 하나. 공개 값이라 값을 그대로 담습니다. 고르기 전에는 복사하지 않습니다.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TextConflict {
    /// 쓴 설치 ID(16진 32자).
    install: String,
    /// 도트 카운터. "이 값 사용"(`vault_resolve`)이 고른 값을 가리킬 때 씁니다.
    counter: u64,
    value: String,
    /// 이 값을 쓴 연산의 시각(그 연산의 존재 레코드가 남아 있을 때만).
    updated_at: Option<u64>,
}

/// `vault_entry`의 결과입니다.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Detail {
    id: String,
    kind: Option<&'static str>,
    title: Option<String>,
    /// 파일 이름. 제목이 없을 때 화면이 대신 적습니다(목록과 같음).
    file_name: Option<String>,
    updated_at: Option<u64>,
    tags: Vec<String>,
    conflict: bool,
    /// 현재 값이 있는 칸(경로 순). 제목도 들어 있습니다(충돌하면 화면이 값을 모두 보입니다).
    fields: Vec<FieldView>,
}

/// "보기"로 푼 칸 하나(`vault_reveal`의 결과, `{ "value": … }`). `Debug`가 없고 버리면 값이 지워집니다.
pub(crate) struct Revealed(SecretString);

impl Serialize for Revealed {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut out = serializer.serialize_struct("Revealed", 1)?;
        self.0.expose(|value| out.serialize_field("value", value))?;
        out.end()
    }
}

/// 최근 수정순의 정렬 키: 수정 시각이 늦은 것부터, 같으면 제목, 그다음 ID입니다.
fn recency_key<'a>(
    id: &'a EntryId,
    entry: &'a Entry,
    title: &FieldPath,
) -> (Reverse<Option<u64>>, Option<&'a str>, &'a EntryId) {
    (Reverse(entry.updated_at()), first_text(entry, title), id)
}

/// 최근 수정순으로 현재 값이 있는 항목을 돌려줍니다. 키는 항목마다 한 번만 셉니다.
pub(crate) fn ordered(body: &VaultBody) -> Vec<(&EntryId, &Entry)> {
    let title = paths::title();
    let mut entries: Vec<_> = body.entries().collect();
    entries.sort_by_cached_key(|(id, entry)| recency_key(id, entry, &title));
    entries
}

/// 칸 하나의 공개 값들(도트 순)입니다. 비밀 칸이면 비어 있습니다.
pub(crate) fn texts(register: &MvRegister<FieldContent>) -> impl Iterator<Item = &str> {
    register.values().filter_map(|(_, v)| v.value.as_text())
}

/// 공개 칸의 첫 값(도트 순). 충돌하면 어느 쪽이든 하나를 보이고 `conflict`로 알립니다.
pub(crate) fn first_text<'a>(entry: &'a Entry, path: &FieldPath) -> Option<&'a str> {
    texts(entry.field(path)?).next()
}

pub(crate) fn owned_text(entry: &Entry, path: &FieldPath) -> Option<String> {
    first_text(entry, path).map(str::to_owned)
}

fn kind_name(entry: &Entry) -> Option<&'static str> {
    entry.kind().map(EntryKind::as_str)
}

pub(crate) fn is_env(path: &FieldPath) -> bool {
    path.parts().first().is_some_and(|p| p == "env")
}

/// 목록(최근 수정순, 공개 정보만)을 만듭니다.
pub(crate) fn list(body: &VaultBody) -> Vec<ListItem> {
    let [title, username, url, file_name, file_size] = [
        paths::title(),
        paths::username(),
        paths::url(),
        paths::file_name(),
        paths::file_size(),
    ];
    ordered(body)
        .into_iter()
        .map(|(id, entry)| ListItem {
            id: id.to_hex(),
            kind: kind_name(entry),
            title: owned_text(entry, &title),
            username: owned_text(entry, &username),
            url: owned_text(entry, &url),
            file_name: owned_text(entry, &file_name),
            file_size: owned_text(entry, &file_size),
            env_count: entry.fields().filter(|(path, _)| is_env(path)).count(),
            tags: entry.tags().map(str::to_owned).collect(),
            updated_at: entry.updated_at(),
            conflict: entry.has_conflict(),
        })
        .collect()
}

/// 검색 정규화: NFKC 뒤 소문자.
fn normalized(text: &str) -> impl Iterator<Item = char> {
    text.nfkc().flat_map(char::to_lowercase)
}

/// 공개 정보의 정규화. 자라며 다시 할당할 수 있습니다(공개 정보라 지우지 않음).
fn normalize(text: &str) -> String {
    normalized(text).collect()
}

/// 검색어의 정규화. 길이를 먼저 세어 정확한 크기로 한 번만 할당하고 쓴 뒤 지웁니다. 자라며 버리는 앞부분 사본이
/// 생기지 않습니다. NFKC 반복자 안의 작은 버퍼는 남습니다.
fn normalize_query(text: &str) -> Zeroizing<String> {
    let len = normalized(text).map(char::len_utf8).sum();
    let mut out = Zeroizing::new(String::with_capacity(len));
    out.extend(normalized(text));
    out
}

/// 항목이 `needle`(정규화한 검색어)과 얼마나 맞는지입니다. 작을수록 먼저 보입니다. 맞지 않으면 `None`입니다.
/// 비밀 칸은 보지 않습니다.
///
/// 0. 제목의 낱말(공백으로 나눔) 하나가 검색어와 같음
/// 1. 제목의 낱말 하나가 검색어로 시작함
/// 2. 제목이 검색어를 담음
/// 3. 그 밖의 공개 정보(아이디, URL, 파일 이름·크기, 태그, 변수 이름)가 검색어를 담음
fn rank(entry: &Entry, title_path: &FieldPath, needle: &str) -> Option<u8> {
    let title = entry
        .field(title_path)
        .into_iter()
        .flat_map(texts)
        .map(normalize)
        .filter_map(|title| {
            let mut words = title.split_whitespace();
            if words.clone().any(|word| word == needle) {
                Some(0)
            } else if words.any(|word| word.starts_with(needle)) {
                Some(1)
            } else {
                title.contains(needle).then_some(2)
            }
        })
        .min();
    title.or_else(|| matches_other(entry, title_path, needle).then_some(3))
}

/// 제목 밖의 공개 정보 중 하나라도 `needle`(정규화한 검색어)을 담으면 참입니다. 제목은 [`rank`]가 이미 봤고, 비밀
/// 칸은 보지 않습니다.
fn matches_other(entry: &Entry, title_path: &FieldPath, needle: &str) -> bool {
    let hit = |text: &str| normalize(text).contains(needle);
    entry.tags().any(hit)
        || entry.fields().any(|(path, register)| {
            if is_env(path) {
                // 변수 이름은 병합의 키라서 공개입니다. 값은 비밀이라 보지 않습니다.
                return path.parts().get(1).is_some_and(|name| hit(name));
            }
            path != title_path
                && FieldClass::of(path) == Some(FieldClass::Text)
                && texts(register).any(hit)
        })
}

/// 검색합니다. 맞는 정도([`rank`])가 높은 것부터, 같으면 최근 수정순입니다. 검색어가 [`MAX_QUERY_CHARS`]자를
/// 넘으면 `invalid_argument`, 앞뒤 공백을 뗀 뒤 비면 전체(최근 수정순)입니다.
pub(crate) fn search(body: &VaultBody, query: &str) -> Result<SearchResult, CommandError> {
    if query.chars().count() > MAX_QUERY_CHARS {
        return Err(CommandError::InvalidArgument);
    }
    let ids = search_hits(body, query, |_| true)
        .into_iter()
        .map(|(id, _)| id.to_hex())
        .collect();
    Ok(SearchResult { ids })
}

/// [`search`]의 순서로 `keep`을 통과한 항목을 찾습니다(확장 `search`는 로그인 항목만). 길이는
/// 부른 쪽이 봅니다. 앞뒤 공백을 뗀 뒤 비면 전체(최근 수정순)입니다.
pub(crate) fn search_hits<'a>(
    body: &'a VaultBody,
    query: &str,
    keep: impl Fn(&Entry) -> bool,
) -> Vec<(&'a EntryId, &'a Entry)> {
    // 검색어는 비밀값을 칸에 잘못 붙여 넣은 것일 수 있어 정규화한 사본도 버릴 때 지웁니다(받은 값은 부른 쪽이 지움).
    // NFKC 반복자 안의 버퍼와 Tauri가 IPC 메시지를 풀며 만든 사본은 지울 수 없습니다.
    let needle = normalize_query(query.trim());
    let title = paths::title();
    // 맞은 항목만 모아 (순위, 최근 수정순) 한 번으로 정렬합니다.
    let mut hits: Vec<_> = body
        .entries()
        .filter(|(_, entry)| keep(entry))
        .filter_map(|(id, entry)| {
            let rank = if needle.is_empty() {
                Some(0)
            } else {
                rank(entry, &title, &needle)
            };
            rank.map(|rank| (rank, id, entry))
        })
        .collect();
    hits.sort_by_cached_key(|(rank, id, entry)| (*rank, recency_key(id, entry, &title)));
    hits.into_iter().map(|(_, id, entry)| (id, entry)).collect()
}

/// 화면이 보낸 항목 ID(소문자 hex 32자)를 읽습니다.
pub(crate) fn entry_id(id: &str) -> Result<EntryId, CommandError> {
    EntryId::from_hex(id).map_err(|_| CommandError::InvalidArgument)
}

/// 화면이 보낸 칸 경로를 읽습니다. 목록에 있는 비밀 칸 경로만 받습니다.
pub(crate) fn secret_path(parts: Vec<String>) -> Result<FieldPath, CommandError> {
    field_path(parts, |class| class == FieldClass::Secret)
}

/// 화면이 보낸 칸 경로를 읽습니다. 목록에 있고 `accept`가 받는 종류일 때만 받습니다.
fn field_path(
    parts: Vec<String>,
    accept: impl FnOnce(FieldClass) -> bool,
) -> Result<FieldPath, CommandError> {
    let path = FieldPath::new(parts).map_err(|_| CommandError::InvalidArgument)?;
    match FieldClass::of(&path) {
        Some(class) if accept(class) => Ok(path),
        _ => Err(CommandError::InvalidArgument),
    }
}

/// 상세를 만듭니다. 항목이 없으면(지워짐) `entry_missing`입니다. `unreadable`은 열 수 없는 블롭입니다(키 교체 뒤
/// 옮기지 못한 것). 파일 칸이 그중 하나를 참조하면 `unreadable`로 알립니다.
pub(crate) fn detail(
    keys: &VaultKeys,
    body: &VaultBody,
    id: &EntryId,
    unreadable: &BTreeSet<BlobId>,
) -> Result<Detail, CommandError> {
    let entry = body.entry(id).ok_or(CommandError::EntryMissing)?;
    let fields = entry
        .fields()
        .filter_map(|(path, register)| {
            let parts = path.parts().to_vec();
            match FieldClass::of(path)? {
                FieldClass::Text => Some(FieldView::Text {
                    path: parts,
                    values: texts(register).map(str::to_owned).collect(),
                    conflict: register.is_conflict().then(|| {
                        register
                            .values()
                            .filter_map(|(dot, v)| {
                                Some(TextConflict {
                                    install: dot.install().to_hex(),
                                    counter: dot.counter(),
                                    value: v.value.as_text()?.to_owned(),
                                    updated_at: written_at(entry, *dot),
                                })
                            })
                            .collect()
                    }),
                }),
                FieldClass::Secret => Some(FieldView::Secret {
                    path: parts,
                    conflict: register.is_conflict().then(|| {
                        register
                            .values()
                            .map(|(dot, v)| ConflictValue {
                                install: dot.install().to_hex(),
                                counter: dot.counter(),
                                tail: v
                                    .value
                                    .as_sealed()
                                    .and_then(|sealed| {
                                        open(keys, id, path, *dot, &v.hash, sealed).ok()
                                    })
                                    .map_or_else(String::new, |value| tail(&value)),
                                updated_at: written_at(entry, *dot),
                            })
                            .collect()
                    }),
                }),
                FieldClass::File => Some(FieldView::File {
                    path: parts,
                    unreadable: !unreadable.is_empty()
                        && register.values().any(|(dot, v)| {
                            let blob = v.value.as_sealed().and_then(|sealed| {
                                open(keys, id, path, *dot, &v.hash, sealed).ok()
                            });
                            matches!(blob, Some(FieldValue::File { blob_id, .. }) if unreadable.contains(&blob_id))
                        }),
                }),
            }
        })
        .collect();
    Ok(Detail {
        id: id.to_hex(),
        kind: kind_name(entry),
        title: owned_text(entry, &paths::title()),
        file_name: owned_text(entry, &paths::file_name()),
        updated_at: entry.updated_at(),
        tags: entry.tags().map(str::to_owned).collect(),
        conflict: entry.has_conflict(),
        fields,
    })
}

/// 항목의 제목(백업 결과의 첨부 목록, 합치기 요약). 없거나 충돌하면 도트 순 첫 값, 그것도 없으면 빈 문자열입니다.
pub(crate) fn title(body: &VaultBody, id: &EntryId) -> String {
    body.entry(id)
        .and_then(|entry| owned_text(entry, &paths::title()))
        .unwrap_or_default()
}

/// 항목의 파일 이름(내보내기 대화상자의 이름 칸). 없거나 충돌하면 도트 순 첫 값, 그것도 없으면 빈 문자열입니다.
pub(crate) fn file_name(body: &VaultBody, id: &EntryId) -> String {
    body.entry(id)
        .and_then(|entry| owned_text(entry, &paths::file_name()))
        .unwrap_or_default()
}

/// 칸 값을 쓴 연산의 시각. 칸 쓰기는 값에 `dot`, 존재 레지스터에 그다음 카운터를 씁니다. 그 존재
/// 레코드가 뒤의 쓰기로 덮였으면 알 수 없습니다(`None`).
fn written_at(entry: &Entry, dot: Dot) -> Option<u64> {
    let next = Dot::new(dot.install(), dot.counter().checked_add(1)?).ok()?;
    entry
        .kind_register()
        .get(&next)
        .map(|record| record.value.updated_at)
}

/// 봉인된 비밀 칸 하나를 엽니다(core `open_field`).
pub(crate) fn open(
    keys: &VaultKeys,
    id: &EntryId,
    path: &FieldPath,
    dot: Dot,
    hash: &passvault_core::ContentHash,
    sealed: &passvault_core::Sealed,
) -> Result<FieldValue, passvault_core::CoreError> {
    let install = dot.install();
    let ctx = FieldContext {
        entry_id: id,
        path,
        dot_install: &install,
        dot_counter: dot.counter(),
    };
    keys.open_field(&ctx, hash, sealed)
}

/// 충돌 값의 끝 네 글자. 값이 [`TAIL_MIN_CHARS`]자보다 짧거나 파일 참조이면 비어 있습니다.
fn tail(value: &FieldValue) -> String {
    let FieldValue::Secret(secret) = value else {
        return String::new();
    };
    secret.expose(|text| {
        if text.chars().count() < TAIL_MIN_CHARS {
            return String::new();
        }
        // 끝 네 글자의 시작 바이트를 찾아 정확한 크기로 한 번만 복사합니다(재할당으로 사본이 남지 않게).
        text.char_indices()
            .rev()
            .nth(TAIL_CHARS - 1)
            .map_or_else(String::new, |(start, _)| text[start..].to_owned())
    })
}

/// 칸 하나의 현재 값(값이 하나일 때)과 도트. 충돌한 칸(값을 고르기 전에는 보기·복사가 없음)은
/// `invalid_argument`입니다.
fn single_value(
    register: &MvRegister<FieldContent>,
) -> Result<(Dot, &passvault_crdt::Dotted<FieldContent>), CommandError> {
    if register.is_conflict() {
        return Err(CommandError::InvalidArgument);
    }
    let (dot, value) = register.values().next().ok_or(CommandError::EntryMissing)?;
    Ok((*dot, value))
}

/// 항목의 칸 하나를 찾아 [`single_value`]를 돌려줍니다. 칸이 없으면 `entry_missing`입니다.
pub(crate) fn single<'a>(
    body: &'a VaultBody,
    id: &EntryId,
    path: &FieldPath,
) -> Result<(Dot, &'a passvault_crdt::Dotted<FieldContent>), CommandError> {
    let register = body
        .entry(id)
        .and_then(|entry| entry.field(path))
        .ok_or(CommandError::EntryMissing)?;
    single_value(register)
}

/// 비밀 칸 값 하나를 엽니다. 공개 칸과 파일 참조는 `invalid_argument`, 열지 못하면 `vault_unreadable`입니다.
fn open_secret(
    keys: &VaultKeys,
    id: &EntryId,
    path: &FieldPath,
    dot: Dot,
    value: &passvault_crdt::Dotted<FieldContent>,
) -> Result<SecretString, CommandError> {
    let FieldContent::Sealed(sealed) = &value.value else {
        return Err(CommandError::InvalidArgument);
    };
    match open(keys, id, path, dot, &value.hash, sealed) {
        Ok(FieldValue::Secret(secret)) => Ok(secret),
        Ok(FieldValue::File { .. }) => Err(CommandError::InvalidArgument),
        Err(_) => Err(CommandError::VaultUnreadable),
    }
}

/// "보기"를 누른 비밀 칸 하나를 풉니다. 칸이 없으면 `entry_missing`, 충돌한 칸과 파일 참조는 `invalid_argument`,
/// 열지 못하면 `vault_unreadable`입니다.
pub(crate) fn reveal(
    keys: &VaultKeys,
    body: &VaultBody,
    id: &EntryId,
    path: &FieldPath,
) -> Result<Revealed, CommandError> {
    let (dot, value) = single(body, id, path)?;
    open_secret(keys, id, path, dot, value).map(Revealed)
}

/// 화면이 보낸 충돌 해결 칸 경로를 읽습니다(`vault_resolve`). 목록에 있는 칸이면 종류와 상관없이 받습니다.
pub(crate) fn listed_path(parts: Vec<String>) -> Result<FieldPath, CommandError> {
    field_path(parts, |_| true)
}

/// 화면이 보낸 복사할 칸 경로를 읽습니다. 목록에 있는 공개 칸과 비밀 칸만 받고 파일 칸은 거부합니다.
pub(crate) fn copy_path(parts: Vec<String>) -> Result<FieldPath, CommandError> {
    field_path(parts, |class| class != FieldClass::File)
}

/// 칸 하나(공개·비밀)의 값을 `put`에 빌려 줍니다(복사). 공개 칸은 본문의 문자열을, 비밀 칸은 `open_field`로 푼
/// 값을 빌려 주고 사본을 만들지 않습니다. 오류는 [`single`], [`open_secret`]과 같습니다.
pub(crate) fn with_field_text<T>(
    keys: &VaultKeys,
    body: &VaultBody,
    id: &EntryId,
    path: &FieldPath,
    put: impl FnOnce(&str) -> Result<T, CommandError>,
) -> Result<T, CommandError> {
    let (dot, value) = single(body, id, path)?;
    match &value.value {
        FieldContent::Text(text) => put(text),
        FieldContent::Sealed(_) => open_secret(keys, id, path, dot, value)?.expose(put),
    }
}

/// 환경변수 항목 전체를 `.env` 형식으로 만들어 `put`에 빌려 줍니다(".env 전체 복사"). 변수는 이름 순이고 한 줄에
/// 하나(`이름=값`, 줄 끝은 `\n`)입니다. 값의 인용은 [`env_value_len`]과 [`push_env_value`]의 규칙입니다.
///
/// 항목이 없으면 `entry_missing`, 환경변수 항목이 아니거나 변수가 없거나 충돌한 변수가 하나라도 있으면
/// `invalid_argument`, 열지 못하면 `vault_unreadable`입니다.
pub(crate) fn with_env_text<T>(
    keys: &VaultKeys,
    body: &VaultBody,
    id: &EntryId,
    put: impl FnOnce(&str) -> Result<T, CommandError>,
) -> Result<T, CommandError> {
    let entry = body.entry(id).ok_or(CommandError::EntryMissing)?;
    if entry.kind() != Some(EntryKind::Env) {
        return Err(CommandError::InvalidArgument);
    }
    // 이름, 푼 값, 인용 방법. 값은 SecretString에 두고, 이 벡터가 자라며 옮기는 것은 머리(포인터)뿐입니다. 본문의
    // 칸은 경로 순(BTreeMap)이라 `["env", 이름]`이 이미 이름 순(글자 코드 순)입니다.
    let mut vars: Vec<(&str, SecretString, Quote)> = Vec::new();
    for (path, register) in entry.fields().filter(|(path, _)| is_env(path)) {
        let name = path.parts().get(1).ok_or(CommandError::InvalidArgument)?;
        let (dot, value) = single_value(register)?;
        let value = open_secret(keys, id, path, dot, value)?;
        let quote = value.expose(quote_of);
        vars.push((name, value, quote));
    }
    if vars.is_empty() {
        return Err(CommandError::InvalidArgument);
    }
    let len = vars
        .iter()
        .map(|(name, value, quote)| {
            name.len() + 1 + value.expose(|value| env_value_len(value, *quote)) + 1
        })
        .sum();
    let mut text = Zeroizing::new(String::with_capacity(len));
    for (name, value, quote) in &vars {
        text.push_str(name);
        text.push('=');
        value.expose(|value| push_env_value(&mut text, value, *quote));
        text.push('\n');
    }
    debug_assert_eq!(text.len(), len, ".env 길이를 미리 센 값과 같아야 합니다");
    put(&text)
}

/// 따옴표 없이 쓸 수 있는 글자입니다. 셸과 `.env` 해석기가 다르게 읽는 글자(공백, `#`, 따옴표, `\`, `$`, `` ` ``,
/// 줄바꿈 등)는 들지 않습니다.
fn is_bare(c: char) -> bool {
    c.is_ascii_alphanumeric() || "_-.,:/@%+=".contains(c)
}

/// `.env` 값의 인용 방법.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Quote {
    /// 그대로(`a-b_c`).
    Bare,
    /// 작은따옴표(`'a b$c'`). 값에 `'`, `\`, 줄바꿈이 없을 때입니다. 셸과 `.env` 해석기가 안의 글자를 해석하지
    /// 않습니다(python-dotenv는 작은따옴표 안의 `\`를 풀기 때문에 `\`가 있으면 큰따옴표로 갑니다).
    Single,
    /// 큰따옴표와 이스케이프(`"it's\n"`). `\`, `"`, `$`, `` ` ``, 줄바꿈(`\n`, `\r`)을 이스케이프합니다. 셸이
    /// `source`할 때 `$(…)`·`` `…` ``·`${…}`를 실행하거나 바꾸지 않게 `$`와 `` ` ``도 막습니다(security review).
    Double,
}

fn quote_of(value: &str) -> Quote {
    if !value.is_empty() && value.chars().all(is_bare) {
        Quote::Bare
    } else if !value.contains(['\'', '\\', '\n', '\r']) {
        Quote::Single
    } else {
        Quote::Double
    }
}

/// 큰따옴표 안에서 이스케이프하는 글자와 그 표기.
fn escaped(c: char) -> Option<&'static str> {
    Some(match c {
        '\\' => "\\\\",
        '"' => "\\\"",
        '$' => "\\$",
        '`' => "\\`",
        '\n' => "\\n",
        '\r' => "\\r",
        _ => return None,
    })
}

/// `.env`에 쓴 값의 바이트 길이(따옴표와 이스케이프 포함).
fn env_value_len(value: &str, quote: Quote) -> usize {
    match quote {
        Quote::Bare => value.len(),
        Quote::Single => value.len() + 2,
        Quote::Double => {
            2 + value
                .chars()
                .map(|c| escaped(c).map_or(c.len_utf8(), str::len))
                .sum::<usize>()
        }
    }
}

/// 값을 `.env` 규칙으로 인용해 `out`에 씁니다.
fn push_env_value(out: &mut String, value: &str, quote: Quote) {
    match quote {
        Quote::Bare => out.push_str(value),
        Quote::Single => {
            out.push('\'');
            out.push_str(value);
            out.push('\'');
        }
        Quote::Double => {
            out.push('"');
            for c in value.chars() {
                match escaped(c) {
                    Some(text) => out.push_str(text),
                    None => out.push(c),
                }
            }
            out.push('"');
        }
    }
}

#[cfg(test)]
mod tests {
    use passvault_core::{InstallId, MasterPassword, SecretBytes, VaultDir};
    use passvault_crdt::VaultBody;

    use super::*;
    use crate::APP_VERSION;
    use crate::keychain::KdfStore;
    use crate::state::{AppState, Slot};
    use crate::unlock::{OpenVault, unlock_with_password};

    const MASTER: &str = "correct-horse-battery-0001";
    const PASSWORD: &str = "test-secret-0001";
    const NOTE: &str = "test-note-0001";
    const KEY_A: &str = "test-api-key-value-4f2a";
    const KEY_B: &str = "test-api-key-value-9c71";
    const STORE: KdfStore = KdfStore::with_service("com.passvault.passvault.test.view");

    fn secret(text: &str) -> SecretString {
        SecretString::copy_from(&mut text.to_owned())
    }

    /// 임시 폴더에 낮은 Argon2 설정으로 볼트를 만들고 엽니다.
    fn opened() -> (tempfile::TempDir, VaultDir, OpenVault) {
        let (tmp, dir) = crate::test_support::created();
        let open = crate::test_support::unlock(&dir);
        (tmp, dir, open)
    }

    /// 본문 쓰기 도우미.
    struct Writer<'k> {
        keys: &'k VaultKeys,
        install: InstallId,
    }

    impl Writer<'_> {
        fn create(&self, body: &mut VaultBody, kind: EntryKind, now: u64) -> EntryId {
            let id = EntryId::random().unwrap();
            body.create_entry(id, kind, self.install, now, &self.keys.content_hasher())
                .unwrap();
            id
        }

        fn text(&self, body: &mut VaultBody, id: EntryId, path: &FieldPath, value: &str, now: u64) {
            let dot = body.next_dot(self.install).unwrap();
            body.set_text(id, path, dot, value, now, &self.keys.content_hasher())
                .unwrap();
        }

        fn secret(
            &self,
            body: &mut VaultBody,
            id: EntryId,
            path: &FieldPath,
            value: &str,
            now: u64,
        ) {
            let dot = body.next_dot(self.install).unwrap();
            let ctx = FieldContext {
                entry_id: &id,
                path,
                dot_install: &self.install,
                dot_counter: dot.counter(),
            };
            let (sealed, hash) = self
                .keys
                .seal_field(&ctx, &FieldValue::Secret(secret(value)))
                .unwrap();
            body.set_sealed(
                id,
                path,
                dot,
                hash,
                sealed,
                now,
                &self.keys.content_hasher(),
            )
            .unwrap();
        }
    }

    /// 로그인 하나(제목, 아이디, URL, 비밀번호, 메모, 태그)와 환경변수 하나를 담은 본문입니다.
    fn sample(keys: &VaultKeys) -> (VaultBody, EntryId, EntryId, InstallId) {
        let w = Writer {
            keys,
            install: InstallId::random().unwrap(),
        };
        let mut body = VaultBody::new(APP_VERSION);
        let login = w.create(&mut body, EntryKind::Login, 100);
        w.text(&mut body, login, &paths::title(), "GitHub", 100);
        w.text(&mut body, login, &paths::username(), "dev@example.com", 100);
        w.text(&mut body, login, &paths::url(), "github.com", 100);
        w.secret(&mut body, login, &paths::password(), PASSWORD, 100);
        w.secret(&mut body, login, &paths::notes(), NOTE, 100);
        body.add_tag(login, "work", w.install, 100, &keys.content_hasher())
            .unwrap();
        let env = w.create(&mut body, EntryKind::Env, 200);
        w.text(
            &mut body,
            env,
            &paths::title(),
            "api-server / production",
            200,
        );
        w.secret(&mut body, env, &paths::env("API_KEY").unwrap(), KEY_A, 200);
        w.secret(
            &mut body,
            env,
            &paths::env("DATABASE_URL").unwrap(),
            "test-db-0001",
            200,
        );
        (body, login, env, w.install)
    }

    fn json<T: Serialize>(value: &T) -> String {
        serde_json::to_string(value).unwrap()
    }

    /// 목록은 공개 정보만 담고 비밀 칸의 평문도 봉인 값도 담지 않습니다.
    #[test]
    fn list_has_no_secret_fields() {
        let (_tmp, _dir, open) = opened();
        let (body, login, env, _) = sample(&open.unlocked.keys);
        let items = list(&body);
        let text = json(&items);
        for needle in [
            PASSWORD,
            NOTE,
            KEY_A,
            "test-db-0001",
            "sealed",
            "nonce",
            "\"ct\"",
        ] {
            assert!(!text.contains(needle), "{needle}");
        }
        // 최근 수정순입니다.
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value[0]["id"], env.to_hex());
        assert_eq!(
            value[0],
            serde_json::json!({
                "id": env.to_hex(), "kind": "env", "title": "api-server / production",
                "username": null, "url": null, "fileName": null, "fileSize": null,
                "envCount": 2, "tags": [], "updatedAt": 200, "conflict": false,
            })
        );
        assert_eq!(value[1]["id"], login.to_hex());
        assert_eq!(value[1]["username"], "dev@example.com");
        assert_eq!(value[1]["tags"], serde_json::json!(["work"]));
    }

    /// 검색은 공개 정보(제목, 아이디, URL, 태그, 변수 이름)에서만 찾고 비밀값은 찾지 않습니다.
    #[test]
    fn search_skips_secret_values() {
        let (_tmp, _dir, open) = opened();
        let (body, login, env, _) = sample(&open.unlocked.keys);
        let ids = |query: &str| search(&body, query).unwrap().ids;
        for query in [PASSWORD, NOTE, KEY_A, "4f2a", "test-db"] {
            assert!(ids(query).is_empty(), "{query}");
        }
        assert_eq!(ids("github"), vec![login.to_hex()]);
        assert_eq!(ids("DEV@EXAMPLE"), vec![login.to_hex()]);
        assert_eq!(ids("work"), vec![login.to_hex()]);
        assert_eq!(ids("api_key"), vec![env.to_hex()]);
        // NFKC: 전각 글자도 같은 글자로 찾습니다.
        assert_eq!(ids("ＧｉｔＨｕｂ"), vec![login.to_hex()]);
        assert_eq!(ids("  "), vec![env.to_hex(), login.to_hex()]);
        assert_eq!(
            search(&body, &"a".repeat(MAX_QUERY_CHARS + 1)).err(),
            Some(CommandError::InvalidArgument)
        );
    }

    /// 검색 순위: 제목 낱말 일치 → 제목 낱말 앞부분 → 제목 안 → 다른 공개 칸. 같은 순위는 최근 수정순입니다.
    #[test]
    fn search_ranks_title_words_first() {
        let (_tmp, _dir, open) = opened();
        let keys = &open.unlocked.keys;
        let w = Writer {
            keys,
            install: InstallId::random().unwrap(),
        };
        let mut body = VaultBody::new(APP_VERSION);
        let mut make = |kind, title: &str, now| {
            let id = w.create(&mut body, kind, now);
            w.text(&mut body, id, &paths::title(), title, now);
            id
        };
        let stripe = make(EntryKind::Login, "Stripe API", 100);
        let server = make(EntryKind::Env, "api-server / production", 400);
        let spec = make(EntryKind::File, "openapi-spec.json", 300);
        let other = make(EntryKind::Login, "Example", 500);
        w.text(&mut body, other, &paths::url(), "rapid.example.com", 500);
        assert_eq!(
            search(&body, "api").unwrap().ids,
            vec![
                stripe.to_hex(),
                server.to_hex(),
                spec.to_hex(),
                other.to_hex()
            ]
        );
    }

    /// 한 칸 보기는 그 칸만 풀고, 공개 칸·없는 칸·파일 참조는 거부합니다.
    #[test]
    fn reveal_opens_one_field() {
        let (_tmp, _dir, open) = opened();
        let keys = &open.unlocked.keys;
        let (body, login, _, _) = sample(keys);
        let value = reveal(keys, &body, &login, &paths::password()).unwrap();
        assert_eq!(json(&value), format!("{{\"value\":\"{PASSWORD}\"}}"));
        let note = reveal(keys, &body, &login, &paths::notes()).unwrap();
        assert_eq!(json(&note), format!("{{\"value\":\"{NOTE}\"}}"));
        // 상세는 비밀 칸의 값을 담지 않습니다.
        let text = json(&detail(keys, &body, &login, &BTreeSet::new()).unwrap());
        assert!(!text.contains(PASSWORD) && !text.contains(NOTE), "{text}");
        assert!(text.contains("\"class\":\"secret\",\"path\":[\"password\"],\"conflict\":null"));
        // 공개 칸, 목록에 없는 경로, 없는 칸, 없는 항목.
        assert_eq!(
            secret_path(vec!["username".into()]).err(),
            Some(CommandError::InvalidArgument)
        );
        assert_eq!(
            secret_path(vec!["file".into()]).err(),
            Some(CommandError::InvalidArgument)
        );
        assert_eq!(
            secret_path(vec!["env".into(), "1BAD".into()]).err(),
            Some(CommandError::InvalidArgument)
        );
        let missing = paths::extra_value(&"0".repeat(32)).unwrap();
        assert_eq!(
            reveal(keys, &body, &login, &missing).err(),
            Some(CommandError::EntryMissing)
        );
        let other = EntryId::random().unwrap();
        assert_eq!(
            reveal(keys, &body, &other, &paths::password()).err(),
            Some(CommandError::EntryMissing)
        );
        assert_eq!(entry_id("ABC").err(), Some(CommandError::InvalidArgument));
    }

    /// 잠근 뒤에는 열린 본문이 상태에 남지 않고 읽기 명령(목록, 한 칸 보기)을 거부합니다. 다른 창도 거부합니다.
    #[test]
    fn locked_state_refuses_reads() {
        let (tmp, dir, mut open) = opened();
        let (body, login, _, _) = sample(&open.unlocked.keys);
        // 저장한 뒤 다시 열면 잠금 해제가 본문을 해석해 둡니다.
        let mut bytes = body.to_json().unwrap();
        let stamp = dir
            .save_vault(
                &open.unlocked,
                &SecretBytes::copy_from(&mut bytes),
                APP_VERSION,
                open.expected,
            )
            .unwrap();
        open.expected = Some(stamp);
        drop(open);
        let master = MasterPassword::new(secret(MASTER)).unwrap();
        let Ok((slot, _)) = unlock_with_password(&dir, STORE, master, None) else {
            unreachable!("열려야 합니다")
        };
        let state = AppState::new(tmp.path().join("PassVault"));
        state.attach_window("main");
        let epoch = state.begin_unlock("main").unwrap();
        state.install(epoch, slot).unwrap();
        let reveal_in = |window: &str| {
            state.with_open(window, |open| {
                reveal(&open.unlocked.keys, &open.body, &login, &paths::password()).map(|_| ())
            })
        };
        assert_eq!(
            state.with_open("main", |open| Ok(list(&open.body).len())),
            Ok(2)
        );
        assert_eq!(reveal_in("main"), Ok(()));
        assert_eq!(reveal_in("main-1"), Err(CommandError::VaultLocked));

        state.lock();
        assert_eq!(reveal_in("main"), Err(CommandError::VaultLocked));
        assert_eq!(
            state.with_open("main", |open| Ok(list(&open.body).len())),
            Err(CommandError::VaultLocked)
        );
        assert!(!state.is_open());
        // 새 창이 붙어도 잠긴 동안은 거부합니다.
        state.attach_window("main-1");
        assert_eq!(reveal_in("main-1"), Err(CommandError::VaultLocked));
        // 창을 바꾸는 동안(처음 설정을 마친 뒤 등)도 옛 창의 명령은 받지 않습니다.
        state.detach_window();
        assert_eq!(reveal_in("main-1"), Err(CommandError::VaultLocked));
    }

    /// 두 기기가 같은 칸을 각각 고치면 충돌이고, 상세는 값마다 끝 네 글자만 담습니다. 보기는 거부합니다.
    #[test]
    fn conflict_tail_has_last_four_only() {
        let (_tmp, _dir, open) = opened();
        let keys = &open.unlocked.keys;
        let (mut ours, _, env, install) = sample(keys);
        let mut theirs = ours.clone();
        let path = paths::env("API_KEY").unwrap();
        let a = Writer { keys, install };
        let b = Writer {
            keys,
            install: InstallId::random().unwrap(),
        };
        // 짧은 값은 끝 글자를 보이지 않습니다. API_KEY를 마지막에 써서 그 연산의 존재 레코드(시각)가 남게 합니다.
        let short = paths::env("PIN").unwrap();
        a.secret(&mut ours, env, &short, "1234567", 250);
        b.secret(&mut theirs, env, &short, "7654321", 350);
        a.secret(&mut ours, env, &path, KEY_A, 300);
        b.secret(&mut theirs, env, &path, KEY_B, 400);
        ours.merge(&theirs).unwrap();
        let merged = ours;

        let item = &serde_json::to_value(list(&merged)).unwrap()[0];
        assert_eq!(item["conflict"], true);
        let text = json(&detail(keys, &merged, &env, &BTreeSet::new()).unwrap());
        for full in [KEY_A, KEY_B, "1234567", "7654321", "test-api"] {
            assert!(!text.contains(full), "{full}");
        }
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        let field = |name: &str| {
            value["fields"]
                .as_array()
                .unwrap()
                .iter()
                .find(|f| f["path"] == serde_json::json!(["env", name]))
                .unwrap()
                .clone()
        };
        let api = field("API_KEY");
        let mut tails: Vec<_> = api["conflict"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| {
                (
                    v["tail"].as_str().unwrap().to_owned(),
                    v["updatedAt"].as_u64(),
                )
            })
            .collect();
        tails.sort();
        assert_eq!(
            tails,
            vec![
                ("4f2a".to_owned(), Some(300)),
                ("9c71".to_owned(), Some(400))
            ]
        );
        // PIN을 쓴 연산의 존재 레코드는 뒤의 API_KEY 쓰기가 덮어 시각을 알 수 없습니다.
        let pin = field("PIN");
        assert!(
            pin["conflict"]
                .as_array()
                .unwrap()
                .iter()
                .all(|v| v["tail"] == "" && v["updatedAt"].is_null())
        );
        // 충돌하지 않은 칸은 값마다의 줄이 없습니다.
        assert_eq!(field("DATABASE_URL")["conflict"], serde_json::Value::Null);
        assert_eq!(
            reveal(keys, &merged, &env, &path).err(),
            Some(CommandError::InvalidArgument)
        );
    }

    /// 한 기기가 항목을 지우는 동안 다른 기기가 아이디를 고치면 항목이 제목 없이 살아납니다. 목록과
    /// 상세에 보이고 제목은 `null`입니다.
    #[test]
    fn revived_entry_without_title() {
        let (_tmp, _dir, open) = opened();
        let keys = &open.unlocked.keys;
        let (mut ours, login, _, install) = sample(keys);
        let mut theirs = ours.clone();
        ours.delete_entry(login, install, &keys.content_hasher())
            .unwrap();
        let b = Writer {
            keys,
            install: InstallId::random().unwrap(),
        };
        b.text(&mut theirs, login, &paths::username(), "team-admin", 500);
        ours.merge(&theirs).unwrap();

        let items = serde_json::to_value(list(&ours)).unwrap();
        let revived = items
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["id"] == login.to_hex())
            .unwrap();
        assert_eq!(revived["title"], serde_json::Value::Null);
        assert_eq!(revived["kind"], "login");
        assert_eq!(revived["username"], "team-admin");
        let detail =
            serde_json::to_value(detail(keys, &ours, &login, &BTreeSet::new()).unwrap()).unwrap();
        assert_eq!(detail["title"], serde_json::Value::Null);
        assert_eq!(
            detail["fields"],
            serde_json::json!([{ "class": "text", "path": ["username"], "values": ["team-admin"], "conflict": null }])
        );
        assert_eq!(search(&ours, "team").unwrap().ids, vec![login.to_hex()]);
    }

    /// 끝 네 글자는 글자(코드 포인트) 단위이고 다바이트 글자에서도 정확한 크기로 한 번만 복사합니다.
    #[test]
    fn tail_counts_characters() {
        let tail_of = |text: &str| tail(&FieldValue::Secret(secret(text)));
        assert_eq!(tail_of("가나다라마바사아"), "마바사아");
        let korean = tail_of("가나다라마바사아자");
        assert_eq!(korean, "바사아자");
        assert_eq!(korean.capacity(), korean.len());
        assert_eq!(tail_of("가나다라마바사"), "");
        assert_eq!(tail_of("test-api-key-4f2a"), "4f2a");
    }

    /// 상태와 OS 클립보드 대역. 열린 볼트(`sample`의 본문)를 main 창에 둡니다.
    fn copy_state() -> (
        tempfile::TempDir,
        AppState,
        std::sync::Arc<crate::clipboard::tests::FakeBoard>,
        EntryId,
        EntryId,
    ) {
        let (tmp, _dir, mut open) = opened();
        let (body, login, env, _) = sample(&open.unlocked.keys);
        open.body = body;
        let (clipboard, board) = crate::clipboard::tests::fake();
        let state = AppState::with_clipboard(tmp.path().join("PassVault"), clipboard);
        state.attach_window("main");
        let epoch = state.begin_unlock("main").unwrap();
        state.install(epoch, Slot::Open(Box::new(open))).unwrap();
        (tmp, state, board, login, env)
    }

    /// `vault_copy`와 같은 경로입니다(commands/clipboard.rs, `AppState::copy`).
    fn copy_in(
        state: &AppState,
        window: &str,
        id: &EntryId,
        parts: &[&str],
    ) -> Result<crate::clipboard::Copied, CommandError> {
        let path = copy_path(parts.iter().map(|p| (*p).to_owned()).collect())?;
        state.copy(window, |open, put| {
            with_field_text(&open.unlocked.keys, &open.body, id, &path, put)
        })
    }

    /// `vault_copy_env`와 같은 경로입니다.
    fn copy_env_in(
        state: &AppState,
        id: &EntryId,
    ) -> Result<crate::clipboard::Copied, CommandError> {
        state.copy("main", |open, put| {
            with_env_text(&open.unlocked.keys, &open.body, id, put)
        })
    }

    /// 비밀 칸 복사는 값을 클립보드에만 넣고 화면에는 남은 초만 돌려줍니다. 공개 칸도 같은 길로 복사합니다. 아이디와
    /// 비밀번호는 따로 들어갑니다.
    #[test]
    fn copy_puts_value_on_clipboard_only() {
        let (_tmp, state, board, login, _) = copy_state();
        let copied = copy_in(&state, "main", &login, &["password"]).unwrap();
        assert_eq!(json(&copied), "{\"seconds\":30}");
        assert_eq!(board.text().as_deref(), Some(PASSWORD));
        copy_in(&state, "main", &login, &["username"]).unwrap();
        assert_eq!(board.text().as_deref(), Some("dev@example.com"));
        copy_in(&state, "main", &login, &["notes"]).unwrap();
        assert_eq!(board.text().as_deref(), Some(NOTE));
        // 파일 칸, 목록 밖 경로, 없는 칸.
        for parts in [&["file"][..], &["secret"], &["env", "1BAD"]] {
            assert_eq!(
                copy_in(&state, "main", &login, parts).err(),
                Some(CommandError::InvalidArgument),
                "{parts:?}"
            );
        }
        assert_eq!(
            copy_in(&state, "main", &login, &["url", "x"]).err(),
            Some(CommandError::InvalidArgument)
        );
        assert_eq!(
            copy_in(&state, "main", &login, &["file_name"]).err(),
            Some(CommandError::EntryMissing)
        );
        assert_eq!(
            copy_in(&state, "main", &EntryId::random().unwrap(), &["password"]).err(),
            Some(CommandError::EntryMissing)
        );
        assert_eq!(board.text().as_deref(), Some(NOTE));
    }

    /// 다른 창과 잠근 뒤에는 복사하지 않습니다. 잠그면 우리가 넣은 값을 비우고, 다른 내용이면 두고 갑니다.
    #[test]
    fn copy_refused_when_locked_and_lock_clears() {
        let (_tmp, state, board, login, _) = copy_state();
        assert_eq!(
            copy_in(&state, "main-1", &login, &["password"]).err(),
            Some(CommandError::VaultLocked)
        );
        assert_eq!(board.text(), None);
        copy_in(&state, "main", &login, &["password"]).unwrap();
        state.lock();
        assert_eq!(board.text(), None);
        assert_eq!(
            copy_in(&state, "main", &login, &["password"]).err(),
            Some(CommandError::VaultLocked)
        );
        assert_eq!(state.clipboard().remaining(std::time::Instant::now()), None);

        let (_tmp, state, board, login, _) = copy_state();
        copy_in(&state, "main", &login, &["password"]).unwrap();
        board.copy_elsewhere("copied-elsewhere-0001");
        state.lock();
        assert_eq!(board.text().as_deref(), Some("copied-elsewhere-0001"));
    }

    /// 충돌한 칸은 복사하지 않고, 충돌한 변수가 있는 환경변수 항목은 .env 전체 복사도 하지 않습니다.
    #[test]
    fn conflicted_fields_are_not_copied() {
        let (tmp, _dir, mut open) = opened();
        let keys = &open.unlocked.keys;
        let (mut ours, login, env, install) = sample(keys);
        let mut theirs = ours.clone();
        let a = Writer { keys, install };
        let b = Writer {
            keys,
            install: InstallId::random().unwrap(),
        };
        let api = paths::env("API_KEY").unwrap();
        a.secret(&mut ours, env, &api, KEY_A, 300);
        b.secret(&mut theirs, env, &api, KEY_B, 400);
        a.text(
            &mut ours,
            login,
            &paths::username(),
            "dev-a@example.com",
            300,
        );
        b.text(
            &mut theirs,
            login,
            &paths::username(),
            "dev-b@example.com",
            400,
        );
        ours.merge(&theirs).unwrap();
        open.body = ours;
        let (clipboard, board) = crate::clipboard::tests::fake();
        let state = AppState::with_clipboard(tmp.path().join("PassVault"), clipboard);
        state.attach_window("main");
        let epoch = state.begin_unlock("main").unwrap();
        state.install(epoch, Slot::Open(Box::new(open))).unwrap();
        for (id, parts) in [(&env, &["env", "API_KEY"][..]), (&login, &["username"])] {
            assert_eq!(
                copy_in(&state, "main", id, parts).err(),
                Some(CommandError::InvalidArgument),
                "{parts:?}"
            );
        }
        assert_eq!(
            copy_env_in(&state, &env).err(),
            Some(CommandError::InvalidArgument)
        );
        // 충돌하지 않은 칸은 복사합니다.
        copy_in(&state, "main", &env, &["env", "DATABASE_URL"]).unwrap();
        assert_eq!(board.text().as_deref(), Some("test-db-0001"));
    }

    /// .env 전체 복사: 이름 순, 한 줄에 하나, 값은 인용 규칙대로입니다. 환경변수 항목이 아니면 거부합니다.
    #[test]
    fn env_copy_writes_dotenv_lines() {
        let (_tmp, state, board, login, env) = copy_state();
        assert_eq!(
            copy_env_in(&state, &env),
            Ok(crate::clipboard::Copied { seconds: 30 })
        );
        assert_eq!(
            board.text().as_deref(),
            Some(format!("API_KEY={KEY_A}\nDATABASE_URL=test-db-0001\n").as_str())
        );
        assert_eq!(
            copy_env_in(&state, &login).err(),
            Some(CommandError::InvalidArgument)
        );
        assert_eq!(
            copy_env_in(&state, &EntryId::random().unwrap()).err(),
            Some(CommandError::EntryMissing)
        );
    }

    /// .env 값의 인용: 안전한 글자만이면 그대로, 아니면 작은따옴표, `'`·`\`·줄바꿈이 있으면 큰따옴표와 이스케이프.
    /// 미리 센 길이가 쓴 길이와 같습니다.
    #[test]
    fn env_values_are_quoted() {
        let cases = [
            ("postgres://dev@db.example.com:5432/app", None),
            ("a?b", Some("'a?b'")),
            ("abc-DEF_1.2,3%+=", None),
            ("", Some("''")),
            ("two words", Some("'two words'")),
            ("a$b#c\"d`e", Some("'a$b#c\"d`e'")),
            ("한글 값", Some("'한글 값'")),
            ("it's", Some("\"it's\"")),
            ("C:\\dev", Some("\"C:\\\\dev\"")),
            ("line1\nline2\r", Some("\"line1\\nline2\\r\"")),
            ("say \"hi\"\n", Some("\"say \\\"hi\\\"\\n\"")),
            ("x'$(id)`id`", Some("\"x'\\$(id)\\`id\\`\"")),
        ];
        for (value, quoted) in cases {
            let quote = quote_of(value);
            let mut out = String::new();
            push_env_value(&mut out, value, quote);
            assert_eq!(out, quoted.unwrap_or(value), "{value:?}");
            assert_eq!(env_value_len(value, quote), out.len(), "{value:?}");
        }
    }

    /// 검색어 정규화는 정확한 크기로 한 번만 할당합니다.
    #[test]
    fn query_normalized_exact_size() {
        for query in ["ＧｉｔＨｕｂ", "İstanbul", "ﬁle", "api"] {
            let needle = normalize_query(query);
            assert_eq!(*needle, normalize(query), "{query}");
            assert_eq!(needle.capacity(), needle.len(), "{query}");
        }
    }
}
