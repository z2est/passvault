//! 항목, 칸 경로 목록, 칸 값.

use std::cmp::Ordering;
use std::fmt;

use passvault_types::limits::MAX_SAFE_INTEGER;
use passvault_types::{FieldPath, Sealed, check_env_name};

use crate::dot::{Dot, VersionVector};
use crate::error::CrdtError;
use crate::store::{DotStore, MvRegister, OrMap, OrSet, Payload};

/// 항목 종류. 본문 JSON에서는 `"login"`, `"env"`, `"file"`, `"note"`입니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntryKind {
    /// 로그인.
    Login,
    /// 환경변수.
    Env,
    /// 파일.
    File,
    /// 메모.
    Note,
}

impl EntryKind {
    /// 본문 JSON과 내용 해시(`PublicValue::Kind`)에 쓰는 이름.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Env => "env",
            Self::File => "file",
            Self::Note => "note",
        }
    }

    /// 이름에서 얻습니다.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "login" => Self::Login,
            "env" => Self::Env,
            "file" => Self::File,
            "note" => Self::Note,
            _ => return None,
        })
    }

    /// 이 종류의 항목에 그 칸을 쓸 수 있는지. 칸 경로가 목록에 없으면 `false`.
    pub fn allows(self, path: &FieldPath) -> bool {
        let Some(name) = FieldName::of(path) else {
            return false;
        };
        use FieldName as F;
        match self {
            Self::Login => matches!(
                name,
                F::Title
                    | F::Username
                    | F::Url
                    | F::Password
                    | F::Notes
                    | F::ExtraName
                    | F::ExtraValue
            ),
            Self::Env => matches!(name, F::Title | F::Env),
            Self::File => matches!(name, F::Title | F::FileName | F::FileSize | F::File),
            Self::Note => matches!(name, F::Title | F::Notes),
        }
    }
}

/// 칸 값의 종류.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FieldClass {
    /// 공개 칸. 평문 문자열로 본문에 두고 `ContentHashing::hash_public`으로 해시합니다.
    Text,
    /// 비밀 칸. 호출한 쪽(`core`)이 봉인한 값과 해시를 받습니다.
    Secret,
    /// 파일 참조 `{blob_id, size}`. 비밀 칸과 같이 봉인한 값을 받습니다.
    File,
}

impl FieldClass {
    /// 칸 경로의 값 종류. 목록에 없는 경로면 `None`.
    ///
    /// | 경로 | 종류 |
    /// |---|---|
    /// | `["title"]`, `["username"]`, `["url"]`, `["file_name"]`, `["file_size"]` | `text` |
    /// | `["password"]`, `["notes"]`, `["env", <변수 이름>]` | `secret` |
    /// | `["extra", <칸 ID>, "name"]`, `["extra", <칸 ID>, "value"]` | `secret` |
    /// | `["file"]` | `file` |
    ///
    /// `<칸 ID>`는 소문자 hex 32자, `<변수 이름>`은 `[A-Za-z_][A-Za-z0-9_]*`이고 1 ~ 256바이트입니다.
    /// 변수 이름 규칙은 [`passvault_types::check_env_name`] 한 곳에 있고 `passvault-core`의
    /// `validate_env_name`도 같은 함수를 부릅니다. 셸과 `.env` 파일이 모두 받는 이름만 허용합니다.
    pub fn of(path: &FieldPath) -> Option<Self> {
        Some(match FieldName::of(path)? {
            FieldName::Title
            | FieldName::Username
            | FieldName::Url
            | FieldName::FileName
            | FieldName::FileSize => Self::Text,
            FieldName::Password
            | FieldName::Notes
            | FieldName::Env
            | FieldName::ExtraName
            | FieldName::ExtraValue => Self::Secret,
            FieldName::File => Self::File,
        })
    }

    /// 봉인된 값을 담는 종류인지.
    pub const fn is_sealed(self) -> bool {
        matches!(self, Self::Secret | Self::File)
    }
}

/// 칸 경로 목록의 이름. `FieldClass::of`와 `EntryKind::allows`가 같은 목록을 쓰게 합니다.
#[derive(Clone, Copy)]
enum FieldName {
    Title,
    Username,
    Url,
    Password,
    Notes,
    FileName,
    FileSize,
    File,
    Env,
    ExtraName,
    ExtraValue,
}

impl FieldName {
    fn of(path: &FieldPath) -> Option<Self> {
        Some(match path.parts() {
            [one] => match one.as_str() {
                "title" => Self::Title,
                "username" => Self::Username,
                "url" => Self::Url,
                "password" => Self::Password,
                "notes" => Self::Notes,
                "file_name" => Self::FileName,
                "file_size" => Self::FileSize,
                "file" => Self::File,
                _ => return None,
            },
            [env, name] if env == "env" && check_env_name(name).is_ok() => Self::Env,
            [extra, id, part] if extra == "extra" && is_extra_id(id) => match part.as_str() {
                "name" => Self::ExtraName,
                "value" => Self::ExtraValue,
                _ => return None,
            },
            _ => return None,
        })
    }
}

/// 쓰기 연산이 공개 칸 값에 더 보는 규칙(본문 해석은 보지 않음). 지금은 `["file_size"]`의 앞자리
/// 0이 없는 10진수(`0` ~ `2^53 - 1`, JSON 정수 범위 1.2)뿐입니다.
pub(crate) fn check_text_value(path: &FieldPath, value: &str) -> Result<(), CrdtError> {
    match FieldName::of(path) {
        // 숫자만, 앞자리 0 없음(`"0"`은 허용). `u64` 해석은 `+`를 받으므로 숫자인지 먼저 봅니다.
        // 비교용 문자열을 새로 만들지 않습니다(덮지 않는 사본이 생기지 않게).
        Some(FieldName::FileSize) => {
            let decimal = value.bytes().all(|b| b.is_ascii_digit())
                && (value == "0" || !value.starts_with('0'));
            match value.parse::<u64>() {
                Ok(n) if decimal && n <= MAX_SAFE_INTEGER => Ok(()),
                _ => Err(CrdtError::InvalidValue),
            }
        }
        _ => Ok(()),
    }
}

fn is_extra_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// 칸 경로를 만드는 함수들.
pub mod paths {
    use passvault_types::FieldPath;

    use crate::error::CrdtError;

    fn one(name: &str) -> FieldPath {
        // 한 부분이고 256바이트 이하이므로 실패하지 않습니다.
        FieldPath::new(vec![name.to_owned()]).unwrap_or_else(|_| unreachable!())
    }

    /// `["title"]`: 제목(공개).
    pub fn title() -> FieldPath {
        one("title")
    }
    /// `["username"]`: 아이디(공개).
    pub fn username() -> FieldPath {
        one("username")
    }
    /// `["url"]`: URL(공개).
    pub fn url() -> FieldPath {
        one("url")
    }
    /// `["password"]`: 비밀번호(비밀).
    pub fn password() -> FieldPath {
        one("password")
    }
    /// `["notes"]`: 로그인의 메모, 메모 항목의 본문(비밀).
    pub fn notes() -> FieldPath {
        one("notes")
    }
    /// `["file_name"]`: 파일 이름(공개).
    pub fn file_name() -> FieldPath {
        one("file_name")
    }
    /// `["file_size"]`: 화면에 보이는 파일 크기(공개, 10진수 문자열). 실제 크기는 봉인된
    /// 파일 참조의 `size`이고 블롭을 열 때 확인합니다.
    ///
    /// 쓰기 연산([`crate::VaultBody::set_text`])은 앞자리 0이 없는 10진수(`0` ~ `2^53 - 1`)만
    /// 받습니다. 본문 해석([`crate::VaultBody::from_json`])과 병합은 값을 검사하지 않고 받습니다.
    /// 이 칸이 틀려도 화면 표시만 틀리고(실제 크기는 블롭을 열 때 `BlobSize`로 확인), 해석에서
    /// 거부하면 표시 칸 하나 때문에 본문 전체를 열지 못하기 때문입니다. 앱은 값이 10진수가 아니면
    /// 파일 참조의 `size`로 표시하고, 이 칸을 옮겨 쓸 때(항목을 골라서 가져오기, 설치 ID 재발급)도
    /// 10진수가 아니면 `size`에서 다시 만듭니다.
    pub fn file_size() -> FieldPath {
        one("file_size")
    }
    /// `["file"]`: 파일 참조 `{blob_id, size}`(비밀).
    pub fn file() -> FieldPath {
        one("file")
    }

    /// `["env", name]`: 환경변수 값(비밀). 이름은 `[A-Za-z_][A-Za-z0-9_]*`, 1 ~ 256바이트입니다.
    pub fn env(name: &str) -> Result<FieldPath, CrdtError> {
        listed(&["env", name])
    }

    /// `["extra", id, "name"]`: 로그인 추가 칸의 이름(비밀). `id`는 소문자 hex 32자입니다.
    pub fn extra_name(id: &str) -> Result<FieldPath, CrdtError> {
        listed(&["extra", id, "name"])
    }

    /// `["extra", id, "value"]`: 로그인 추가 칸의 값(비밀). `id`는 소문자 hex 32자입니다.
    pub fn extra_value(id: &str) -> Result<FieldPath, CrdtError> {
        listed(&["extra", id, "value"])
    }

    /// 목록에 있는 경로만 만듭니다.
    fn listed(parts: &[&str]) -> Result<FieldPath, CrdtError> {
        let path = FieldPath::new(parts.iter().map(|p| (*p).to_owned()).collect())?;
        super::FieldName::of(&path)
            .map(|_| path)
            .ok_or(CrdtError::PathNotAllowed)
    }
}

/// 칸 하나의 값.
///
/// # Security
///
/// `Sealed`는 봉인된 바이트이고 이 크레이트는 열지 않습니다. `Debug`는 공개 값의 내용도
/// 보여 주지 않고 길이만 보여 줍니다(로그에 제목·아이디가 남지 않게).
///
/// 버릴 때 공개 칸의 평문을 0으로 덮습니다([`passvault_types::wipe_string`]). 봉인된 값은 덮지
/// 않습니다(암호문이고, 그 키는 잠글 때 `core`가 지웁니다).
#[derive(Clone, PartialEq, Eq)]
pub enum FieldContent {
    /// 공개 칸의 평문.
    Text(String),
    /// 비밀 칸·파일 참조의 봉인된 값.
    Sealed(Sealed),
}

impl FieldContent {
    /// 공개 칸이면 평문.
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s),
            Self::Sealed(_) => None,
        }
    }

    /// 봉인된 칸이면 봉인된 값.
    pub fn as_sealed(&self) -> Option<&Sealed> {
        match self {
            Self::Text(_) => None,
            Self::Sealed(s) => Some(s),
        }
    }
}

impl Drop for FieldContent {
    fn drop(&mut self) {
        if let Self::Text(text) = self {
            crate::wipe_text(text);
        }
    }
}

impl fmt::Debug for FieldContent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(s) => write!(f, "Text(len={})", s.len()),
            Self::Sealed(s) => write!(f, "{s:?}"),
        }
    }
}

impl Payload for FieldContent {
    fn total_cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Text(a), Self::Text(b)) => a.cmp(b),
            (Self::Text(_), Self::Sealed(_)) => Ordering::Less,
            (Self::Sealed(_), Self::Text(_)) => Ordering::Greater,
            (Self::Sealed(a), Self::Sealed(b)) => a
                .nonce()
                .cmp(b.nonce())
                .then_with(|| a.ciphertext().cmp(b.ciphertext())),
        }
    }
}

/// 항목 존재 레지스터의 값: 종류와 그 쓰기의 시각(표시용).
///
/// 항목을 만들 때와 항목을 고칠 때마다 새 도트로 씁니다. 그래서 삭제와 동시에 고친 항목은
/// 고친 쪽의 존재 도트가 남아 종류를 잃지 않습니다. `updated_at`은 화면 표시("3일 전 수정")에만
/// 쓰고 병합과 최신 판단에 쓰지 않습니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KindRecord {
    /// 항목 종류.
    pub kind: EntryKind,
    /// 쓴 시각(유닉스 초, 표시용). 호출한 쪽이 넘깁니다.
    pub updated_at: u64,
}

impl Payload for KindRecord {
    fn total_cmp(&self, other: &Self) -> Ordering {
        self.cmp(other)
    }
}

/// 태그 하나. `Debug`는 길이만 보여 줍니다. 버릴 때 0으로 덮습니다.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Tag(pub(crate) String);

impl Drop for Tag {
    fn drop(&mut self) {
        crate::wipe_text(&mut self.0);
    }
}

impl fmt::Debug for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Tag(len={})", self.0.len())
    }
}

/// 항목 하나의 상태.
///
/// 존재 레지스터(`kind`), 칸 OR-Map(칸 경로 → MV-Register), 태그 OR-Set으로 이루어집니다.
/// 현재 값이 하나라도 있으면 목록에 보이는 항목입니다.
///
/// # Security
///
/// `Debug`는 칸 경로(환경변수 이름, 추가 칸 ID)와 태그를 보이지 않고 도트와 개수만 보입니다.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Entry {
    pub(crate) kind: MvRegister<KindRecord>,
    pub(crate) fields: OrMap<FieldPath, MvRegister<FieldContent>>,
    pub(crate) tags: OrSet<Tag>,
}

impl Entry {
    /// 항목 종류. 남은 존재 값이 모두 같은 종류일 때만 `Some`입니다.
    pub fn kind(&self) -> Option<EntryKind> {
        let mut kinds = self.kind.values().map(|(_, v)| v.value.kind);
        let first = kinds.next()?;
        kinds.all(|k| k == first).then_some(first)
    }

    /// 존재 레지스터(도트, 내용 해시, 종류와 시각).
    pub fn kind_register(&self) -> &MvRegister<KindRecord> {
        &self.kind
    }

    /// 마지막으로 고친 시각(표시용). 존재 값 중 가장 늦은 `updated_at`.
    pub fn updated_at(&self) -> Option<u64> {
        self.kind.values().map(|(_, v)| v.value.updated_at).max()
    }

    /// 현재 값이 있는 칸의 레지스터.
    pub fn field(&self, path: &FieldPath) -> Option<&MvRegister<FieldContent>> {
        self.fields.get(path).filter(|r| !r.is_unset())
    }

    /// 현재 값이 있는 칸을 경로 순으로 돌려줍니다.
    pub fn fields(&self) -> impl Iterator<Item = (&FieldPath, &MvRegister<FieldContent>)> {
        self.fields.iter().filter(|(_, r)| !r.is_unset())
    }

    /// 칸마다의 레지스터. 현재 값 없이 지운 도트(`removed`)만 남은 칸도 포함합니다.
    pub fn all_fields(&self) -> impl Iterator<Item = (&FieldPath, &MvRegister<FieldContent>)> {
        self.fields.iter()
    }

    /// 태그를 순서대로 돌려줍니다.
    pub fn tags(&self) -> impl Iterator<Item = &str> {
        self.tags.elements().map(|t| t.0.as_str())
    }

    /// 태그마다 그 태그를 더한 도트와 내용 해시.
    pub fn tag_dots(
        &self,
    ) -> impl Iterator<Item = (&str, &std::collections::BTreeMap<Dot, crate::Dotted<()>>)> {
        self.tags.dotted().map(|(t, d)| (t.0.as_str(), d))
    }

    /// 지운 태그의 도트.
    pub fn removed_tag_dots(&self) -> impl Iterator<Item = &Dot> {
        self.tags.removed()
    }

    /// 충돌한 칸이 있는지.
    pub fn has_conflict(&self) -> bool {
        self.fields().any(|(_, r)| r.is_conflict())
    }

    /// 현재 값이 하나라도 있는지. 없으면 삭제된 항목이고 `removed`만 남아 있습니다.
    pub fn is_live(&self) -> bool {
        !self.kind.is_unset() || self.fields().next().is_some() || !self.tags.is_unset()
    }

    /// 현재 값이 있는 칸 수.
    pub(crate) fn live_field_count(&self) -> usize {
        self.fields().count()
    }

    /// 현재 값의 도트 수(존재, 칸, 태그). 항목을 지우면 이만큼 `removed`가 늡니다.
    pub(crate) fn live_count(&self) -> usize {
        self.kind.value_count()
            + self
                .fields
                .values()
                .map(MvRegister::value_count)
                .sum::<usize>()
            + self
                .tags
                .dotted()
                .map(|(_, dots)| dots.len())
                .sum::<usize>()
    }

    /// 모든 현재 값을 지웁니다(항목 삭제).
    pub(crate) fn clear(&mut self) {
        self.kind.clear();
        self.fields.values_mut().for_each(MvRegister::clear);
        self.tags.clear();
    }

    /// 같은 자리의 현재 값과 `removed`에 같은 도트가 있는지.
    pub(crate) fn overlaps(&self) -> bool {
        self.kind.overlaps()
            || self.fields.values().any(MvRegister::overlaps)
            || self.tags.overlaps()
    }
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // 칸마다 경로 대신 (현재 값 도트, 지운 도트)만 보입니다.
        let fields: Vec<(Vec<&Dot>, Vec<&Dot>)> = self
            .fields
            .iter()
            .map(|(_, r)| (r.values().map(|(d, _)| d).collect(), r.removed().collect()))
            .collect();
        let tags: Vec<Vec<&Dot>> = self
            .tags
            .dotted()
            .map(|(_, d)| d.keys().collect())
            .collect();
        f.debug_struct("Entry")
            .field("kind", &self.kind)
            .field("fields", &fields)
            .field("tags", &tags)
            .field("removed_tags", &self.tags.removed().collect::<Vec<_>>())
            .finish()
    }
}

impl DotStore for Entry {
    fn join(&mut self, other: &Self, ours: &VersionVector, theirs: &VersionVector) {
        self.kind.join(&other.kind, ours, theirs);
        self.fields.join(&other.fields, ours, theirs);
        self.tags.join(&other.tags, ours, theirs);
    }

    fn is_empty(&self) -> bool {
        self.kind.is_empty() && self.fields.is_empty() && self.tags.is_empty()
    }

    fn all_dots(&self, f: &mut dyn FnMut(&Dot) -> bool) -> bool {
        self.kind.all_dots(f) && self.fields.all_dots(f) && self.tags.all_dots(f)
    }

    fn prune_removed(&mut self, baseline: &VersionVector) -> usize {
        self.kind.prune_removed(baseline)
            + self.fields.prune_removed(baseline)
            + self.tags.prune_removed(baseline)
    }

    fn removed_count(&self) -> usize {
        self.kind.removed_count() + self.fields.removed_count() + self.tags.removed_count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(parts: &[&str]) -> FieldPath {
        FieldPath::new(parts.iter().map(|s| (*s).to_owned()).collect()).unwrap()
    }

    #[test]
    fn path_list() {
        let id = "0123456789abcdef0123456789abcdef";
        let cases: &[(&[&str], Option<FieldClass>)] = &[
            (&["title"], Some(FieldClass::Text)),
            (&["username"], Some(FieldClass::Text)),
            (&["url"], Some(FieldClass::Text)),
            (&["file_name"], Some(FieldClass::Text)),
            (&["file_size"], Some(FieldClass::Text)),
            (&["password"], Some(FieldClass::Secret)),
            (&["notes"], Some(FieldClass::Secret)),
            (&["file"], Some(FieldClass::File)),
            (&["env", "API_KEY"], Some(FieldClass::Secret)),
            (&["extra", id, "name"], Some(FieldClass::Secret)),
            (&["extra", id, "value"], Some(FieldClass::Secret)),
            (&["env", ""], None),
            (&["env"], None),
            (&["env", "A", "B"], None),
            (&["extra", "0123", "name"], None),
            (&["extra", "0123456789ABCDEF0123456789ABCDEF", "name"], None),
            (&["extra", id, "label"], None),
            (&["Title"], None),
            (&["tags"], None),
        ];
        for (parts, class) in cases {
            assert_eq!(FieldClass::of(&path(parts)), *class, "{parts:?}");
        }
    }

    #[test]
    fn kinds_allow_plan_fields() {
        let id = "0123456789abcdef0123456789abcdef";
        assert!(EntryKind::Login.allows(&paths::password()));
        assert!(EntryKind::Login.allows(&paths::extra_value(id).unwrap()));
        assert!(!EntryKind::Login.allows(&paths::env("A").unwrap()));
        assert!(EntryKind::Env.allows(&paths::env("A").unwrap()));
        assert!(!EntryKind::Env.allows(&paths::password()));
        assert!(EntryKind::File.allows(&paths::file()));
        assert!(EntryKind::File.allows(&paths::file_size()));
        assert!(!EntryKind::File.allows(&paths::notes()));
        assert!(EntryKind::Note.allows(&paths::notes()));
        assert!(!EntryKind::Note.allows(&paths::url()));
        for kind in [
            EntryKind::Login,
            EntryKind::Env,
            EntryKind::File,
            EntryKind::Note,
        ] {
            assert!(kind.allows(&paths::title()));
            assert_eq!(EntryKind::parse(kind.as_str()), Some(kind));
        }
        assert!(paths::env("").is_err());
        for bad in ["1A", "A-B", "A B", "A=B", "A\nB", "#A", "É", "A.B"] {
            assert!(paths::env(bad).is_err(), "{bad}");
        }
        for good in ["A", "_", "a_b", "API_KEY_2", &"Z".repeat(256)] {
            assert!(paths::env(good).is_ok(), "{good}");
        }
        assert!(paths::env(&"Z".repeat(257)).is_err());
        assert!(paths::extra_name("xyz").is_err());
    }

    #[test]
    fn debug_hides_public_text() {
        let shown = format!("{:?}", FieldContent::Text("Example Title".into()));
        assert!(!shown.contains("Example"));
        assert!(!format!("{:?}", Tag("private-tag".into())).contains("private"));
    }

    #[test]
    fn entry_debug_hides_paths_and_tags() {
        use passvault_types::{ContentHash, InstallId};

        let dot = Dot::new(InstallId::from_bytes([1; 16]), 1).unwrap();
        let hash = ContentHash::from_bytes([2; 32]);
        let mut entry = Entry::default();
        entry
            .fields
            .entry(paths::env("STRIPE_SECRET").unwrap())
            .write(
                dot,
                crate::Dotted {
                    hash,
                    value: FieldContent::Text("v".into()),
                },
            );
        entry.tags.add(Tag("private-tag".into()), dot, hash);
        let shown = format!("{entry:?}");
        assert!(!shown.contains("STRIPE"), "{shown}");
        assert!(!shown.contains("env"), "{shown}");
        assert!(!shown.contains("private"), "{shown}");
    }
}
