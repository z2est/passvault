//! `crdt`의 오류.

use passvault_types::{RekeyError, TypesError};

/// `crdt`의 오류.
///
/// # Security
///
/// 오류에는 고정 위치 이름(`&'static str`)과 상한 종류만 담습니다. 본문 내용, 항목 제목,
/// 태그, 환경변수 이름, 봉인된 값, `serde_json`의 오류 문구를 담지 않습니다. 본문 JSON은
/// [`crate::VaultBody::from_json`] 하나로만 읽고, 그 함수가 모든 해석 오류를 위치 이름으로
/// 바꿉니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CrdtError {
    /// 본문 JSON의 형식이 틀렸습니다. 값은 `"body.entries.fields"` 같은 고정 위치 이름입니다.
    #[error("malformed: {0}")]
    Malformed(&'static str),
    /// 상한을 넘었습니다.
    #[error("limit exceeded: {0:?}")]
    LimitExceeded(Limit),
    /// `types`의 해석기(`CoreFields::parse`)나 생성자가 거부했습니다.
    #[error("types: {0}")]
    Types(#[from] TypesError),
    /// 그 항목이 없거나 이미 삭제되었습니다.
    #[error("no such entry")]
    NoEntry,
    /// 같은 ID의 항목이나 삭제 기록이 이미 있습니다.
    #[error("entry already exists")]
    EntryExists,
    /// 항목 종류를 알 수 없거나 둘 이상의 종류가 남아 있어 칸을 고칠 수 없습니다.
    #[error("entry kind unknown")]
    KindUnknown,
    /// 칸 경로가 목록에 없거나 그 항목 종류에 쓸 수 없습니다.
    #[error("field path not allowed")]
    PathNotAllowed,
    /// 칸 경로의 값 종류(`text`, `secret`, `file`)와 넘긴 값이 맞지 않습니다.
    #[error("value class does not match field path")]
    WrongClass,
    /// 그 칸에 현재 값이 없습니다.
    #[error("no such field")]
    NoField,
    /// 값이 허용되지 않습니다(빈 태그 등).
    #[error("invalid value")]
    InvalidValue,
    /// 넘긴 도트가 그 설치의 다음 도트가 아닙니다.
    #[error("dot is not the next dot of its install")]
    DotOutOfOrder,
    /// 두 상태에 같은 도트가 다른 자리나 다른 내용 해시로 있습니다(설치 ID 복제).
    /// 병합하지 않았습니다. 어느 설치인지는 [`crate::VaultBody::cloned_installs`]로 봅니다.
    #[error("install id cloned")]
    InstallCloned,
    /// 상대 상태가 이 상태의 정리 기준선 이전의 오래된 사본입니다(상대 `clock`이
    /// `gc_baseline`을 덮지 않음). 병합하지 않았습니다. 앱은 "항목을 골라서
    /// 가져오기"로 안내합니다.
    #[error("copy is older than the collection baseline")]
    BeforeBaseline,
    /// 두 상태의 `legacy_keys`에 같은 키 ID가 다른 내용으로 있습니다. 병합하지 않았습니다.
    #[error("legacy key conflict")]
    LegacyKeyConflict,
    /// 넘긴 설치 기록이 본문의 그 설치 기록보다 크지 않습니다(카운터가 낮거나, 같은 카운터에 다른
    /// 다이제스트). 기록을 바꾸지 않았습니다.
    #[error("settings record is not newer")]
    SettingsStale,
    /// 그 키 세대의 옛 키가 `legacy_keys`에 없습니다(유예 종료).
    #[error("unknown key")]
    UnknownKey,
    /// 키 교체 핸들(`FieldRekey`)이 거부했습니다.
    #[error("rekey: {0}")]
    Rekey(#[from] RekeyError),
}

/// 넘은 상한의 종류. [`CrdtError::LimitExceeded`]에 담깁니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Limit {
    /// 본문 평문 크기 47MiB.
    BodyPlaintext,
    /// 항목 수 20,000(현재 값이 있는 항목).
    Entries,
    /// 삭제 기록이 있는 항목 수 20,000.
    Tombstones,
    /// 항목 하나의 칸 수 1,000(환경변수 포함, 현재 값이 있는 칸).
    FieldsPerEntry,
    /// 칸·종류·삭제 기록 하나의 동시 값 64.
    ConcurrentValues,
    /// 항목 하나의 태그 64.
    TagsPerEntry,
    /// 버전 벡터·정리 기준선·확인 벡터 하나의 항목 수 256.
    VectorEntries,
    /// `legacy_keys` 4.
    LegacyKeys,
    /// 도트 카운터나 시각이 `2^53 - 1`을 넘음.
    Counter,
    /// 공개 칸 값·태그 64KiB.
    PublicValue,
    /// 본문 전체의 지운 도트(`removed`) 200,000.
    Removed,
}
