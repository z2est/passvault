//! `types`의 오류.

use crate::limits::Limit;

/// `types`의 해석·검증·생성 오류.
///
/// # Security
///
/// 오류에는 고정 위치 이름(`&'static str`)과 상한 종류만 담습니다. 입력 값, 비밀값,
/// 항목 제목, 파일 이름은 담지 않습니다. 이 크레이트의 함수(`CoreFields::parse` 등)는
/// `serde_json`의 오류 메시지를 위치 이름으로 바꿔 돌려줍니다. 공개 타입의 `Deserialize`를
/// 직접 부르는 쪽은 `serde_json` 오류를 받으므로, 같은 규칙으로 그 문구를 버려야 합니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TypesError {
    /// 형식이 틀렸습니다. 값은 `"canon.map_order"`, `"body.device_settings"` 같은 고정 위치 이름입니다.
    #[error("malformed: {0}")]
    Malformed(&'static str),
    /// 상한을 넘었습니다.
    #[error("limit exceeded: {0:?}")]
    LimitExceeded(Limit),
    /// OS 난수를 얻지 못했습니다.
    #[error("random source failed")]
    Rng,
}

/// [`crate::FieldRekey`] 구현이 돌려주는 오류.
///
/// # Security
///
/// [`TypesError`]와 같은 규칙으로 값을 담지 않습니다. 열기 실패, 모양 불일치, 내용 해시
/// 불일치를 구분하지 않고 [`RekeyError::SealAuth`] 하나로 알립니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RekeyError {
    /// 옛 키 세대로 열지 못했거나, 연 값의 모양 또는 내용 해시가 맞지 않습니다.
    #[error("sealed value authentication failed")]
    SealAuth,
    /// 상한을 넘었습니다.
    #[error("limit exceeded: {0:?}")]
    LimitExceeded(Limit),
    /// OS 난수를 얻지 못했습니다.
    #[error("random source failed")]
    Rng,
}
