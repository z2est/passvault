//! `core`와 `crdt`가 함께 쓰는 포맷 상한.
//!
//! KDF 범위, 파일 크기, 비밀번호 입력처럼 `core`만 쓰는 상한은 `core::limits`에 둡니다.

use crate::TypesError;

/// JSON 정수와 세대·카운터의 최댓값 `2^53 - 1`.
pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// AEAD nonce 길이.
pub const NONCE_LEN: usize = 24;
/// AEAD 태그 길이.
pub const TAG_LEN: usize = 16;
/// 내용 해시, 상태 해시, 설정 다이제스트 길이.
pub const HASH_LEN: usize = 32;

/// 본문 평문(`data`를 푼 JSON) 상한 47MiB.
pub const MAX_BODY_PLAINTEXT: usize = 47 * 1024 * 1024;
/// 비밀 칸 평문 `canon(value)` 상한 1MiB.
pub const MAX_SECRET_FIELD_PLAINTEXT: usize = 1024 * 1024;
/// 공개 칸 값 상한 64KiB.
pub const MAX_PUBLIC_VALUE: usize = 64 * 1024;

/// 항목 수.
pub const MAX_ENTRIES: usize = 20_000;
/// 항목 하나의 칸 수, 환경변수 포함.
pub const MAX_FIELDS_PER_ENTRY: usize = 1_000;
/// 칸 하나의 동시 값 수(MV-Register).
pub const MAX_CONCURRENT_VALUES: usize = 64;
/// 항목 하나의 태그 수.
pub const MAX_TAGS_PER_ENTRY: usize = 64;
/// 신뢰 기기 수.
pub const MAX_DEVICES: usize = 64;
/// 버전 벡터·정리 기준선·확인 벡터 하나의 항목 수, `device_settings` 항목 수.
pub const MAX_VECTOR_ENTRIES: usize = 256;
/// 칸 경로 부분 수.
pub const MAX_FIELD_PATH_PARTS: usize = 4;
/// 칸 경로 부분 하나의 길이(바이트).
pub const MAX_FIELD_PATH_PART_LEN: usize = 256;

/// `canon` 엄격 디코더의 중첩 깊이 상한. 맨 바깥 값을 1겹으로 세어 129겹째 값을
/// 거부합니다. `serde_json`의 기본 제한(128)과 같습니다.
///
/// 비밀 칸 평문의 허용 모양은 3겹이므로 이 상한에 걸리는 정상 입력은 없고, 재귀 해석이
/// 스택을 넘지 않게 하는 장치입니다.
pub const MAX_CANON_DEPTH: usize = 128;

/// 넘은 상한의 종류. [`TypesError::LimitExceeded`]에 담깁니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Limit {
    /// `canon`의 길이·개수가 `2^32 - 1`을 넘음.
    CanonLength,
    /// `canon` 디코더의 중첩 깊이([`MAX_CANON_DEPTH`]).
    CanonDepth,
    /// 정수가 1 ~ [`MAX_SAFE_INTEGER`] 밖임.
    SafeInteger,
    /// 본문 평문 크기([`MAX_BODY_PLAINTEXT`]).
    BodyPlaintext,
    /// 봉인 암호문 길이([`crate::Sealed`]).
    SealedCiphertext,
    /// 칸 경로 부분 수([`MAX_FIELD_PATH_PARTS`]).
    FieldPathParts,
    /// 칸 경로 부분 하나의 길이([`MAX_FIELD_PATH_PART_LEN`]).
    FieldPathPartLen,
    /// 버전 벡터·정리 기준선·확인 벡터, `device_settings`의 항목 수([`MAX_VECTOR_ENTRIES`]).
    VectorEntries,
}

/// 세대·카운터 값이 1 ~ [`MAX_SAFE_INTEGER`] 안인지 확인합니다.
///
/// 도트 카운터, 버전 벡터·정리 기준선·확인 벡터 값, 설정 카운터에 씁니다.
pub fn check_counter(n: u64) -> Result<u64, TypesError> {
    if (1..=MAX_SAFE_INTEGER).contains(&n) {
        Ok(n)
    } else {
        Err(TypesError::LimitExceeded(Limit::SafeInteger))
    }
}
