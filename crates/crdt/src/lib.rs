//! 볼트 본문의 상태 기반 CRDT.
//!
//! - [`Dot`], [`VersionVector`]: 도트와 버전 벡터.
//! - [`MvRegister`], [`OrSet`], [`OrMap`]: 인과 문맥이 있는 도트 저장소. 병합 규칙은
//!   모듈 [`store`] 문서에 있습니다.
//! - [`VaultBody`]: 항목(존재·칸·태그), 환경변수 맵, 삭제 기록, 충돌 보관과 해결, 본문 JSON.
//! - 병합과 정리: 파일 경로의 [`VaultBody::merge`], 동기화의 [`VaultBody::merge_sync`], 혼자 쓰는
//!   볼트의 [`VaultBody::collect_solo`]와 옛 키 버리기 [`VaultBody::retire_legacy_solo`], 정리 규칙과
//!   기준선 이전 사본 거부.
//! - [`VaultBody::record_settings`]: 설치마다 보안 설정 기록.
//! - [`VaultBody::state_hash`]: 상태 해시 입력. [`VaultBody::cloned_installs`]:
//!   설치 ID 복제 감지.
//! - 키 교체: [`VaultBody::rekey`], [`VaultBody::record_rotation`],
//!   [`VaultBody::check_old_generation`].
//! - [`FieldClass::of`]: 칸 경로 목록과 공개·비밀 구분.
//!
//! # Security
//!
//! 이 크레이트는 `passvault-types`에만 의존하고 `core`(키와 비밀 평문 타입)에 의존하지
//! 않습니다. 비밀 칸은 봉인된 바이트(`Sealed`)로만 보관·비교·직렬화하고 열지
//! 않습니다. 공개 값의 해시는 호출한 쪽이 넘긴 `ContentHashing` 핸들로만 계산하고, 비밀 칸의
//! 해시는 호출한 쪽이 봉인할 때 계산한 값을 그대로 받습니다. 병합과 최신 판단에 시계를 쓰지
//! 않습니다. 라이브러리는 로그를 남기지 않습니다.
//!
//! 본문을 버리면(잠금) 공개 문자열(공개 칸 값, 태그, 칸 경로)을 0으로 덮습니다. 덮는 것은
//! [`FieldContent`]·태그·[`passvault_types::FieldPath`]의 `Drop`이라 본문 밖의 사본(병합 중 복사,
//! 상태 해시의 자리)도 버릴 때 덮입니다.

#![warn(missing_docs)]

mod body;
mod dot;
mod entry;
mod error;
mod hash;
mod json;
mod merge;
mod rotation;
pub mod store;

pub use body::{
    LegacyKey, MAX_ENTRY_RECORDS, MAX_LEGACY_KEYS, MAX_REMOVED, MAX_TOMBSTONES, VaultBody,
};
pub use dot::{Dot, VersionVector};
pub use entry::{Entry, EntryKind, FieldClass, FieldContent, KindRecord, paths};
pub use error::{CrdtError, Limit};
pub use hash::HashHeader;
pub use rotation::OldGeneration;
pub use store::{DotStore, Dotted, MvRegister, OrMap, OrSet, Payload};

/// 공개 문자열을 0으로 덮고 비웁니다([`passvault_types::wipe_string`]). 이 크레이트 테스트는 덮은
/// 바이트 수를 스레드마다 셉니다.
pub(crate) fn wipe_text(text: &mut String) {
    #[cfg(test)]
    probe::add(text.len());
    passvault_types::wipe_string(text);
}

impl VaultBody {
    /// 열린 본문 JSON을 읽습니다. 본문을 읽는 유일한 함수입니다.
    ///
    /// `min_app_version`과 `device_settings`는
    /// `passvault_types::body::CoreFields::parse`의 결과를 씁니다.
    ///
    /// 거부하는 것: 47MiB 초과, 알 수 없는 필드, 중복 키(구조체와 맵 모두), 실수·음수·
    /// `2^53 - 1` 초과 정수(시각은 0 허용), 개수 상한 초과, 칸 경로 목록에 없는
    /// 경로, 경로의 값 종류와 맞지 않는 값(`value`·`sealed`), 빈 배열·빈 객체·빈 항목, 본문
    /// 전체에서 두 번 나오는 도트, `clock`이 덮지 않는 도트·정리 기준선·확인 벡터·
    /// `rotation_clock`, 빈 확인 벡터, 정리 기준선이 덮는 지운 도트·삭제 기록·옛 키(정리되지
    /// 않은 상태), 비어 있지 않은 `devices`.
    ///
    /// # Security
    ///
    /// 오류에는 `"body.entries.fields"` 같은 고정 위치 이름이나 상한 종류만 담고, 본문 내용과
    /// `serde_json`의 오류 문구를 담지 않습니다. `serde_json`의 중첩 깊이 제한을 그대로 둡니다.
    pub fn from_json(body: &[u8]) -> Result<Self, CrdtError> {
        json::parse(body)
    }

    /// 본문 JSON을 씁니다. 같은 상태는 언제나 같은 바이트가 되고, [`VaultBody::from_json`]으로
    /// 다시 읽으면 같은 상태입니다. 47MiB를 넘으면 `LimitExceeded`입니다.
    ///
    /// # Security
    ///
    /// 결과에는 공개 칸 평문(제목, 아이디, URL, 태그)이 들어 있습니다. 정확한 크기로 한 번만
    /// 할당하므로 재할당으로 남는 옛 버퍼는 없습니다. 호출한 쪽은 결과를 곧바로 봉인하고
    /// 지웁니다.
    pub fn to_json(&self) -> Result<Vec<u8>, CrdtError> {
        json::write(self)
    }
}

#[cfg(test)]
pub(crate) mod probe {
    use std::cell::Cell;

    thread_local!(static WIPED: Cell<usize> = const { Cell::new(0) });

    pub(crate) fn add(n: usize) {
        WIPED.with(|c| c.set(c.get() + n));
    }

    /// `f`가 도는 동안 [`super::wipe_text`]가 덮은 바이트 수.
    pub(crate) fn during(f: impl FnOnce()) -> usize {
        let before = WIPED.with(Cell::get);
        f();
        WIPED.with(Cell::get) - before
    }
}
