//! passvault-host 라이브러리: 크롬 확장, 호스트 `passvault-host`, 앱이 주고받는 메시지와 인증.
//!
//! - [`protocol`]: 메시지 타입, 인자 검증, 오류 코드, 크기 상한.
//! - [`frame`]: 틀 읽기·쓰기. 확장 ↔ 호스트는 Native Messaging(네이티브 바이트 순서), 호스트 ↔
//!   앱은 소켓(big-endian)입니다.
//! - [`auth`]: 토큰 질문-응답(ISO/IEC 9798-4 3단계 상호 인증, HMAC-SHA256).
//! - [`identity`]: 호스트 이름, 확장 ID, 팀 ID·서명 식별자, 소켓·토큰 자리 같은 고정 이름.
//! - `secret_scan`: 응답 바이트에 비밀값이 나오는지 찾는 테스트 도구. 이 크레이트의 단위 테스트와 기능
//!   `test-tools`(앱의 dev 의존만 켬)에서만 들어갑니다. 호스트 바이너리와 앱 릴리스에는 없습니다.
//!   통합 테스트(`tests/protocol.rs`)는 같은 원본 파일을 `#[path]`로 넣어 씁니다.
//!
//! 앱(`app/src-tauri`)과 호스트 바이너리가 같은 타입을 씁니다. 확장의 TypeScript 타입
//! `extension/src/protocol.gen.ts`는 이 크레이트의 테스트가 `ts-rs`로 만들고 대조합니다.
//!
//! # Security
//!
//! - 메시지 타입에 비밀값(비밀번호, 메모, 추가 칸, 환경변수 값)을 담는 필드가 없습니다. 새 필드를
//!   더할 때 이 원칙을 지킵니다.
//! - 받은 메시지는 모두 신뢰하지 않는 입력입니다. 틀 길이는 버퍼를 잡기 전에 상한과 비교하고, JSON은
//!   모르는 키와 중복 키를 거부하며, 해석한 뒤 값 규칙으로 다시 봅니다. 받은 바이트를 그대로
//!   넘기지 않고 해석한 값을 다시 직렬화합니다.
//! - 오류에는 고정 위치 이름과 종류만 담습니다. 출처, 검색어, 항목 ID·제목, 토큰, 넌스를 담지 않습니다.
//!   이 크레이트는 로그를 남기지 않습니다.
//! - 메시지 타입의 `Debug`는 공개 정보(제목, 아이디, 출처)를 그대로 보입니다. 로그에 쓰지 않습니다.
//!   검색어([`protocol::Query`])만 `Debug`에서 가립니다.
//! - 이 크레이트는 볼트를 열지 않고 `core`·`crdt`·`sync`에 의존하지 않습니다.

#![warn(missing_docs)]

pub mod auth;
pub mod frame;
pub mod identity;
pub mod protocol;
#[cfg(any(test, feature = "test-tools"))]
#[doc(hidden)]
pub mod secret_scan;

#[cfg(test)]
mod ts_export;

/// 소문자 hex 글자(`0-9a-f`)로만 됐는지. 항목 ID와 넌스·MAC은 대문자 hex를 받지 않습니다.
fn is_lower_hex(text: &str) -> bool {
    text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
