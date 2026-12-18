//! `passvault-core`와 `passvault-crdt`가 함께 쓰는 타입.
//!
//! ID와 세대, 정규 직렬화(`canon`)와 엄격 디코더, 봉인된 바이트(`Sealed`), 해시 값, 해시
//! 자리와 공개 값, 앱 버전, 핸들 트레이트, 본문 공용 필드 해석기(`body::CoreFields`), 공용
//! 상한, 환경변수 이름 규칙([`check_env_name`]), 버릴 때 공개 문자열을 덮는 함수([`wipe_string`])를
//! 담습니다.
//!
//! # Security
//!
//! 이 크레이트는 암호 크레이트와 `zeroize`에 의존하지 않고, 키·비밀 타입·HMAC 계산을 담지
//! 않습니다. `crdt`는 이 크레이트에만 일반 의존하므로 키와 비밀 평문 타입에 컴파일 단계에서
//! 닿지 못합니다. 해시와 다시 봉인은 `core`가 구현한 핸들 트레이트로만 합니다.

#![warn(missing_docs)]

pub mod body;
pub mod canon;
mod encoding;
mod env_name;
mod error;
mod handle;
mod id;
pub mod limits;
mod location;
mod sealed;
mod version;
mod wipe;

pub use env_name::check_env_name;
pub use error::{RekeyError, TypesError};
pub use handle::{ContentHashing, FieldRekey, StateHashing};
pub use id::{BlobId, EntryId, Epoch, Generation, InstallId, KeyId, KeyRef, VaultId};
pub use location::{FieldPath, Location, PublicValue};
pub use sealed::{ContentHash, Sealed, StateHash};
pub use version::AppVersion;
pub use wipe::{wipe_bytes, wipe_string};
