//! 최소 앱 버전.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::TypesError;
use crate::canon::Value;
use crate::encoding::deserialize_str;

/// 앱 버전 `MAJOR.MINOR.PATCH`.
///
/// 비교는 `(major, minor, patch)`의 숫자 사전순입니다(필드 순서대로 파생한 `Ord`).
///
/// # Security
///
/// `serde`로 직접 역직렬화할 때 나는 오류(`serde_json::Error` 등)의 문구에는 입력 일부(받은 문자열,
/// 숫자, 모르는 필드 이름)가 들어갈 수 있습니다. 호출한 쪽은 그 문구를 오류·로그·화면으로 내보내지
/// 말고, [`crate::body::CoreFields::parse`]처럼 고정 위치 이름으로 바꿉니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AppVersion {
    /// 주 버전.
    pub major: u16,
    /// 부 버전.
    pub minor: u16,
    /// 수 버전.
    pub patch: u16,
}

impl AppVersion {
    /// 세 숫자로 만듭니다.
    pub const fn new(major: u16, minor: u16, patch: u16) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// `"MAJOR.MINOR.PATCH"`를 엄격하게 해석합니다.
    ///
    /// 각 부분은 10진수 숫자만, 앞자리 0 없음(`0`은 허용), 0 ~ 65535입니다. 접두 `v`,
    /// 사전 릴리스(`-beta`), 빌드 메타데이터(`+…`), 부분 수가 셋이 아닌 값을 거부합니다.
    pub fn parse(s: &str) -> Result<Self, TypesError> {
        let malformed = TypesError::Malformed("min_app_version");
        let mut parts = s.split('.');
        let mut next = || parts.next().and_then(parse_part).ok_or(malformed);
        let version = Self::new(next()?, next()?, next()?);
        if parts.next().is_some() {
            return Err(malformed);
        }
        Ok(version)
    }

    /// 상태 해시에 넣는 `LIST[UINT major, UINT minor, UINT patch]`.
    pub fn to_canon(&self) -> Value<'static> {
        Value::List(vec![
            Value::Uint(self.major.into()),
            Value::Uint(self.minor.into()),
            Value::Uint(self.patch.into()),
        ])
    }
}

fn parse_part(s: &str) -> Option<u16> {
    let digits_only = !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit());
    let leading_zero = s.len() > 1 && s.starts_with('0');
    if !digits_only || leading_zero {
        return None;
    }
    s.parse().ok()
}

impl fmt::Display for AppVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl FromStr for AppVersion {
    type Err = TypesError;
    fn from_str(s: &str) -> Result<Self, TypesError> {
        Self::parse(s)
    }
}

impl Serialize for AppVersion {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for AppVersion {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        deserialize_str(d, "min_app_version", |s| Self::parse(s).ok())
    }
}
