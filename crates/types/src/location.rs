//! 칸 경로, 해시 자리, 공개 값.

use std::fmt;

use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::TypesError;
use crate::canon::Value;
use crate::encoding::deserialize_str;
use crate::id::EntryId;
use crate::limits::{Limit, MAX_FIELD_PATH_PART_LEN, MAX_FIELD_PATH_PARTS};

/// 칸 경로. 예: `["password"]`, `["env", "API_KEY"]`, `["extra", "<칸 ID>"]`.
///
/// 부분은 1 ~ 4개, 부분 하나는 256바이트 이하입니다. JSON에서는 문자열 배열입니다.
/// 역직렬화는 다섯 번째 부분에서 바로 거부하고, 각 부분은 길이를 본 뒤에만 `String`으로 만듭니다.
///
/// # Security
///
/// `serde`로 직접 역직렬화할 때 나는 오류(`serde_json::Error` 등)의 문구에는 입력 일부(받은 문자열,
/// 숫자, 모르는 필드 이름)가 들어갈 수 있습니다. 호출한 쪽은 그 문구를 오류·로그·화면으로 내보내지
/// 말고, [`crate::body::CoreFields::parse`]처럼 고정 위치 이름으로 바꿉니다.
///
/// 경로에는 사용자가 쓴 환경변수 이름이 들어가므로 버릴 때 부분마다 0으로 덮습니다([`crate::wipe_string`]).
/// [`FieldPath::new`]와 역직렬화가 거부한 경로(중간에 실패한 것 포함)도 덮습니다.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct FieldPath(Vec<String>);

impl FieldPath {
    /// 부분 수와 길이를 확인하고 만듭니다. 빈 경로를 거부합니다.
    pub fn new(parts: Vec<String>) -> Result<Self, TypesError> {
        // 거부할 때도 `Drop`이 부분을 덮도록 먼저 감쌉니다.
        let path = Self(parts);
        path.check()?;
        Ok(path)
    }

    fn check(&self) -> Result<(), TypesError> {
        if self.0.is_empty() || self.0.len() > MAX_FIELD_PATH_PARTS {
            return Err(TypesError::LimitExceeded(Limit::FieldPathParts));
        }
        if self.0.iter().any(|p| p.len() > MAX_FIELD_PATH_PART_LEN) {
            return Err(TypesError::LimitExceeded(Limit::FieldPathPartLen));
        }
        Ok(())
    }

    /// 경로의 부분들.
    pub fn parts(&self) -> &[String] {
        &self.0
    }

    /// AAD와 해시 입력에 넣는 `LIST[TEXT…]`.
    pub fn to_canon(&self) -> Value<'_> {
        Value::List(self.0.iter().map(|p| Value::Text(p)).collect())
    }
}

impl Drop for FieldPath {
    fn drop(&mut self) {
        self.0.iter_mut().for_each(crate::wipe_string);
    }
}

impl<'de> Deserialize<'de> for FieldPath {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct PathVisitor;
        impl<'de> Visitor<'de> for PathVisitor {
            type Value = FieldPath;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("field_path")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<FieldPath, A::Error> {
                // 읽은 부분을 처음부터 `FieldPath`에 담아, 거부하거나 중간에 실패해도 `Drop`이 덮습니다.
                let mut path = FieldPath(Vec::new());
                while let Some(PathPart(part)) = seq.next_element()? {
                    path.0.push(part);
                    if path.0.len() > MAX_FIELD_PATH_PARTS {
                        return Err(de::Error::custom("field_path"));
                    }
                }
                path.check().map_err(|_| de::Error::custom("field_path"))?;
                Ok(path)
            }
        }
        d.deserialize_seq(PathVisitor)
    }
}

/// 칸 경로 부분 하나. 길이를 먼저 보고 256바이트 이하일 때만 복사합니다.
struct PathPart(String);

impl<'de> Deserialize<'de> for PathPart {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        deserialize_str(d, "field_path", |s| {
            (s.len() <= MAX_FIELD_PATH_PART_LEN).then(|| PathPart(s.to_owned()))
        })
    }
}

/// 내용 해시의 자리.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Location {
    /// 항목의 칸. MV-Register 값. 환경변수 칸 `["env", 이름]`도 여기입니다.
    Field {
        /// 항목 ID.
        entry: EntryId,
        /// 칸 경로.
        path: FieldPath,
    },
    /// 항목 존재(항목 OR-Map의 추가 도트).
    Entry(EntryId),
    /// 태그(OR-Set 원소).
    Tag(EntryId),
    /// 삭제 기록.
    Tombstone(EntryId),
    /// 신뢰 기기. 값은 아직 정하지 않았습니다.
    Device,
}

impl Location {
    /// 해시 입력에 넣는 `LIST`.
    pub fn to_canon(&self) -> Value<'_> {
        fn tagged<'a>(name: &'static str, entry: &'a EntryId) -> Value<'a> {
            Value::List(vec![Value::Text(name), Value::Bytes(entry.as_bytes())])
        }
        match self {
            Self::Field { entry, path } => Value::List(vec![
                Value::Text("field"),
                Value::Bytes(entry.as_bytes()),
                path.to_canon(),
            ]),
            Self::Entry(entry) => tagged("entry", entry),
            Self::Tag(entry) => tagged("tag", entry),
            Self::Tombstone(entry) => tagged("tombstone", entry),
            Self::Device => Value::List(vec![Value::Text("device")]),
        }
    }
}

/// 공개 값.
///
/// # Security
///
/// 비밀 값 종류(`secret`, `file`)가 없습니다. 공개 해시 핸들([`crate::ContentHashing`])이
/// 이 타입만 받으므로, 비밀 칸 해시를 가진 쪽이 후보 비밀번호를 대입해 해시를 맞춰 볼 수
/// 없습니다. 비밀 값의 해시는 `core`의 봉인·키 교체 함수 안에서만 계산합니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicValue<'a> {
    /// 공개 칸 값(제목, 아이디, URL, 파일 이름).
    Text(&'a str),
    /// 항목 종류(`login`, `env`, `file`, `note`).
    Kind(&'a str),
    /// 태그.
    Tag(&'a str),
    /// 삭제 기록.
    Tombstone,
}

impl<'a> PublicValue<'a> {
    /// 해시 입력에 넣는 `LIST[TEXT 종류, 내용]`.
    pub fn to_canon(&self) -> Value<'a> {
        let (kind, content) = match *self {
            Self::Text(s) => ("text", Value::Text(s)),
            Self::Kind(s) => ("kind", Value::Text(s)),
            Self::Tag(s) => ("tag", Value::Text(s)),
            Self::Tombstone => ("tombstone", Value::List(Vec::new())),
        };
        Value::List(vec![Value::Text(kind), content])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wipe::probe;

    fn parts(p: &[&str]) -> Vec<String> {
        p.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn dropping_path_wipes_every_part() {
        let path = FieldPath::new(parts(&["env", "API_KEY"])).unwrap();
        let loc = Location::Field {
            entry: EntryId::from_bytes([1; 16]),
            path: path.clone(),
        };
        assert_eq!(probe::during(|| drop(path)), "envAPI_KEY".len());
        assert_eq!(probe::during(|| drop(loc)), "envAPI_KEY".len());
    }

    #[test]
    fn rejected_or_failed_deserialization_is_wiped() {
        let read = |json: &str| {
            probe::during(|| assert!(serde_json::from_str::<FieldPath>(json).is_err()))
        };
        // 다섯 번째 부분에서 거부: 다섯 부분 모두.
        assert_eq!(read(r#"["env","SECRET_NAME_1","b","c","d"]"#), 19);
        // 중간에 문자열이 아닌 값: 그 앞의 두 부분.
        assert_eq!(read(r#"["env","SECRET_NAME_1",5]"#), 16);
        // 긴 부분은 복사하기 전에 거부하므로 앞 부분만.
        let long = format!(r#"["env","{}"]"#, "A".repeat(MAX_FIELD_PATH_PART_LEN + 1));
        assert_eq!(read(&long), 3);
        // 빈 경로.
        assert_eq!(read("[]"), 0);
        let ok = serde_json::from_str::<FieldPath>(r#"["env","API_KEY"]"#).unwrap();
        assert_eq!(probe::during(|| drop(ok)), 10);
    }

    #[test]
    fn rejected_path_is_wiped() {
        let long = "A".repeat(MAX_FIELD_PATH_PART_LEN + 1);
        let wiped = probe::during(|| {
            assert!(FieldPath::new(vec!["env".into(), long.clone()]).is_err());
        });
        assert_eq!(wiped, 3 + long.len());
    }
}
