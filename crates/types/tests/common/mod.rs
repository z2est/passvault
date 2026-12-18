//! 테스트 공용: `canon::Value`의 소유형 거울과 벡터 파일 표기 해석.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 도우미, 테스트 파일마다 쓰는 함수가 다름"
)]

use passvault_types::canon::Value;

/// 테스트가 만들고 들고 다니는 소유형 값. `as_value`로 빌린 `Value`를 얻습니다.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Owned {
    Uint(u64),
    Bytes(Vec<u8>),
    Text(String),
    List(Vec<Owned>),
    Map(Vec<(String, Owned)>),
    Bool(bool),
    Set(Vec<Owned>),
}

impl Owned {
    pub fn as_value(&self) -> Value<'_> {
        match self {
            Self::Uint(n) => Value::Uint(*n),
            Self::Bytes(b) => Value::Bytes(b),
            Self::Text(s) => Value::Text(s),
            Self::List(v) => Value::List(v.iter().map(Owned::as_value).collect()),
            Self::Map(v) => Value::Map(v.iter().map(|(k, v)| (k.as_str(), v.as_value())).collect()),
            Self::Bool(b) => Value::Bool(*b),
            Self::Set(v) => Value::Set(v.iter().map(Owned::as_value).collect()),
        }
    }

    pub fn from_value(v: &Value<'_>) -> Self {
        match v {
            Value::Uint(n) => Self::Uint(*n),
            Value::Bytes(b) => Self::Bytes(b.to_vec()),
            Value::Text(s) => Self::Text((*s).to_owned()),
            Value::List(v) => Self::List(v.iter().map(Self::from_value).collect()),
            Value::Map(v) => Self::Map(
                v.iter()
                    .map(|(k, v)| ((*k).to_owned(), Self::from_value(v)))
                    .collect(),
            ),
            Value::Bool(b) => Self::Bool(*b),
            Value::Set(v) => Self::Set(v.iter().map(Self::from_value).collect()),
        }
    }

    /// 벡터 파일 표기(`{"uint": "3"}`, `{"map": [[키, 값], …]}` 등)를 해석합니다.
    pub fn from_json(j: &serde_json::Value) -> Self {
        let obj = j.as_object().expect("value object");
        assert_eq!(obj.len(), 1, "tagged value");
        let (kind, x) = obj.iter().next().unwrap();
        let list =
            |x: &serde_json::Value| x.as_array().unwrap().iter().map(Self::from_json).collect();
        match kind.as_str() {
            "uint" => Self::Uint(x.as_str().unwrap().parse().unwrap()),
            "bytes" => Self::Bytes(hex::decode(x.as_str().unwrap()).unwrap()),
            "text" => Self::Text(x.as_str().unwrap().to_owned()),
            "bool" => Self::Bool(x.as_bool().unwrap()),
            "list" => Self::List(list(x)),
            "set" => Self::Set(list(x)),
            "map" => Self::Map(
                x.as_array()
                    .unwrap()
                    .iter()
                    .map(|pair| {
                        let pair = pair.as_array().unwrap();
                        (
                            pair[0].as_str().unwrap().to_owned(),
                            Self::from_json(&pair[1]),
                        )
                    })
                    .collect(),
            ),
            other => panic!("unknown kind {other}"),
        }
    }
}

/// `crates/core/tests/vectors/`의 벡터 파일을 읽습니다.
pub fn vector(name: &str) -> serde_json::Value {
    let path = format!(
        "{}/../core/tests/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&text).unwrap()
}

/// 0바이트 32개의 base64.
pub fn b64_zero32() -> String {
    format!("{}=", "A".repeat(43))
}

/// `device_settings` 값 하나(`SettingsRecord` JSON). `counter`는 JSON 숫자 표기 그대로 넣습니다.
pub fn record(counter: &str) -> String {
    format!(r#"{{"counter":{counter},"digest":"{}"}}"#, b64_zero32())
}

/// 설치 ID `0…0`, `0…1`, …로 기록 `n`개를 둔 본문.
pub fn body_with_settings(n: usize, counter: &str) -> String {
    let items: Vec<String> = (0..n)
        .map(|i| format!(r#""{i:032x}":{}"#, record(counter)))
        .collect();
    format!(
        r#"{{"min_app_version":"1.0.0","device_settings":{{{}}}}}"#,
        items.join(",")
    )
}
