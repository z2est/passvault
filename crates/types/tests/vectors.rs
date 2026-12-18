//! 고정 벡터 V1(canon), V18(최소 앱 버전).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 코드와 그 도우미 함수"
)]

mod common;

use std::collections::HashMap;

use common::{Owned, vector};
use passvault_types::canon::{self, Value};
use passvault_types::{AppVersion, TypesError};

fn str_of(j: &serde_json::Value) -> &str {
    j.as_str().unwrap()
}

#[test]
fn v1_encode_and_decode() {
    let v1 = vector("v01-canon.json");
    let mut encoded = HashMap::new();
    for case in v1["encode"].as_array().unwrap() {
        let name = str_of(&case["name"]);
        let owned = Owned::from_json(&case["value"]);
        let value = owned.as_value();
        let bytes = value.encode().unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(hex::encode(&bytes), str_of(&case["hex"]), "{name}");
        assert_eq!(value.encoded_len().unwrap(), bytes.len(), "{name}");

        // 엄격 디코더는 정규 인코딩을 받고, 다시 인코딩하면 같은 바이트입니다.
        let decoded = canon::decode(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(decoded.encode().unwrap(), bytes, "{name}");
        encoded.insert(name.to_owned(), bytes);
    }
    for pair in v1["must_differ"].as_array().unwrap() {
        let (a, b) = (str_of(&pair[0]), str_of(&pair[1]));
        assert_ne!(encoded[a], encoded[b], "{a} / {b}");
    }
}

#[test]
fn v1_encode_rejects_duplicates() {
    let v1 = vector("v01-canon.json");
    for case in v1["encode_reject"].as_array().unwrap() {
        let name = str_of(&case["name"]);
        let owned = Owned::from_json(&case["value"]);
        let result = owned.as_value().encode();
        assert!(
            matches!(result, Err(TypesError::Malformed(_))),
            "{name}: {result:?}"
        );
    }
}

#[test]
fn v1_decode_rejects() {
    let v1 = vector("v01-canon.json");
    for case in v1["decode_reject"].as_array().unwrap() {
        let name = str_of(&case["name"]);
        let bytes = hex::decode(str_of(&case["hex"])).unwrap();
        let result = canon::decode(&bytes);
        assert!(result.is_err(), "{name}: {result:?}");
    }
}

#[test]
fn v1_decoded_map_keeps_byte_order() {
    let bytes = Value::Map(vec![
        ("t", Value::Uint(3)),
        ("alg", Value::Text("argon2id")),
    ])
    .encode()
    .unwrap();
    assert_eq!(
        canon::decode(&bytes).unwrap(),
        Value::Map(vec![
            ("alg", Value::Text("argon2id")),
            ("t", Value::Uint(3))
        ])
    );
}

#[test]
fn v18_min_app_version() {
    let v18 = vector("v18-min-app-version.json");
    let parse = |j: &serde_json::Value| AppVersion::parse(str_of(j)).unwrap();

    let ascending: Vec<AppVersion> = v18["ascending"]
        .as_array()
        .unwrap()
        .iter()
        .map(parse)
        .collect();
    assert!(ascending.windows(2).all(|w| w[0] < w[1]), "{ascending:?}");
    for pair in v18["greater"].as_array().unwrap() {
        assert!(parse(&pair[0]) > parse(&pair[1]));
    }
    for s in v18["accept"].as_array().unwrap() {
        let v = parse(s);
        assert_eq!(v.to_string(), str_of(s), "Display는 입력과 같은 표기");
    }
    for s in v18["reject"].as_array().unwrap() {
        assert_eq!(
            AppVersion::parse(str_of(s)),
            Err(TypesError::Malformed("min_app_version")),
            "{s}"
        );
    }
    for case in v18["canon"].as_array().unwrap() {
        let bytes = parse(&case["version"]).to_canon().encode().unwrap();
        assert_eq!(hex::encode(bytes), str_of(&case["hex"]));
    }
}

#[test]
fn v18_json_round_trip() {
    let v: AppVersion = serde_json::from_str("\"1.10.0\"").unwrap();
    assert_eq!(v, AppVersion::new(1, 10, 0));
    assert_eq!(serde_json::to_string(&v).unwrap(), "\"1.10.0\"");
    assert!(serde_json::from_str::<AppVersion>("\"1.0.0-beta\"").is_err());
    assert!(serde_json::from_str::<AppVersion>("100").is_err());
}
