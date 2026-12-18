//! 본문 JSON: 모양, 엄격한 거부, 오류 문구에 입력이 담기지 않음.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 코드"
)]

mod common;

use common::{FakeHasher, empty_body, entry_id, install};
use passvault_crdt::{CrdtError, EntryKind, Limit, MAX_ENTRY_RECORDS, VaultBody, paths};
use passvault_types::TypesError;
use passvault_types::limits::{
    MAX_CONCURRENT_VALUES, MAX_FIELDS_PER_ENTRY, MAX_TAGS_PER_ENTRY, MAX_VECTOR_ENTRIES,
};

const A: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
const B: &str = "a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2";
const E1: &str = "b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b1";
const E2: &str = "b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b2";
const KEY: &str = "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0";
/// 로그인 추가 칸 ID.
const X: &str = "00112233445566778899aabbccddeeff";
/// 32바이트 0의 base64.
const H: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
/// 마지막 바이트만 1인 32바이트의 base64.
const H2: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=";
/// 24바이트 0의 base64.
const N: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
/// 16바이트 0의 base64.
const C: &str = "AAAAAAAAAAAAAAAAAAAAAA==";

fn dot(install: &str, n: u64) -> String {
    format!(r#"["{install}",{n},"{H}"]"#)
}

/// 모든 모양을 담은 정규형 본문.
fn golden() -> String {
    let sealed = format!(r#"{{"nonce":"{N}","ct":"{C}"}}"#);
    [
        r#"{"min_app_version":"1.0.0","#.to_owned(),
        format!(r#""clock":{{"{A}":12,"{B}":5}},"#),
        format!(r#""gc_baseline":{{"{A}":1}},"#),
        format!(r#""acks":{{"{A}":{{"{A}":12,"{B}":5}}}},"#),
        r#""devices":{"adds":[],"removes":[]},"#.to_owned(),
        format!(r#""device_settings":{{"{A}":{{"counter":3,"digest":"{H}"}}}},"#),
        format!(
            r#""legacy_keys":{{"{KEY}":{{"epoch":1,"nonce":"{N}","ct":"{C}","rotation_clock":{{"{A}":7}}}}}},"#
        ),
        format!(r#""entries":{{"{E1}":{{"#),
        format!(
            r#""kind":[{{"dot":{},"value":"login","updated_at":1765152000}}],"#,
            dot(A, 10)
        ),
        format!(
            r#""fields":{{"extra":{{"{X}":{{"name":[{{"dot":{},"sealed":{sealed}}}]}}}},"password":[{{"dot":{},"sealed":{sealed}}},{{"dot":{},"sealed":{sealed}}}],"title":[{{"dot":{},"value":"Example"}}]}},"#,
            dot(A, 6),
            dot(A, 9),
            dot(B, 4),
            dot(A, 1)
        ),
        format!(r#""tags":[{{"dot":{},"value":"work"}}],"#, dot(A, 3)),
        format!(r#""removed":{{"fields":{{"url":[["{B}",1]]}},"tags":[["{A}",2]]}}}},"#),
        format!(r#""{E2}":{{"removed":{{"kind":[["{A}",5]]}}}}}},"#),
        format!(r#""tombstones":{{"{E2}":[{{"dot":{}}}]}}}}"#, dot(A, 11)),
    ]
    .concat()
}

fn parse(s: &str) -> Result<VaultBody, CrdtError> {
    VaultBody::from_json(s.as_bytes())
}

#[test]
fn golden_round_trips_byte_for_byte() {
    let text = golden();
    let body = parse(&text).unwrap();
    assert_eq!(String::from_utf8(body.to_json().unwrap()).unwrap(), text);

    let e1 = passvault_types::EntryId::from_hex(E1).unwrap();
    let e2 = passvault_types::EntryId::from_hex(E2).unwrap();
    let entry = body.entry(&e1).unwrap();
    assert_eq!(entry.kind(), Some(EntryKind::Login));
    assert_eq!(entry.updated_at(), Some(1_765_152_000));
    assert!(entry.has_conflict());
    assert_eq!(entry.tags().collect::<Vec<_>>(), ["work"]);
    assert!(body.entry(&e2).is_none());
    assert_eq!(body.all_entries().count(), 2);
    assert_eq!(body.tombstones().count(), 1);
    assert_eq!(body.legacy_keys().len(), 1);
    assert_eq!(body.device_settings().len(), 1);
    assert_eq!(body.clock().len(), 2);
}

#[test]
fn minimal_body_is_accepted_and_written_in_full() {
    // core가 새 볼트를 만들 때처럼 min_app_version만 있는 본문.
    let body = parse(r#"{"min_app_version":"1.0.0"}"#).unwrap();
    assert_eq!(body, empty_body());
    assert_eq!(
        String::from_utf8(body.to_json().unwrap()).unwrap(),
        r#"{"min_app_version":"1.0.0","clock":{},"gc_baseline":{},"acks":{},"devices":{"adds":[],"removes":[]},"device_settings":{},"entries":{},"tombstones":{}}"#
    );
}

#[test]
fn written_state_has_plan_shape() {
    let r = install(1);
    let e = entry_id(1);
    let mut body = empty_body();
    body.create_entry(e, EntryKind::Env, r, 1, &FakeHasher)
        .unwrap();
    let dot = body.next_dot(r).unwrap();
    let (sealed, hash) =
        common::fake_seal(&e, &paths::env("API_KEY").unwrap(), dot, "test-secret-0001");
    body.set_sealed(
        e,
        &paths::env("API_KEY").unwrap(),
        dot,
        hash,
        sealed,
        2,
        &FakeHasher,
    )
    .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body.to_json().unwrap()).unwrap();
    let entry = &v["entries"][e.to_hex()];
    let record = &entry["fields"]["env"]["API_KEY"][0];
    assert_eq!(record["dot"][0], r.to_hex());
    assert_eq!(record["dot"][1], dot.counter());
    assert!(record["dot"][2].is_string());
    assert!(record["sealed"]["nonce"].is_string());
    assert!(record.get("value").is_none());
    assert_eq!(entry["kind"][0]["value"], "env");
    assert_eq!(entry["kind"][0]["updated_at"], 2);
}

/// 골든 본문의 한 부분을 바꾼 입력이 거부되는지.
fn rejects(from: &str, to: &str) -> CrdtError {
    let text = golden();
    assert!(text.contains(from), "골든에 없는 조각: {from}");
    let changed = text.replacen(from, to, 1);
    parse(&changed).expect_err(&format!("받아들였습니다: {from} → {to}"))
}

#[test]
fn unknown_fields_are_rejected_everywhere() {
    let unknown = [
        (r#""clock":"#, r#""zz":1,"clock":"#),
        (r#""kind":["#, r#""zz":1,"kind":["#),
        (r#""value":"login","#, r#""value":"login","zz":1,"#),
        (r#""value":"Example""#, r#""value":"Example","zz":1"#),
        (r#""removed":{"fields""#, r#""removed":{"zz":[],"fields""#),
        (r#""devices":{"adds":[]"#, r#""devices":{"zz":[],"adds":[]"#),
        (r#""epoch":1,"#, r#""epoch":1,"zz":1,"#),
        (r#""title":["#, r#""subtitle":["#),
        (r#""extra":{"#, r#""extras":{"#),
        (r#""value":"login""#, r#""value":"card""#),
    ];
    for (from, to) in unknown {
        rejects(from, to);
    }
    // min_app_version·device_settings 안은 CoreFields가 거부합니다.
    assert!(matches!(
        rejects(r#""counter":3,"#, r#""counter":3,"zz":1,"#),
        CrdtError::Types(_)
    ));
}

#[test]
fn duplicate_keys_are_rejected_in_structs_and_maps() {
    let dot_a1 = dot(A, 1);
    let dups = [
        // 구조체
        (
            r#""clock":"#.to_owned(),
            r#""clock":{},"clock":"#.to_owned(),
        ),
        (
            r#""kind":["#.to_owned(),
            format!(
                r#""tags":[{{"dot":{},"value":"work"}}],"kind":["#,
                dot(A, 3)
            ),
        ),
        (
            r#""value":"Example""#.to_owned(),
            r#""value":"Example","value":"Example""#.to_owned(),
        ),
        // 맵
        (
            format!(r#"{{"{A}":12,"#),
            format!(r#"{{"{A}":12,"{A}":12,"#),
        ),
        (
            format!(r#""entries":{{"{E1}":"#),
            format!(r#""entries":{{"{E2}":{{"removed":{{"kind":[["{A}",5]]}}}},"{E1}":"#),
        ),
        (
            r#""title":["#.to_owned(),
            format!(r#""title":[{{"dot":{dot_a1},"value":"x"}}],"title":["#),
        ),
        (
            format!(r#""tombstones":{{"{E2}":"#),
            format!(
                r#""tombstones":{{"{E2}":[{{"dot":{}}}],"{E2}":"#,
                dot(A, 11)
            ),
        ),
        // 칸 경로의 가지(잎이 아닌 키)
        (
            r#""extra":{"#.to_owned(),
            format!(
                r#""extra":{{"{X}":{{"value":[{{"dot":{},"sealed":{{"nonce":"{N}","ct":"{C}"}}}}]}}}},"extra":{{"#,
                dot(A, 7)
            ),
        ),
        (
            format!(r#""{X}":{{"name""#),
            format!(
                r#""{X}":{{"value":[{{"dot":{},"sealed":{{"nonce":"{N}","ct":"{C}"}}}}]}},"{X}":{{"name""#,
                dot(A, 7)
            ),
        ),
        (
            r#""removed":{"fields":{"url""#.to_owned(),
            format!(
                r#""removed":{{"fields":{{"extra":{{"{X}":{{"value":[["{A}",8]]}}}},"extra":{{"{X}":{{"name":[["{A}",12]]}}}},"url""#
            ),
        ),
        // 같은 자리의 같은 도트
        (
            format!(r#"{{"dot":{},"value":"Example"}}"#, dot(A, 1)),
            format!(
                r#"{{"dot":{},"value":"Example"}},{{"dot":{},"value":"Example"}}"#,
                dot(A, 1),
                dot(A, 1)
            ),
        ),
        // 태그는 값이 달라도 같은 자리: 내용 해시까지 같은 도트, 해시만 다른 도트
        (
            format!(r#""tags":[{{"dot":{},"value":"work"}}]"#, dot(A, 3)),
            format!(
                r#""tags":[{{"dot":{},"value":"home"}},{{"dot":{},"value":"work"}}]"#,
                dot(A, 3),
                dot(A, 3)
            ),
        ),
        (
            format!(r#""tags":[{{"dot":{},"value":"work"}}]"#, dot(A, 3)),
            format!(
                r#""tags":[{{"dot":["{A}",3,"{H2}"],"value":"home"}},{{"dot":{},"value":"work"}}]"#,
                dot(A, 3)
            ),
        ),
        // 같은 도트가 현재 값과 removed에
        (
            format!(r#""tags":[["{A}",2]]"#),
            format!(r#""tags":[["{A}",3]]"#),
        ),
    ];
    for (from, to) in &dups {
        rejects(from, to);
    }
    assert!(matches!(
        rejects(
            r#""min_app_version":"1.0.0","#,
            r#""min_app_version":"1.0.0","min_app_version":"1.0.0","#
        ),
        CrdtError::Types(TypesError::Malformed(_))
    ));
}

#[test]
fn numbers_must_be_safe_integers() {
    for bad in [
        "12.0",
        "1.2e1",
        "-12",
        "9007199254740992",
        "0",
        "\"12\"",
        "null",
    ] {
        rejects(
            &format!(r#""{A}":12,"{B}""#),
            &format!(r#""{A}":{bad},"{B}""#),
        );
    }
    // 시각은 0을 허용하고 나머지는 같습니다.
    let text = golden().replace("1765152000", "0");
    parse(&text).unwrap();
    for bad in ["1.0", "-1", "9007199254740992", "1e3"] {
        rejects("1765152000", bad);
    }
    // 도트 카운터
    rejects(&format!(r#"["{A}",10,"#), &format!(r#"["{A}",10.0,"#));
    rejects(&format!(r#"["{A}",10,"#), &format!(r#"["{A}",0,"#));
}

#[test]
fn shapes_and_classes_are_strict() {
    let sealed = format!(r#"{{"nonce":"{N}","ct":"{C}"}}"#);
    let cases = [
        // 공개 칸에 봉인 값, 비밀 칸에 평문
        (
            r#""value":"Example""#.to_owned(),
            format!(r#""sealed":{sealed}"#),
        ),
        (
            format!(r#""sealed":{sealed}}},{{"dot""#),
            r#""value":"x"},{"dot""#.to_owned(),
        ),
        (
            format!(r#""name":[{{"dot":{},"sealed":{sealed}}}]"#, dot(A, 6)),
            format!(r#""name":[{{"dot":{},"value":"PIN"}}]"#, dot(A, 6)),
        ),
        // 둘 다, null
        (
            r#""value":"Example""#.to_owned(),
            format!(r#""value":"Example","sealed":{sealed}"#),
        ),
        (
            r#""value":"Example""#.to_owned(),
            r#""value":null"#.to_owned(),
        ),
        // 빈 배열·객체, 빈 항목
        (
            r#""title":[{"#.to_owned(),
            r#""url":[],"title":[{"#.to_owned(),
        ),
        (
            r#""extra":{"#.to_owned(),
            r#""env":{},"extra":{"#.to_owned(),
        ),
        (
            format!(r#""{E2}":{{"removed":{{"kind":[["{A}",5]]}}}}"#),
            format!(r#""{E2}":{{}}"#),
        ),
        (
            r#""removed":{"fields""#.to_owned(),
            r#""removed":{"kind":[],"fields""#.to_owned(),
        ),
        // 도트 모양
        (format!(r#"["{A}",10,"{H}"]"#), format!(r#"["{A}",10]"#)),
        (
            format!(r#"["{A}",10,"{H}"]"#),
            format!(r#"["{A}",10,"{H}",1]"#),
        ),
        (format!(r#"["{A}",2]]"#), format!(r#"["{A}",2,"{H}"]]"#)),
        (
            format!(r#"["{A}",10,"#),
            format!(r#"["{}",10,"#, A.to_uppercase()),
        ),
        // 경로 목록
        (
            r#""title":["#.to_owned(),
            r#""title":{"x":[{"dot":0}]},"t":["#.to_owned(),
        ),
        (
            r#""00112233445566778899aabbccddeeff""#.to_owned(),
            r#""0011""#.to_owned(),
        ),
        // 빈 태그
        (r#""value":"work""#.to_owned(), r#""value":"""#.to_owned()),
        // 비어 있지 않은 devices
        (r#""adds":[]"#.to_owned(), r#""adds":[1]"#.to_owned()),
        // clock이 덮지 않는 도트
        (format!(r#"["{A}",10,"#), format!(r#"["{A}",13,"#)),
        (format!(r#"["{A}",2]]"#), format!(r#"["{A}",99]]"#)),
        // 바깥이 객체가 아님, 끝에 남는 값
        (
            r#"{"min_app_version"#.to_owned(),
            r#"[{"min_app_version"#.to_owned(),
        ),
    ];
    for (from, to) in &cases {
        rejects(from, to);
    }
    let mut trailing = golden();
    trailing.push_str(" {}");
    assert!(parse(&trailing).is_err());
    assert!(matches!(
        parse(r#"{"clock":{}}"#),
        Err(CrdtError::Types(TypesError::Malformed(
            "body.min_app_version"
        )))
    ));
}

fn many(n: usize, item: impl Fn(usize) -> String) -> String {
    (0..n).map(item).collect::<Vec<_>>().join(",")
}

fn install_hex(i: usize) -> String {
    format!(
        "{:032x}",
        0xd000_0000_0000_0000_0000_0000_0000_0000u128 + i as u128
    )
}

#[test]
fn count_limits_are_enforced() {
    // 버전 벡터 257개
    let clock = many(MAX_VECTOR_ENTRIES + 1, |i| {
        format!(r#""{}":1"#, install_hex(i))
    });
    assert_eq!(
        parse(&format!(
            r#"{{"min_app_version":"1.0.0","clock":{{{clock}}}}}"#
        )),
        Err(CrdtError::LimitExceeded(Limit::VectorEntries))
    );
    let clock = many(MAX_VECTOR_ENTRIES, |i| format!(r#""{}":1"#, install_hex(i)));
    parse(&format!(
        r#"{{"min_app_version":"1.0.0","clock":{{{clock}}}}}"#
    ))
    .unwrap();

    // 동시 값 65개
    let clock = many(MAX_CONCURRENT_VALUES + 1, |i| {
        format!(r#""{}":1"#, install_hex(i))
    });
    let values = |n| {
        many(n, |i| {
            format!(r#"{{"dot":["{}",1,"{H}"],"value":"x"}}"#, install_hex(i))
        })
    };
    let body = |n| {
        format!(
            r#"{{"min_app_version":"1.0.0","clock":{{{clock}}},"entries":{{"{E1}":{{"fields":{{"title":[{}]}}}}}}}}"#,
            values(n)
        )
    };
    parse(&body(MAX_CONCURRENT_VALUES)).unwrap();
    assert_eq!(
        parse(&body(MAX_CONCURRENT_VALUES + 1)),
        Err(CrdtError::LimitExceeded(Limit::ConcurrentValues))
    );

    // 태그 65개
    let tags = |n| {
        many(n, |i| {
            format!(r#"{{"dot":["{A}",{},"{H}"],"value":"t{i}"}}"#, i + 1)
        })
    };
    let body = |n| {
        format!(
            r#"{{"min_app_version":"1.0.0","clock":{{"{A}":100}},"entries":{{"{E1}":{{"tags":[{}]}}}}}}"#,
            tags(n)
        )
    };
    parse(&body(MAX_TAGS_PER_ENTRY)).unwrap();
    assert_eq!(
        parse(&body(MAX_TAGS_PER_ENTRY + 1)),
        Err(CrdtError::LimitExceeded(Limit::TagsPerEntry))
    );

    // 칸 1,001개
    let env = |n| {
        many(n, |i| {
            format!(
                r#""V{i}":[{{"dot":["{A}",{},"{H}"],"sealed":{{"nonce":"{N}","ct":"{C}"}}}}]"#,
                i + 1
            )
        })
    };
    let body = |n| {
        format!(
            r#"{{"min_app_version":"1.0.0","clock":{{"{A}":2000}},"entries":{{"{E1}":{{"fields":{{"env":{{{}}}}}}}}}}}"#,
            env(n)
        )
    };
    parse(&body(MAX_FIELDS_PER_ENTRY)).unwrap();
    assert_eq!(
        parse(&body(MAX_FIELDS_PER_ENTRY + 1)),
        Err(CrdtError::LimitExceeded(Limit::FieldsPerEntry))
    );

    // legacy_keys 5개
    let keys = |n| {
        many(n, |i| {
            format!(
                r#""{:032x}":{{"epoch":1,"nonce":"{N}","ct":"{C}","rotation_clock":{{"{A}":1}}}}"#,
                i
            )
        })
    };
    let body = |n| {
        format!(
            r#"{{"min_app_version":"1.0.0","clock":{{"{A}":1}},"legacy_keys":{{{}}}}}"#,
            keys(n)
        )
    };
    parse(&body(4)).unwrap();
    assert_eq!(
        parse(&body(5)),
        Err(CrdtError::LimitExceeded(Limit::LegacyKeys))
    );

    // 항목 기록(지운 항목 포함) 40,001개. 삭제 기록 없이 removed만 남은 항목으로 채웁니다.
    let records = |range: std::ops::Range<usize>, install: &str| {
        let entries = range
            .map(|i| {
                format!(
                    r#""{:032x}":{{"removed":{{"kind":[["{install}",{}]]}}}}"#,
                    0xe000_0000_0000_0000_0000_0000_0000_0000u128 + i as u128,
                    i + 1
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        format!(
            r#"{{"min_app_version":"1.0.0","clock":{{"{install}":{}}},"entries":{{{entries}}}}}"#,
            MAX_ENTRY_RECORDS + 1
        )
    };
    let full = parse(&records(0..MAX_ENTRY_RECORDS, A)).unwrap();
    assert_eq!(
        parse(&records(0..MAX_ENTRY_RECORDS + 1, A)),
        Err(CrdtError::LimitExceeded(Limit::Entries))
    );
    // 병합 결과도 같은 상한을 넘으면 거부하고 상태는 그대로입니다.
    let mut merged = full.clone();
    let shifted = parse(&records(1..MAX_ENTRY_RECORDS + 1, B)).unwrap();
    assert_eq!(
        merged.merge(&shifted),
        Err(CrdtError::LimitExceeded(Limit::Entries))
    );
    assert_eq!(merged, full);
    // 상한에 딱 맞는 병합 결과는 쓰고 다시 읽힙니다.
    let same_ids = parse(&records(0..MAX_ENTRY_RECORDS, B)).unwrap();
    merged.merge(&same_ids).unwrap();
    assert_eq!(
        VaultBody::from_json(&merged.to_json().unwrap()).unwrap(),
        merged
    );
    // 새 항목도 기록 상한에서 거부합니다.
    assert_eq!(
        merged.create_entry(entry_id(1), EntryKind::Note, install(1), 1, &FakeHasher),
        Err(CrdtError::LimitExceeded(Limit::Entries))
    );

    // 공개 값 64KiB 초과
    let long = "x".repeat(64 * 1024 + 1);
    assert_eq!(
        rejects(r#""value":"Example""#, &format!(r#""value":"{long}""#)),
        CrdtError::LimitExceeded(Limit::PublicValue)
    );

    // 본문 47MiB 초과는 해석하기 전에 거부합니다.
    let huge = vec![b' '; 47 * 1024 * 1024 + 1];
    assert_eq!(
        VaultBody::from_json(&huge),
        Err(CrdtError::LimitExceeded(Limit::BodyPlaintext))
    );
}

#[test]
fn errors_carry_only_location_names() {
    const MARK: &str = "LEAKMARK";
    let leaky = [
        (r#""clock":"#.to_owned(), format!(r#""{MARK}":1,"clock":"#)),
        (
            r#""value":"Example""#.to_owned(),
            format!(r#""value":"Example","{MARK}":1"#),
        ),
        (
            r#""value":"login""#.to_owned(),
            format!(r#""value":"{MARK}""#),
        ),
        (r#""title":["#.to_owned(), format!(r#""{MARK}":["#)),
        (format!(r#""{A}":12"#), format!(r#""{A}":"{MARK}""#)),
        (format!(r#"["{A}",10,"#), format!(r#"["{MARK}",10,"#)),
        (
            r#""value":"Example""#.to_owned(),
            format!(r#""value":["{MARK}"]"#),
        ),
        (format!(r#""nonce":"{N}""#), format!(r#""nonce":"{MARK}""#)),
        (r#""epoch":1"#.to_owned(), format!(r#""epoch":"{MARK}""#)),
        (r#""1.0.0""#.to_owned(), format!(r#""{MARK}""#)),
        (
            r#""counter":3"#.to_owned(),
            format!(r#""counter":"{MARK}""#),
        ),
    ];
    for (from, to) in &leaky {
        let err = rejects(from, to);
        for shown in [format!("{err}"), format!("{err:?}")] {
            assert!(!shown.contains(MARK), "{shown}");
            assert!(!shown.contains("expected"), "{shown}");
            assert!(!shown.contains("line"), "{shown}");
        }
    }
    // 잘린 입력도 같습니다.
    let text = golden();
    let err = parse(&text[..text.len() / 2]).unwrap_err();
    assert!(matches!(err, CrdtError::Types(_) | CrdtError::Malformed(_)));
}

#[test]
fn error_locations_are_specific() {
    assert_eq!(
        rejects(r#""value":"Example""#, r#""value":1"#),
        CrdtError::Malformed("body.entries.fields")
    );
    assert_eq!(
        rejects(r#""value":"login""#, r#""value":"card""#),
        CrdtError::Malformed("body.entries.kind")
    );
    assert_eq!(
        rejects(r#""value":"work""#, r#""value":1"#),
        CrdtError::Malformed("body.entries.tags")
    );
    assert_eq!(
        rejects(r#""epoch":1"#, r#""epoch":0"#),
        CrdtError::Malformed("body.legacy_keys")
    );
    assert_eq!(
        rejects(&format!(r#"["{A}",10,"#), &format!(r#"["{A}",13,"#)),
        CrdtError::Malformed("body.clock")
    );
}

#[test]
fn collection_fields_are_strict() {
    // 정리되지 않은 기록: 기준선이 지운 태그 도트 (A,2)를 덮음.
    assert_eq!(
        rejects(
            &format!(r#""gc_baseline":{{"{A}":1}}"#),
            &format!(r#""gc_baseline":{{"{A}":2}}"#)
        ),
        CrdtError::Malformed("body.gc_baseline")
    );
    // 기준선, 확인 벡터, rotation_clock이 clock 밖.
    assert_eq!(
        rejects(
            &format!(r#""gc_baseline":{{"{A}":1}}"#),
            &format!(r#""gc_baseline":{{"{A}":1,"{B}":6}}"#)
        ),
        CrdtError::Malformed("body.gc_baseline")
    );
    assert_eq!(
        rejects(
            &format!(r#""acks":{{"{A}":{{"{A}":12,"{B}":5}}}}"#),
            &format!(r#""acks":{{"{A}":{{"{A}":13,"{B}":5}}}}"#)
        ),
        CrdtError::Malformed("body.acks")
    );
    assert_eq!(
        rejects(
            &format!(r#""acks":{{"{A}":{{"{A}":12,"{B}":5}}}}"#),
            &format!(r#""acks":{{"{A}":{{}}}}"#)
        ),
        CrdtError::Malformed("body.acks")
    );
    assert_eq!(
        rejects(
            &format!(r#""rotation_clock":{{"{A}":7}}"#),
            &format!(r#""rotation_clock":{{"{A}":13}}"#)
        ),
        CrdtError::Malformed("body.legacy_keys")
    );
    // 정리 기준선이 덮는 옛 키(유예 종료)와 빈 rotation_clock.
    assert_eq!(
        rejects(
            &format!(r#""rotation_clock":{{"{A}":7}}"#),
            &format!(r#""rotation_clock":{{"{A}":1}}"#)
        ),
        CrdtError::Malformed("body.gc_baseline")
    );
    assert_eq!(
        rejects(
            &format!(r#""rotation_clock":{{"{A}":7}}"#),
            r#""rotation_clock":{}"#
        ),
        CrdtError::Malformed("body.gc_baseline")
    );
    // 한 도트가 두 자리에: 태그 도트 (A,3)을 제목 도트 (A,1)로.
    assert_eq!(
        rejects(
            &format!(r#""tags":[{{"dot":["{A}",3,"#),
            &format!(r#""tags":[{{"dot":["{A}",1,"#)
        ),
        CrdtError::Malformed("body.dots")
    );
}

#[test]
fn env_names_follow_the_portable_rule() {
    let e = entry_id(1);
    let me = install(1);
    let mut body = empty_body();
    body.create_entry(e, EntryKind::Env, me, 1, &FakeHasher)
        .unwrap();
    let path = paths::env("API_KEY").unwrap();
    let dot = body.next_dot(me).unwrap();
    let (sealed, hash) = common::fake_seal(&e, &path, dot, "test-secret-0001");
    body.set_sealed(e, &path, dot, hash, sealed, 1, &FakeHasher)
        .unwrap();
    let json = String::from_utf8(body.to_json().unwrap()).unwrap();
    VaultBody::from_json(json.as_bytes()).unwrap();
    for bad in ["API KEY", "API=KEY", "1API", "API\\nKEY", "\\u00c9"] {
        let changed = json.replace(r#""API_KEY""#, &format!(r#""{bad}""#));
        assert_ne!(changed, json);
        assert_eq!(
            VaultBody::from_json(changed.as_bytes()),
            Err(CrdtError::Malformed("body.entries.fields")),
            "{bad}"
        );
    }
}

#[test]
fn debug_does_not_show_paths_or_public_values() {
    let body = parse(&golden()).unwrap();
    let shown = format!("{body:?}");
    for hidden in [X, "extra", "password", "title", "Example", "work"] {
        assert!(!shown.contains(hidden), "{hidden}: {shown}");
    }
}
