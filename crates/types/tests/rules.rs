//! 형식·범위 규칙과 음성 테스트.

mod common;

use common::{b64_zero32, body_with_settings, record};
use passvault_types::body::{CoreFields, SettingsRecord};
use passvault_types::limits::{
    self, Limit, MAX_BODY_PLAINTEXT, MAX_SAFE_INTEGER, MAX_SECRET_FIELD_PLAINTEXT,
    MAX_VECTOR_ENTRIES,
};
use passvault_types::{
    AppVersion, BlobId, ContentHash, EntryId, Epoch, FieldPath, Generation, InstallId, KeyId,
    Location, PublicValue, Sealed, StateHash, TypesError, VaultId,
};

const HEX32: &str = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";

// ---- ID와 hex ----

#[test]
fn ids_accept_lowercase_hex_only() {
    let id = VaultId::from_hex(HEX32).unwrap();
    assert_eq!(id.to_hex(), HEX32);
    assert_eq!(id.as_bytes()[0], 0xa0);
    assert_eq!(format!("{id}"), HEX32);
    assert_eq!(format!("{id:?}"), format!("VaultId({HEX32})"));
    assert_eq!(HEX32.parse::<KeyId>().unwrap().as_bytes(), id.as_bytes());

    for bad in [
        "A0A1A2A3A4A5A6A7A8A9AAABACADAEAF",  // 대문자
        "a0a1a2a3a4a5a6a7a8a9aaabacadaeaF",  // 대문자 하나
        "a0a1a2a3a4a5a6a7a8a9aaabacadaea",   // 31자
        "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf0", // 33자
        "0xa1a2a3a4a5a6a7a8a9aaabacadaeaf",  // 접두 0x
        "../a2a3a4a5a6a7a8a9aaabacadaeaf",   // 경로 조각
        "a0a1a2a3a4a5a6a7a8a9aaabacadae.e",  // 점
        "g0a1a2a3a4a5a6a7a8a9aaabacadaeaf",  // hex 밖 글자
        "",
    ] {
        assert_eq!(
            BlobId::from_hex(bad),
            Err(TypesError::Malformed("blob_id")),
            "{bad}"
        );
        assert!(EntryId::from_hex(bad).is_err(), "{bad}");
        assert!(
            serde_json::from_str::<InstallId>(&format!("\"{bad}\"")).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn ids_json_and_random() {
    let id = InstallId::from_hex(HEX32).unwrap();
    let json = serde_json::to_string(&id).unwrap();
    assert_eq!(json, format!("\"{HEX32}\""));
    assert_eq!(serde_json::from_str::<InstallId>(&json).unwrap(), id);
    assert!(serde_json::from_str::<InstallId>("123").is_err());

    let a = BlobId::random().unwrap();
    let b = BlobId::random().unwrap();
    assert_ne!(a, b);
    assert_eq!(BlobId::from_hex(&a.to_hex()).unwrap(), a);
}

// ---- base64 ----

#[test]
fn base64_is_strict() {
    let ok = b64_zero32();
    let hash: ContentHash = serde_json::from_str(&format!("\"{ok}\"")).unwrap();
    assert_eq!(hash, ContentHash::from_bytes([0; 32]));
    assert_eq!(serde_json::to_string(&hash).unwrap(), format!("\"{ok}\""));

    let mut trailing_bits = "A".repeat(42);
    trailing_bits.push_str("B="); // 마지막 글자의 남는 비트가 0이 아님
    let url_alphabet = format!("-{}=", "A".repeat(42));
    for bad in [
        trailing_bits.clone(),
        "A".repeat(43),                  // 패딩 없음
        url_alphabet,                    // URL 알파벳
        format!(" {ok}"),                // 공백
        format!("{ok}\n"),               // 줄바꿈
        format!("{}==", "A".repeat(42)), // 31바이트
        format!("{}=", "A".repeat(47)),  // 35바이트
    ] {
        let json = serde_json::to_string(&bad).unwrap();
        assert!(
            serde_json::from_str::<ContentHash>(&json).is_err(),
            "{bad:?}"
        );
        assert!(serde_json::from_str::<StateHash>(&json).is_err(), "{bad:?}");
    }
}

// ---- Sealed, 세대, 카운터 ----

fn sealed_json(nonce_len: usize, ct_len: usize) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    format!(
        r#"{{"nonce":"{}","ct":"{}"}}"#,
        b64.encode(vec![7u8; nonce_len]),
        b64.encode(vec![9u8; ct_len])
    )
}

#[test]
fn sealed_lengths() {
    let max_ct = MAX_SECRET_FIELD_PLAINTEXT + 16;
    assert!(Sealed::from_parts([1; 24], vec![0; 16]).is_ok());
    assert!(Sealed::from_parts([1; 24], vec![0; max_ct]).is_ok());
    for len in [0, 15, max_ct + 1] {
        assert_eq!(
            Sealed::from_parts([1; 24], vec![0; len]),
            Err(TypesError::LimitExceeded(Limit::SealedCiphertext)),
            "{len}"
        );
    }

    let s: Sealed = serde_json::from_str(&sealed_json(24, 20)).unwrap();
    assert_eq!(s.nonce(), &[7; 24]);
    assert_eq!(s.ciphertext(), &[9; 20]);
    assert_eq!(serde_json::to_string(&s).unwrap(), sealed_json(24, 20));
    assert_eq!(format!("{s:?}"), "Sealed(ct_len=20)");

    for (nonce, ct) in [(23, 20), (25, 20), (24, 15), (24, max_ct + 1), (0, 20)] {
        assert!(
            serde_json::from_str::<Sealed>(&sealed_json(nonce, ct)).is_err(),
            "nonce {nonce}, ct {ct}"
        );
    }
    // ct의 base64 규칙: 16바이트 정규 인코딩은 받고, 남는 비트·패딩 누락·과한 패딩은 거부합니다.
    let with_ct = |ct: &str| format!(r#"{{"nonce":"{}","ct":"{ct}"}}"#, "BwcH".repeat(8));
    let zeros16 = format!("{}==", "A".repeat(22));
    assert_eq!(
        serde_json::from_str::<Sealed>(&with_ct(&zeros16))
            .unwrap()
            .ciphertext(),
        &[0; 16]
    );
    for bad in [
        format!("{}B==", "A".repeat(21)),
        "A".repeat(22),
        format!("{}===", "A".repeat(21)),
        format!("{}=A", "A".repeat(22)),
    ] {
        assert!(
            serde_json::from_str::<Sealed>(&with_ct(&bad)).is_err(),
            "{bad}"
        );
    }

    let extra = sealed_json(24, 20).replace('}', r#","x":1}"#);
    assert!(
        serde_json::from_str::<Sealed>(&extra).is_err(),
        "알 수 없는 필드"
    );
    let dup = sealed_json(24, 20).replace('}', r#","ct":"AAAA"}"#);
    assert!(serde_json::from_str::<Sealed>(&dup).is_err(), "중복 필드");
}

#[test]
fn generations_and_counters_range() {
    for n in [0, MAX_SAFE_INTEGER + 1, u64::MAX] {
        let limit = Err(TypesError::LimitExceeded(Limit::SafeInteger));
        assert_eq!(Epoch::new(n).map(Epoch::get), limit);
        assert_eq!(Generation::new(n).map(Generation::get), limit);
        assert_eq!(limits::check_counter(n), limit);
        assert!(
            serde_json::from_str::<Epoch>(&n.to_string()).is_err(),
            "{n}"
        );
    }
    for n in [1, MAX_SAFE_INTEGER] {
        assert_eq!(Epoch::new(n).unwrap().get(), n);
        assert_eq!(Generation::new(n).unwrap().get(), n);
        assert_eq!(limits::check_counter(n), Ok(n));
        assert_eq!(
            serde_json::from_str::<Generation>(&n.to_string())
                .unwrap()
                .get(),
            n
        );
    }
    assert_eq!(Epoch::FIRST.next().unwrap().get(), 2);
    assert!(Epoch::new(MAX_SAFE_INTEGER).unwrap().next().is_err());
    for bad in ["1.0", "1e0", "-1", "\"1\"", "18446744073709551616"] {
        assert!(serde_json::from_str::<Epoch>(bad).is_err(), "{bad}");
    }
    assert_eq!(serde_json::to_string(&Generation::FIRST).unwrap(), "1");
}

// ---- 칸 경로, 자리, 공개 값 ----

#[test]
fn field_path_limits() {
    let part = |n: usize| "p".repeat(n);
    assert!(FieldPath::new(vec![part(256); 4]).is_ok());
    assert_eq!(
        FieldPath::new(vec![]),
        Err(TypesError::LimitExceeded(Limit::FieldPathParts))
    );
    assert_eq!(
        FieldPath::new(vec![part(1); 5]),
        Err(TypesError::LimitExceeded(Limit::FieldPathParts))
    );
    assert_eq!(
        FieldPath::new(vec![part(257)]),
        Err(TypesError::LimitExceeded(Limit::FieldPathPartLen))
    );
    let path: FieldPath = serde_json::from_str(r#"["env","API_KEY"]"#).unwrap();
    assert_eq!(path.parts(), ["env", "API_KEY"]);
    assert_eq!(
        serde_json::to_string(&path).unwrap(),
        r#"["env","API_KEY"]"#
    );
    assert!(serde_json::from_str::<FieldPath>("[]").is_err());

    // JSON에서도 부분 수와 부분 길이를 확인합니다.
    let json = |parts: &[String]| serde_json::to_string(parts).unwrap();
    let four = json(&vec![part(256); 4]);
    assert_eq!(
        serde_json::from_str::<FieldPath>(&four)
            .unwrap()
            .parts()
            .len(),
        4
    );
    for bad in [
        json(&vec![part(1); 5]),
        json(&[part(257)]),
        json(&[part(1), part(1), part(1), part(1), part(257)]),
        r#"["a",1]"#.to_owned(),
        r#""a""#.to_owned(),
    ] {
        assert!(serde_json::from_str::<FieldPath>(&bad).is_err(), "{bad}");
    }
}

fn text(s: &str) -> String {
    format!("03{:08x}{}", s.len(), hex::encode(s))
}

fn list(n: usize, items: &[String]) -> String {
    format!("04{n:08x}{}", items.concat())
}

#[test]
fn location_and_public_value_encodings() {
    let eid = EntryId::from_hex("b0b1b2b3b4b5b6b7b8b9babbbcbdbebf").unwrap();
    let eid_bytes = format!("0200000010{}", eid.to_hex());
    let path = FieldPath::new(vec!["title".into()]).unwrap();
    let enc = |v: passvault_types::canon::Value<'_>| hex::encode(v.encode().unwrap());

    let field = Location::Field { entry: eid, path };
    let expected = list(
        3,
        &[text("field"), eid_bytes.clone(), list(1, &[text("title")])],
    );
    assert_eq!(enc(field.to_canon()), expected);
    for (loc, name) in [
        (Location::Entry(eid), "entry"),
        (Location::Tag(eid), "tag"),
        (Location::Tombstone(eid), "tombstone"),
    ] {
        assert_eq!(
            enc(loc.to_canon()),
            list(2, &[text(name), eid_bytes.clone()])
        );
    }
    assert_eq!(enc(Location::Device.to_canon()), list(1, &[text("device")]));

    for (v, kind, content) in [
        (PublicValue::Text("Example"), "text", text("Example")),
        (PublicValue::Kind("login"), "kind", text("login")),
        (PublicValue::Tag("dev"), "tag", text("dev")),
        (PublicValue::Tombstone, "tombstone", list(0, &[])),
    ] {
        assert_eq!(enc(v.to_canon()), list(2, &[text(kind), content]));
    }
}

// ---- 본문 공용 필드 ----

#[test]
fn core_fields_parse() {
    let body = format!(
        r#"{{"entries":{{"x":[1.5,{{"a":null}}]}},"min_app_version":"1.2.3",
            "device_settings":{{"{HEX32}":{}}},"acks":{{}}}}"#,
        record("3")
    );
    let fields = CoreFields::parse(body.as_bytes()).unwrap();
    assert_eq!(fields.min_app_version, AppVersion::new(1, 2, 3));
    let install = InstallId::from_hex(HEX32).unwrap();
    assert_eq!(
        fields.device_settings[&install],
        SettingsRecord {
            counter: 3,
            digest: [0; 32]
        }
    );
    assert_eq!(
        serde_json::to_string(&fields.device_settings[&install]).unwrap(),
        record("3")
    );

    let only_version = CoreFields::parse(br#"{"min_app_version":"1.0.0"}"#).unwrap();
    assert!(only_version.device_settings.is_empty());
}

#[test]
fn core_fields_rejects() {
    let ds = |inner: &str| format!(r#"{{"min_app_version":"1.0.0","device_settings":{inner}}}"#);
    let at = |inner: &str| ds(&format!(r#"{{"{HEX32}":{inner}}}"#));
    let malformed_ds = TypesError::Malformed("body.device_settings");
    let malformed_ver = TypesError::Malformed("body.min_app_version");
    let cases: Vec<(String, TypesError)> = vec![
        // 알 수 없는 필드
        (
            at(&record("3").replace('}', r#","extra":1}"#)),
            malformed_ds,
        ),
        // 중복 키: 구조체와 맵
        (
            at(&record("3").replace('}', r#","counter":4}"#)),
            malformed_ds,
        ),
        (
            ds(&format!(
                r#"{{"{HEX32}":{},"{HEX32}":{}}}"#,
                record("3"),
                record("4")
            )),
            malformed_ds,
        ),
        (
            r#"{"min_app_version":"1.0.0","min_app_version":"1.0.0"}"#.into(),
            malformed_ver,
        ),
        (
            r#"{"min_app_version":"1.0.0","device_settings":{},"device_settings":{}}"#.into(),
            malformed_ds,
        ),
        // 실수, 지수 표기, 음수, 범위 밖 정수
        (at(&record("3.0")), malformed_ds),
        (at(&record("3e0")), malformed_ds),
        (at(&record("-3")), malformed_ds),
        (at(&record("0")), malformed_ds),
        (
            at(&record(&(MAX_SAFE_INTEGER + 1).to_string())),
            malformed_ds,
        ),
        // 형식
        (at(r#"{"counter":3,"digest":"AAAA"}"#), malformed_ds),
        (at(r#"{"counter":3}"#), malformed_ds),
        (
            ds(&format!(
                r#"{{"{}":{}}}"#,
                HEX32.to_uppercase(),
                record("3")
            )),
            malformed_ds,
        ),
        (ds("[]"), malformed_ds),
        (r#"{"min_app_version":"1.0"}"#.into(), malformed_ver),
        (r#"{"min_app_version":1}"#.into(), malformed_ver),
        (r#"{"device_settings":{}}"#.into(), malformed_ver),
        ("[]".into(), TypesError::Malformed("body")),
        (
            r#"{"min_app_version":"1.0.0"} x"#.into(),
            TypesError::Malformed("body"),
        ),
        (
            r#"{"min_app_version":"1.0.0","x":}"#.into(),
            TypesError::Malformed("body"),
        ),
    ];
    for (body, expected) in cases {
        assert_eq!(CoreFields::parse(body.as_bytes()), Err(expected), "{body}");
    }
    assert!(CoreFields::parse(at(&record(&MAX_SAFE_INTEGER.to_string())).as_bytes()).is_ok());
}

#[test]
fn core_fields_count_and_size_limits() {
    let ok = CoreFields::parse(body_with_settings(MAX_VECTOR_ENTRIES, "1").as_bytes()).unwrap();
    assert_eq!(ok.device_settings.len(), MAX_VECTOR_ENTRIES);
    assert_eq!(
        CoreFields::parse(body_with_settings(MAX_VECTOR_ENTRIES + 1, "1").as_bytes()),
        Err(TypesError::LimitExceeded(Limit::VectorEntries))
    );

    let mut big = br#"{"min_app_version":"1.0.0","pad":""#.to_vec();
    big.resize(MAX_BODY_PLAINTEXT - 2, b'a');
    big.extend_from_slice(b"\"}");
    assert!(CoreFields::parse(&big).is_ok());
    big.insert(big.len() - 2, b'a');
    assert_eq!(
        CoreFields::parse(&big),
        Err(TypesError::LimitExceeded(Limit::BodyPlaintext))
    );
}

#[test]
fn errors_do_not_echo_input() {
    let body = r#"{"min_app_version":"test-secret-0001"}"#;
    let err = CoreFields::parse(body.as_bytes()).unwrap_err();
    assert!(!err.to_string().contains("test-secret"));
    assert!(!format!("{err:?}").contains("test-secret"));
}
