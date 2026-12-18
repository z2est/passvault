//! 볼트 파일의 알려진 답 테스트(V9)와 음성 테스트, v1 고정 테스트 파일.
//!
//! Argon2 호출 훅과 고정 nonce, 헤더 MAC 계산이 크레이트 안에만 있어 이 테스트는 크레이트
//! 안에 둡니다. V9 기대값과 고정 파일은 저장소 밖 독립 구현(PyNaCl, argon2-cffi, 파이썬
//! `hashlib`·`hmac`, `canon`을 옮긴 인코더)으로 만든 것입니다.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 코드"
)]

use passvault_types::limits::{Limit as SharedLimit, MAX_BODY_PLAINTEXT};
use passvault_types::{AppVersion, Epoch, Generation, KeyId};
use serde_json::Value as Json;

use crate::kat::{exposed, hex_of, secret_string, vector};
use crate::kdf::hook;
use crate::limits::{Limit, MAX_VAULT_FILE};
use crate::testing::with_nonce;
use crate::vault_file::format::check_written_size;
use crate::{
    CoreError, KdfCost, KdfGate, KdfParams, KeyHeader, MasterPassword, RecoveryPhrase, SecretBytes,
    Unlocked, VaultFile,
};

// ---- 공통 --------------------------------------------------------------------------------------

use crate::kat_seal::VID;
pub(super) use crate::kat_seal::{PW, keys1, run};
pub(super) const V1_0_0: AppVersion = AppVersion::new(1, 0, 0);
pub(super) const NO_BASELINE: KdfGate = KdfGate::Baseline(None);

pub(super) fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).expect(&path)
}

pub(super) fn fixture_meta() -> Json {
    serde_json::from_slice(&fixture("v1.json")).unwrap()
}

pub(super) fn password(s: &str) -> MasterPassword {
    MasterPassword::new(secret_string(s)).unwrap()
}

pub(super) fn recovery(s: &str) -> RecoveryPhrase {
    RecoveryPhrase::parse(secret_string(s)).unwrap()
}

pub(super) fn secret(bytes: &[u8]) -> SecretBytes {
    SecretBytes::copy_from_slice(bytes)
}

/// 고정 파일을 복구 키로 엽니다(Argon2 없음).
pub(super) fn fixture_unlocked() -> Unlocked {
    let meta = fixture_meta();
    let file = VaultFile::parse(&fixture("v1.passvault")).unwrap();
    let rk = recovery(meta["recovery_phrase"].as_str().unwrap());
    file.unlock_with_recovery(&rk, V1_0_0, NO_BASELINE).unwrap()
}

/// 낮은 KDF 설정(test-params)으로 만든 새 볼트.
pub(super) fn test_vault() -> (Unlocked, RecoveryPhrase) {
    VaultFile::create(&password(PW), KdfParams::INSECURE_TEST_COST).unwrap()
}

/// 고정 파일 JSON을 고쳐 다시 씁니다.
fn edited(f: impl FnOnce(&mut Json)) -> Vec<u8> {
    let mut json: Json = serde_json::from_slice(&fixture("v1.passvault")).unwrap();
    f(&mut json);
    serde_json::to_vec(&json).unwrap()
}

/// 본문 `body`를 이 잠금 해제 상태의 키로 봉인한 파일. `seal_file`의 본문 확인을 거치지 않습니다.
fn file_with_raw_body(u: &Unlocked, body: &[u8]) -> Vec<u8> {
    let digest = u.header.digest(u.keys.vault_id());
    let (nonce, ct) = u.keys.seal_body(1, &digest, &secret(body)).unwrap();
    crate::vault_file::format::write(u.keys.vault_id(), &u.header, &nonce, &ct).unwrap()
}

fn argon2_calls_during<R>(f: impl FnOnce() -> R) -> (R, u64) {
    let before = hook::argon2_calls();
    let r = f();
    (r, hook::argon2_calls() - before)
}

// ---- V9 -----------------------------------------------------------------------------------------

#[test]
fn v9_body() {
    let v = vector("v09-body.json");
    let k = keys1();
    let file = VaultFile::parse(&fixture("v1.passvault")).unwrap();
    let digest = file.header.digest(&VID);
    assert_eq!(hex::encode(digest.as_bytes()), v["header_digest"]);
    assert_eq!(
        hex::encode(k.body_aad(1, &digest).unwrap()),
        v["aad"].as_str().unwrap()
    );
    let nonce: [u8; 24] = hex_of(&v["nonce"]).try_into().unwrap();
    let plain = secret(v["plaintext"].as_str().unwrap().as_bytes());
    let (n, ct) = with_nonce(nonce, || k.seal_body(1, &digest, &plain)).unwrap();
    assert_eq!(n, nonce);
    assert_eq!(hex::encode(&ct), v["ct"].as_str().unwrap());
    let opened = k.open_body(1, &digest, &nonce, &ct).unwrap();
    assert_eq!(exposed(&opened), exposed(&plain));
}

// ---- v1 고정 파일 -------------------------------------------------------------------------------

#[test]
fn fixture_v1_reseals_to_the_same_bytes() {
    let bytes = fixture("v1.passvault");
    let meta = fixture_meta();
    let u = fixture_unlocked();
    assert_eq!(
        exposed(&u.body),
        hex::encode(meta["body"].as_str().unwrap())
    );
    // 같은 키, 헤더, 본문, nonce면 seal_file은 고정 파일과 바이트 단위로 같습니다(필드 순서).
    let nonce: [u8; 24] = hex_of(&meta["body_nonce"]).try_into().unwrap();
    let again = with_nonce(nonce, || u.seal_file(&u.body)).unwrap();
    assert_eq!(again, bytes);
}

// ---- 생성과 왕복 --------------------------------------------------------------------------------

#[test]
fn create_round_trip_with_password_and_recovery() {
    let (u, rk) = test_vault();
    assert_eq!(u.header.generation, Generation::FIRST);
    assert_eq!(u.header.epoch, Epoch::FIRST);
    assert!(u.header.prev_key_ids.is_empty());
    assert_eq!(u.header.kdf.cost(), KdfParams::INSECURE_TEST_COST);
    assert_eq!(
        exposed(&u.body),
        hex::encode(br#"{"min_app_version":"0.0.0"}"#)
    );
    u.keys.verify_header(&u.header).unwrap();

    let body = secret(br#"{"min_app_version":"1.0.0","clock":{}}"#);
    let bytes = u.seal_file(&body).unwrap();
    let file = VaultFile::insecure_parse_for_tests(&bytes).unwrap();
    assert_eq!(file.format_version, VaultFile::FORMAT_VERSION);
    assert_eq!(file.vault_id, *u.keys.vault_id());
    assert_eq!(file.header, u.header);

    let by_pw = file
        .unlock_with_password(&password(PW), V1_0_0, NO_BASELINE)
        .unwrap();
    assert_eq!(exposed(&by_pw.body), exposed(&body));
    assert_eq!(by_pw.keys.key_ref(), u.keys.key_ref());

    let words = rk.words();
    let rk2 = words
        .expose(|w| RecoveryPhrase::parse(secret_string(w)))
        .unwrap();
    let by_rk = file
        .unlock_with_recovery(&rk2, V1_0_0, NO_BASELINE)
        .unwrap();
    assert_eq!(exposed(&by_rk.body), exposed(&body));

    assert_eq!(
        file.unlock_with_password(&password("test-secret-0002"), V1_0_0, NO_BASELINE)
            .err(),
        Some(CoreError::UnlockFailed)
    );
}

#[test]
fn test_cost_files_need_the_test_parse() {
    // test-params의 낮은 설정으로 만든 파일은 일반 parse가 언제나 거부합니다.
    let (u, _) = test_vault();
    let bytes = u.seal_file(&u.body).unwrap();
    assert_eq!(
        VaultFile::parse(&bytes).err(),
        Some(CoreError::KdfOutOfRange)
    );
    VaultFile::insecure_parse_for_tests(&bytes).unwrap();
}

#[test]
fn seal_file_rejects_mismatched_keys_and_header() {
    let (u, _) = test_vault();
    let other = fixture_unlocked();
    let mixed = Unlocked {
        keys: u.keys,
        header: other.header.clone(),
        body: secret(br#"{"min_app_version":"1.0.0"}"#),
    };
    assert_eq!(
        mixed.seal_file(&mixed.body).err(),
        Some(CoreError::UnknownKey)
    );
}

// ---- 크기 경계 -------------------------------------------------------------------------

/// `{"min_app_version":"1.0.0","pad":"aaa…"}`를 정확히 `len`바이트로.
fn padded_body(len: usize) -> SecretBytes {
    let head = br#"{"min_app_version":"1.0.0","pad":""#;
    let mut body = Vec::with_capacity(len);
    body.extend_from_slice(head);
    body.resize(len - 2, b'a');
    body.extend_from_slice(br#""}"#);
    assert_eq!(body.len(), len);
    SecretBytes::copy_from(&mut body)
}

#[test]
fn v20_largest_body_round_trips() {
    let (u, _) = test_vault();
    let body = padded_body(MAX_BODY_PLAINTEXT);
    let bytes = u.seal_file(&body).unwrap();
    assert!(bytes.len() <= MAX_VAULT_FILE, "{}", bytes.len());
    let file = VaultFile::insecure_parse_for_tests(&bytes).unwrap();
    let opened = file
        .unlock_with_password(&password(PW), V1_0_0, NO_BASELINE)
        .unwrap();
    assert_eq!(opened.body.len(), MAX_BODY_PLAINTEXT);
    assert!(opened.body.expose(|a| body.expose(|b| a == b)));
}

#[test]
fn n6_size_limits() {
    // 본문 47MiB + 1은 봉인하기 전에 거부합니다.
    let (u, _) = test_vault();
    assert_eq!(
        u.seal_file(&padded_body(MAX_BODY_PLAINTEXT + 1)).err(),
        Some(CoreError::LimitExceeded(Limit::Shared(
            SharedLimit::BodyPlaintext
        )))
    );
    // 볼트 파일 64MiB + 1은 해석하기 전에 거부합니다.
    let mut big = vec![b' '; MAX_VAULT_FILE + 1];
    big[0] = b'{';
    assert_eq!(
        VaultFile::parse(&big).err(),
        Some(CoreError::TooLarge {
            limit: MAX_VAULT_FILE as u64
        })
    );
    // 만든 파일이 상한을 넘으면 돌려주지 않습니다.
    check_written_size(MAX_VAULT_FILE).unwrap();
    assert_eq!(
        check_written_size(MAX_VAULT_FILE + 1).err(),
        Some(CoreError::LimitExceeded(Limit::VaultFile))
    );
}

// ---- 본문과 다른 헤더 -----------------------------------------------------------------------

#[test]
fn n3_body_with_other_header() {
    let meta = fixture_meta();
    let k = keys1();
    let mut file = VaultFile::parse(&fixture("v1.passvault")).unwrap();
    file.header.generation = Generation::new(2).unwrap();
    file.header.mac = k.header_mac(&file.header).unwrap();
    let rk = recovery(meta["recovery_phrase"].as_str().unwrap());
    assert_eq!(
        file.unlock_with_recovery(&rk, V1_0_0, NO_BASELINE).err(),
        Some(CoreError::BodyAuth)
    );
}

// ---- 최소 앱 버전 ---------------------------------------------------------------------------

#[test]
fn n11_app_too_old() {
    let meta = fixture_meta();
    let file = VaultFile::parse(&fixture("v1.passvault")).unwrap();
    let rk = recovery(meta["recovery_phrase"].as_str().unwrap());
    assert_eq!(
        file.unlock_with_recovery(&rk, AppVersion::new(0, 9, 0), NO_BASELINE)
            .err(),
        Some(CoreError::AppTooOld { required: V1_0_0 })
    );
    file.unlock_with_recovery(&rk, AppVersion::new(1, 0, 1), NO_BASELINE)
        .unwrap();
}

// ---- JSON 구조와 포맷 버전 -----------------------------------------------------------

#[test]
fn n15_format_and_version() {
    let cases: [(&str, Json, Option<CoreError>); 6] = [
        (
            "format",
            Json::from("passvault2"),
            Some(CoreError::Malformed("vault_file.format")),
        ),
        (
            "format",
            Json::Null,
            Some(CoreError::Malformed("vault_file.format")),
        ),
        (
            "version",
            Json::from(0),
            Some(CoreError::UnsupportedFormat { found: 0 }),
        ),
        (
            "version",
            Json::from(2),
            Some(CoreError::UnsupportedFormat { found: 2 }),
        ),
        (
            "version",
            Json::from("1"),
            Some(CoreError::Malformed("vault_file")),
        ),
        (
            "version",
            Json::from(1.0),
            Some(CoreError::Malformed("vault_file")),
        ),
    ];
    for (field, value, want) in cases {
        let bytes = edited(|j| j[field] = value.clone());
        assert_eq!(VaultFile::parse(&bytes).err(), want, "{field} = {value}");
    }
    let no_format = edited(|j| {
        j.as_object_mut().unwrap().remove("format");
    });
    assert_eq!(
        VaultFile::parse(&no_format).err(),
        Some(CoreError::Malformed("vault_file.format"))
    );
    let no_version = edited(|j| {
        j.as_object_mut().unwrap().remove("version");
    });
    assert_eq!(
        VaultFile::parse(&no_version).err(),
        Some(CoreError::Malformed("vault_file.version"))
    );
}

#[test]
fn n9_strict_structure() {
    let malformed = Some(CoreError::Malformed("vault_file"));
    // 알 수 없는 필드: 바깥, 키 헤더, kdf, wrap, data.
    for path in [
        "",
        "/key_header",
        "/key_header/kdf",
        "/key_header/wrapped_by_password",
        "/data",
    ] {
        let bytes = edited(|j| {
            j.pointer_mut(path)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert("extra".into(), Json::from(1));
        });
        assert_eq!(
            VaultFile::parse(&bytes).err(),
            malformed,
            "extra at {path:?}"
        );
    }
    // 중복 키(구조체).
    let text = String::from_utf8(fixture("v1.passvault")).unwrap();
    for (from, to) in [
        (
            r#""vault_id":"#,
            r#""vault_id":"a0a1a2a3a4a5a6a7a8a9aaabacadaeaf","vault_id":"#,
        ),
        (r#""epoch":1,"#, r#""epoch":1,"epoch":1,"#),
        (r#""t":1,"#, r#""t":1,"t":1,"#),
    ] {
        assert_eq!(text.matches(from).count(), 1, "{from}");
        let dup = text.replacen(from, to, 1);
        assert_eq!(VaultFile::parse(dup.as_bytes()).err(), malformed, "{to}");
    }
    // 실수, 지수 표기, 음수.
    for (from, to) in [
        (r#""generation":1"#, r#""generation":1.0"#),
        (r#""m_kib":65536"#, r#""m_kib":6.5536e4"#),
        (r#""p":1"#, r#""p":-1"#),
    ] {
        let bad = text.replacen(from, to, 1);
        assert_eq!(VaultFile::parse(bad.as_bytes()).err(), malformed, "{to}");
    }
    // 새 버전 + 새 필드는 엄격한 읽기 전에 UnsupportedFormat입니다.
    let newer = edited(|j| {
        j["version"] = Json::from(2);
        j["new_field"] = Json::from("x");
        j["key_header"]["new_field"] = Json::from(true);
    });
    assert_eq!(
        VaultFile::parse(&newer).err(),
        Some(CoreError::UnsupportedFormat { found: 2 })
    );
    // 객체 자리에 필드 순서의 배열: 바깥, 키 헤더, kdf, 두 wrap, data. 구조체 derive는 배열도
    // 받으므로 객체만 받는 래퍼로 읽습니다.
    const ORDER: [(&str, &[&str]); 6] = [
        (
            "/key_header",
            &[
                "generation",
                "epoch",
                "key_id",
                "prev_key_ids",
                "kdf",
                "recovery_salt",
                "wrapped_by_password",
                "wrapped_by_recovery",
                "mac",
            ],
        ),
        ("/key_header/kdf", &["alg", "m_kib", "t", "p", "salt"]),
        ("/key_header/wrapped_by_password", &["nonce", "ct"]),
        ("/key_header/wrapped_by_recovery", &["nonce", "ct"]),
        ("/data", &["nonce", "ct"]),
        ("", &["format", "version", "vault_id", "key_header", "data"]),
    ];
    for (path, fields) in ORDER {
        let bytes = edited(|j| {
            let slot = j.pointer_mut(path).unwrap();
            *slot = Json::Array(fields.iter().map(|f| slot[*f].clone()).collect());
        });
        assert_eq!(
            VaultFile::parse(&bytes).err(),
            malformed,
            "array at {path:?}"
        );
    }
    // JSON이 아님, 끝에 남는 바이트.
    assert_eq!(VaultFile::parse(b"not json").err(), malformed);
    let mut trailing = fixture("v1.passvault");
    trailing.extend_from_slice(b" {}");
    assert_eq!(VaultFile::parse(&trailing).err(), malformed);
}

#[test]
fn n17_values_and_lengths() {
    let malformed = Some(CoreError::Malformed("vault_file"));
    let limit = 1u64 << 53;
    let cases: [(&str, Json); 8] = [
        ("/key_header/generation", Json::from(0)),
        ("/key_header/generation", Json::from(limit)),
        ("/key_header/epoch", Json::from(0)),
        ("/key_header/epoch", Json::from(limit)),
        (
            "/key_header/wrapped_by_password/nonce",
            Json::from(format!("{}=", "A".repeat(31))),
        ),
        ("/key_header/mac", Json::from("AAAA")),
        ("/data/nonce", Json::from(format!("{}==", "A".repeat(34)))),
        ("/vault_id", Json::from("A0A1A2A3A4A5A6A7A8A9AAABACADAEAF")),
    ];
    for (path, value) in cases {
        let bytes = edited(|j| *j.pointer_mut(path).unwrap() = value.clone());
        assert_eq!(
            VaultFile::parse(&bytes).err(),
            malformed,
            "{path} = {value}"
        );
    }
    // 본문 암호문이 태그보다 짧음.
    let short = edited(|j| j["data"]["ct"] = Json::from("AAAAAAAAAAAAAAAAAAAA"));
    assert_eq!(
        VaultFile::parse(&short).err(),
        Some(CoreError::Malformed("data.ct"))
    );
    // prev_key_ids가 17개면 길이를 다 읽기 전에 거부합니다.
    let many = edited(|j| {
        j["key_header"]["prev_key_ids"] = Json::from(vec!["808182838485868788898a8b8c8d8e8f"; 17]);
    });
    assert_eq!(VaultFile::parse(&many).err(), malformed);
    // 구조 검사(길이가 min(epoch - 1, 16)이 아님)는 Malformed입니다.
    let wrong_len = edited(|j| {
        j["key_header"]["prev_key_ids"] = Json::from(vec!["808182838485868788898a8b8c8d8e8f"]);
    });
    assert_eq!(
        VaultFile::parse(&wrong_len).err(),
        Some(CoreError::Malformed("key_header.prev_key_ids"))
    );
}

#[test]
fn n5_file_kdf_out_of_range() {
    let salt31 = "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXg==";
    let cases: [(&str, Json); 9] = [
        ("m_kib", Json::from(65535)),
        ("m_kib", Json::from(1_048_577)),
        ("t", Json::from(0)),
        ("t", Json::from(11)),
        ("p", Json::from(0)),
        ("p", Json::from(9)),
        ("alg", Json::from("argon2i")),
        ("salt", Json::from(salt31)),
        ("m_kib", Json::from(u64::from(u32::MAX) + 1)),
    ];
    for (field, value) in cases {
        let bytes = edited(|j| j["key_header"]["kdf"][field] = value.clone());
        assert_eq!(
            VaultFile::parse(&bytes).err(),
            Some(CoreError::KdfOutOfRange),
            "{field} = {value}"
        );
    }
}

// ---- 범위 밖 비용으로 create -------------------------------------------------------------------

pub(super) fn out_of_range_costs() -> [KdfCost; 6] {
    let c = |m_kib, t, p| KdfCost { m_kib, t, p };
    [
        c(65535, 3, 4),
        c(1_048_577, 3, 4),
        c(262_144, 0, 4),
        c(262_144, 11, 4),
        c(262_144, 3, 0),
        c(262_144, 3, 9),
    ]
}

#[test]
fn n5_create_rejects_cost_before_argon2() {
    let pw = password(PW);
    for cost in out_of_range_costs() {
        let (r, calls) = argon2_calls_during(|| VaultFile::create(&pw, cost).err());
        assert_eq!(r, Some(CoreError::KdfOutOfRange), "{cost:?}");
        assert_eq!(calls, 0, "{cost:?}");
    }
}

// ---- 무거운 KDF 확인 ---------------------------------------------------------------------------

#[test]
fn n22_kdf_gate() {
    let pw = password(PW);
    let with_cost = |m_kib: u32, t: u32, p: u32| {
        let bytes = edited(|j| {
            let kdf = &mut j["key_header"]["kdf"];
            kdf["m_kib"] = m_kib.into();
            kdf["t"] = t.into();
            kdf["p"] = p.into();
        });
        VaultFile::parse(&bytes).unwrap()
    };
    let needs = Some(CoreError::KdfNeedsConfirmation);
    let last = KdfCost {
        m_kib: 65536,
        t: 1,
        p: 1,
    };
    let shown = KdfCost {
        m_kib: 524_288,
        t: 3,
        p: 4,
    };

    // 마지막 검증 비용보다 무거운 범위 안 KDF.
    let heavier = with_cost(65536, 2, 1);
    let (r, calls) = argon2_calls_during(|| {
        heavier
            .unlock_with_password(&pw, V1_0_0, KdfGate::Baseline(Some(last)))
            .err()
    });
    assert_eq!((r, calls), (needs, 0));

    // 기준을 읽지 못하면 기본값과 비교합니다.
    let heavy = with_cost(shown.m_kib, shown.t, shown.p);
    let (r, calls) =
        argon2_calls_during(|| heavy.unlock_with_password(&pw, V1_0_0, NO_BASELINE).err());
    assert_eq!((r, calls), (needs, 0));

    // 확인한 뒤 파일이 더 무겁게 바뀌면 확인한 비용으로 불러도 다시 확인을 받습니다.
    let changed = with_cost(1_048_576, 10, 8);
    let (r, calls) = argon2_calls_during(|| {
        changed
            .unlock_with_password(&pw, V1_0_0, KdfGate::UserConfirmed(shown))
            .err()
    });
    assert_eq!((r, calls), (needs, 0));
    // 확인한 비용과 다르면 더 가벼워도 다시 확인입니다.
    let (r, calls) = argon2_calls_during(|| {
        heavier
            .unlock_with_password(&pw, V1_0_0, KdfGate::UserConfirmed(shown))
            .err()
    });
    assert_eq!((r, calls), (needs, 0));
    // 복구 키 잠금 해제도 같은 확인을 거칩니다.
    let rk = recovery(fixture_meta()["recovery_phrase"].as_str().unwrap());
    assert_eq!(
        heavy.unlock_with_recovery(&rk, V1_0_0, NO_BASELINE).err(),
        needs
    );

    // 보인 비용 그대로 UserConfirmed로 다시 부르면 진행합니다(낮은 설정으로 확인).
    let (u, _) = test_vault();
    let file = VaultFile::insecure_parse_for_tests(&u.seal_file(&u.body).unwrap()).unwrap();
    let below = KdfCost {
        m_kib: 4,
        t: 1,
        p: 1,
    };
    let (r, calls) = argon2_calls_during(|| {
        file.unlock_with_password(&pw, V1_0_0, KdfGate::Baseline(Some(below)))
            .err()
    });
    assert_eq!((r, calls), (needs, 0));
    let (r, calls) = argon2_calls_during(|| {
        file.unlock_with_password(
            &pw,
            V1_0_0,
            KdfGate::UserConfirmed(KdfParams::INSECURE_TEST_COST),
        )
        .map(|u| u.header.kdf.cost())
    });
    assert_eq!((r, calls), (Ok(KdfParams::INSECURE_TEST_COST), 1));
}

// ---- 잠금 해제 때 다시 하는 검사 ------------------------------------------------------------------------

#[test]
fn unlock_rechecks_public_fields() {
    let meta = fixture_meta();
    let rk = recovery(meta["recovery_phrase"].as_str().unwrap());
    let mut file = VaultFile::parse(&fixture("v1.passvault")).unwrap();
    file.format_version = 2;
    assert_eq!(
        file.unlock_with_recovery(&rk, V1_0_0, NO_BASELINE).err(),
        Some(CoreError::UnsupportedFormat { found: 2 })
    );
    let mut file = VaultFile::parse(&fixture("v1.passvault")).unwrap();
    file.header.prev_key_ids.push(KeyId::from_bytes([1; 16]));
    assert_eq!(
        file.unlock_with_recovery(&rk, V1_0_0, NO_BASELINE).err(),
        Some(CoreError::Malformed("key_header.prev_key_ids"))
    );
}

// ---- 본문 확인: 공용 필드, legacy_keys -----------------------------------------------------------

fn legacy_entry(id: u8) -> String {
    let key_id = hex::encode([id; 16]);
    format!(
        r#""{key_id}":{{"epoch":1,"nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","ct":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","rotation_clock":{{}}}}"#
    )
}

fn body_with_legacy(ids: &[u8]) -> Vec<u8> {
    let entries: Vec<String> = ids.iter().map(|&id| legacy_entry(id)).collect();
    format!(
        r#"{{"min_app_version":"1.0.0","legacy_keys":{{{}}}}}"#,
        entries.join(",")
    )
    .into_bytes()
}

#[test]
fn body_checks_on_seal_and_unlock() {
    let (u, _) = test_vault();
    let reopen = |bytes: &[u8]| {
        VaultFile::insecure_parse_for_tests(bytes)
            .unwrap()
            .unlock_with_password(&password(PW), V1_0_0, NO_BASELINE)
    };
    let too_many = Some(CoreError::LimitExceeded(Limit::LegacyKeys));
    let legacy = Some(CoreError::Malformed("body.legacy_keys"));

    // 4개는 받고 5개는 거부합니다. 봉인 전과 잠금 해제 뒤 모두 봅니다.
    let four = secret(&body_with_legacy(&[1, 2, 3, 4]));
    let opened = reopen(&u.seal_file(&four).unwrap()).unwrap();
    assert_eq!(opened.legacy_keys().unwrap().as_slice().len(), 4);
    let five = body_with_legacy(&[1, 2, 3, 4, 5]);
    assert_eq!(u.seal_file(&secret(&five)).err(), too_many);
    assert_eq!(reopen(&file_with_raw_body(&u, &five)).err(), too_many);

    // 같은 옛 키 ID 두 번, legacy_keys 두 번, 모르는 필드, 길이가 다른 ct.
    let dup_id = format!(
        r#"{{"min_app_version":"1.0.0","legacy_keys":{{{},{}}}}}"#,
        legacy_entry(1),
        legacy_entry(1)
    );
    let dup_key = format!(
        r#"{{"min_app_version":"1.0.0","legacy_keys":{{}},"legacy_keys":{{{}}}}}"#,
        legacy_entry(1)
    );
    let unknown = String::from_utf8(body_with_legacy(&[1]))
        .unwrap()
        .replace(r#""epoch":1,"#, r#""epoch":1,"x":1,"#);
    let short_ct = String::from_utf8(body_with_legacy(&[1]))
        .unwrap()
        .replace(r#""ct":"AAAA"#, r#""ct":""#);
    for body in [dup_id, dup_key, unknown, short_ct] {
        assert_eq!(
            u.seal_file(&secret(body.as_bytes())).err(),
            legacy,
            "{body}"
        );
        assert_eq!(
            reopen(&file_with_raw_body(&u, body.as_bytes())).err(),
            legacy
        );
    }

    // legacy_keys 값 자리에 필드 순서의 배열.
    let mut array_value: Json = serde_json::from_slice(&body_with_legacy(&[1])).unwrap();
    for v in array_value["legacy_keys"]
        .as_object_mut()
        .unwrap()
        .values_mut()
    {
        *v = Json::Array(
            ["epoch", "nonce", "ct", "rotation_clock"]
                .iter()
                .map(|f| v[*f].clone())
                .collect(),
        );
    }
    let array_value = serde_json::to_string(&array_value).unwrap();
    assert_eq!(u.seal_file(&secret(array_value.as_bytes())).err(), legacy);
    assert_eq!(
        reopen(&file_with_raw_body(&u, array_value.as_bytes())).err(),
        legacy
    );

    // 앱 버전을 legacy_keys보다 먼저 봅니다: 새 앱이 legacy_keys 모양을 바꾼 본문을 옛 앱은
    // Malformed가 아니라 AppTooOld로 알립니다.
    let newer = String::from_utf8(body_with_legacy(&[1]))
        .unwrap()
        .replace(r#""1.0.0""#, r#""9.0.0""#)
        .replace(r#""epoch":1,"#, r#""epoch":1,"x":1,"#);
    let file = file_with_raw_body(&u, newer.as_bytes());
    let required = AppVersion::new(9, 0, 0);
    assert_eq!(reopen(&file).err(), Some(CoreError::AppTooOld { required }));
    assert_eq!(
        VaultFile::insecure_parse_for_tests(&file)
            .unwrap()
            .unlock_with_password(&password(PW), required, NO_BASELINE)
            .err(),
        legacy
    );

    // min_app_version이 없거나 형식이 틀린 본문은 봉인하지 않습니다.
    for body in [&br#"{}"#[..], br#"{"min_app_version":"1.0"}"#, br#"[]"#] {
        assert!(matches!(
            u.seal_file(&secret(body)).err(),
            Some(CoreError::Malformed(_))
        ));
    }
}

#[test]
fn new_vault_opens_with_any_app_version() {
    let (u, _) = test_vault();
    let file = VaultFile::insecure_parse_for_tests(&u.seal_file(&u.body).unwrap()).unwrap();
    file.unlock_with_password(&password(PW), AppVersion::new(0, 0, 0), NO_BASELINE)
        .unwrap();
}

// ---- 비밀번호 변경, 복구 키로 재설정 ------------------------------------------------------------

pub(super) const NEW_PW: &str = "test-secret-0002";

pub(super) fn reparse(u: &Unlocked) -> VaultFile {
    VaultFile::insecure_parse_for_tests(&u.seal_file(&u.body).unwrap()).unwrap()
}

#[test]
fn change_password_keeps_key_generation_and_recovery_wrap() {
    let (mut u, rk) = test_vault();
    let before = u.header.clone();
    u.change_password(&password(NEW_PW), KdfParams::INSECURE_TEST_COST)
        .unwrap();
    let h = &u.header;
    assert_eq!(h.generation.get(), before.generation.get() + 1);
    assert_eq!(h.key_ref(), before.key_ref());
    assert_eq!(h.prev_key_ids, before.prev_key_ids);
    assert_eq!(h.recovery_salt, before.recovery_salt);
    assert_eq!(h.wrapped_by_recovery, before.wrapped_by_recovery);
    assert_ne!(h.kdf.salt(), before.kdf.salt());
    assert_ne!(h.wrapped_by_password, before.wrapped_by_password);
    KeyHeader::check_same_generation(&before, h).unwrap();

    let file = reparse(&u);
    file.unlock_with_password(&password(NEW_PW), V1_0_0, NO_BASELINE)
        .unwrap();
    assert_eq!(
        file.unlock_with_password(&password(PW), V1_0_0, NO_BASELINE)
            .err(),
        Some(CoreError::UnlockFailed)
    );
    file.unlock_with_recovery(&rk, V1_0_0, NO_BASELINE).unwrap();
}

#[test]
fn reset_password_with_recovery_phrase() {
    let (u, rk) = test_vault();
    let file = reparse(&u);
    let reset = Unlocked::reset_password_with_recovery(
        &file,
        &rk,
        &password(NEW_PW),
        KdfParams::INSECURE_TEST_COST,
        V1_0_0,
    )
    .unwrap();
    assert_eq!(reset.header.generation.get(), 2);
    assert_eq!(reset.header.key_ref(), u.header.key_ref());
    assert_eq!(
        reset.header.wrapped_by_recovery,
        u.header.wrapped_by_recovery
    );
    assert_eq!(exposed(&reset.body), exposed(&u.body));
    let again = reparse(&reset);
    again
        .unlock_with_password(&password(NEW_PW), V1_0_0, NO_BASELINE)
        .unwrap();
    again
        .unlock_with_recovery(&rk, V1_0_0, NO_BASELINE)
        .unwrap();

    // 다른 복구 키, 너무 낮은 앱 버전.
    let other = RecoveryPhrase::from_entropy_for_tests([7; 32]);
    let reset_with = |rk: &RecoveryPhrase, app| {
        Unlocked::reset_password_with_recovery(
            &file,
            rk,
            &password(NEW_PW),
            KdfParams::INSECURE_TEST_COST,
            app,
        )
        .err()
    };
    assert_eq!(reset_with(&other, V1_0_0), Some(CoreError::UnlockFailed));
    let meta = fixture_meta();
    let fixture_rk = recovery(meta["recovery_phrase"].as_str().unwrap());
    let fixture_file = VaultFile::parse(&fixture("v1.passvault")).unwrap();
    let (r, calls) = argon2_calls_during(|| {
        Unlocked::reset_password_with_recovery(
            &fixture_file,
            &fixture_rk,
            &password(NEW_PW),
            KdfParams::INSECURE_TEST_COST,
            AppVersion::new(0, 9, 0),
        )
        .err()
    });
    assert_eq!(
        (r, calls),
        (Some(CoreError::AppTooOld { required: V1_0_0 }), 0)
    );
}

// ---- 재인증(verify_password) ---------------------------------------------------------------------

/// 맞는 비밀번호만 받고 상태를 바꾸지 않습니다. 비밀번호를 바꾸면 새 비밀번호만 받습니다.
#[test]
fn verify_password_accepts_only_current_password() {
    let (mut u, _) = test_vault();
    let header = u.header.clone();
    let body = exposed(&u.body);
    let (r, calls) = argon2_calls_during(|| u.verify_password(&password(PW)));
    assert_eq!((r, calls), (Ok(()), 1));
    for wrong in [NEW_PW, "test-secret-0001 ", "TEST-SECRET-0001"] {
        assert_eq!(
            u.verify_password(&password(wrong)),
            Err(CoreError::UnlockFailed),
            "{wrong:?}"
        );
    }
    assert_eq!(u.header, header);
    assert_eq!(exposed(&u.body), body);

    u.change_password(&password(NEW_PW), KdfParams::INSECURE_TEST_COST)
        .unwrap();
    assert_eq!(u.verify_password(&password(NEW_PW)), Ok(()));
    assert_eq!(
        u.verify_password(&password(PW)),
        Err(CoreError::UnlockFailed)
    );
}

/// 헤더가 키와 맞지 않으면 Argon2 전에 거부합니다. 다른 볼트의 비밀번호 wrap(같은 비밀번호)도 받지 않습니다.
#[test]
fn verify_password_errors() {
    let (other, _) = test_vault();
    let (mut u, _) = test_vault();
    let mut tampered = u.header.clone();
    tampered.recovery_salt[0] ^= 1;
    for (header, err) in [
        (other.header.clone(), CoreError::UnknownKey),
        (tampered, CoreError::HeaderAuth),
    ] {
        u.header = header;
        let (r, calls) = argon2_calls_during(|| u.verify_password(&password(PW)));
        assert_eq!((r, calls), (Err(err), 0));
    }

    // 비밀번호 wrap만 다른 볼트의 것으로 바꾼 헤더는 지금 키의 MAC에서 걸립니다.
    let (mut u, _) = test_vault();
    let mut swapped = u.header.clone();
    swapped.wrapped_by_password = other.header.wrapped_by_password;
    u.header = swapped;
    assert_eq!(u.verify_password(&password(PW)), Err(CoreError::HeaderAuth));
}

#[test]
fn n5_change_password_and_reset_reject_cost_before_argon2() {
    let (mut u, rk) = test_vault();
    let file = reparse(&u);
    let before = u.header.clone();
    for cost in out_of_range_costs() {
        let (r, calls) = argon2_calls_during(|| u.change_password(&password(NEW_PW), cost).err());
        assert_eq!((r, calls), (Some(CoreError::KdfOutOfRange), 0), "{cost:?}");
        assert_eq!(u.header, before);
        let (r, calls) = argon2_calls_during(|| {
            Unlocked::reset_password_with_recovery(&file, &rk, &password(NEW_PW), cost, V1_0_0)
                .err()
        });
        assert_eq!((r, calls), (Some(CoreError::KdfOutOfRange), 0), "{cost:?}");
    }
}

// ---- 새 비밀번호의 미할당 글자 ------------------------------------------------------------------------

#[test]
fn new_passwords_reject_unassigned_code_points() {
    let unassigned = Some(CoreError::Malformed("master_password.unassigned"));
    for pw in ["test-\u{0378}-0001", "test-\u{E0080}"] {
        // 잠금 해제의 MasterPassword::new는 막지 않습니다(이미 있는 볼트를 열어야 함).
        let pw = password(pw);
        let (r, calls) =
            argon2_calls_during(|| VaultFile::create(&pw, KdfParams::INSECURE_TEST_COST).err());
        assert_eq!((r, calls), (unassigned, 0));
        let (mut u, rk) = test_vault();
        let file = reparse(&u);
        assert_eq!(
            u.change_password(&pw, KdfParams::INSECURE_TEST_COST).err(),
            unassigned
        );
        let (r, calls) = argon2_calls_during(|| u.rotate(&pw, KdfParams::INSECURE_TEST_COST).err());
        assert_eq!((r, calls), (unassigned, 0));
        assert_eq!(
            Unlocked::reset_password_with_recovery(
                &file,
                &rk,
                &pw,
                KdfParams::INSECURE_TEST_COST,
                V1_0_0
            )
            .err(),
            unassigned
        );
    }
    // 할당된 글자, 사용자 정의 영역(U+F8FF 등), 비문자는 받습니다.
    for pw in [
        "한글비번-ｔｅｓｔ",
        "test-\u{F8FF}",
        "test-\u{F0000}-\u{10FFFD}",
        "test-\u{FDD0}-\u{FFFE}-\u{10FFFF}",
    ] {
        VaultFile::create(&password(pw), KdfParams::INSECURE_TEST_COST).unwrap();
    }
}

/// 잠금 해제는 미할당 글자를 검사하지 않습니다: 그런 비밀번호로 만든 헤더(검사 전에 만든 볼트)도
/// 그 비밀번호로 열립니다.
#[test]
fn unlock_does_not_check_unassigned_code_points() {
    let odd = password("test-\u{0378}-0001");
    let (mut u, _) = test_vault();
    let kdf = KdfParams::fresh(KdfParams::INSECURE_TEST_COST).unwrap();
    let wrapped = u.keys.wrap_password(&odd, &kdf).unwrap();
    let h = &u.header;
    u.header = KeyHeader::new_signed(
        &u.keys,
        h.generation.next().unwrap(),
        h.prev_key_ids.clone(),
        kdf,
        h.recovery_salt,
        wrapped,
        h.wrapped_by_recovery,
    )
    .unwrap();
    reparse(&u)
        .unlock_with_password(&odd, V1_0_0, NO_BASELINE)
        .unwrap();
}

// ---- 포맷 버전과 마이그레이션 틀 ---------------------------------------------------------------

#[test]
fn every_supported_version_has_a_fixture_that_opens() {
    use crate::vault_file::format::{CURRENT_VERSION, SUPPORTED_VERSIONS};
    assert_eq!(SUPPORTED_VERSIONS.last(), Some(&CURRENT_VERSION));
    assert!(SUPPORTED_VERSIONS.windows(2).all(|w| w[0] < w[1]));
    for version in SUPPORTED_VERSIONS {
        let meta: Json = serde_json::from_slice(&fixture(&format!("v{version}.json"))).unwrap();
        let file = VaultFile::parse(&fixture(&format!("v{version}.passvault"))).unwrap();
        assert_eq!(file.format_version, version);
        let rk = recovery(meta["recovery_phrase"].as_str().unwrap());
        let app: AppVersion = meta["app_version"].as_str().unwrap().parse().unwrap();
        let u = file.unlock_with_recovery(&rk, app, NO_BASELINE).unwrap();
        assert_eq!(
            exposed(&u.body),
            hex::encode(meta["body"].as_str().unwrap())
        );
        // 다시 저장하면 언제나 지금 버전입니다.
        let again = VaultFile::parse(&u.seal_file(&u.body).unwrap()).unwrap();
        assert_eq!(again.format_version, VaultFile::FORMAT_VERSION);
    }
}

#[test]
fn migrate_body_steps() {
    use crate::vault_file::format::migrate_body;
    let body = secret(br#"{"min_app_version":"1.0.0"}"#);
    assert_eq!(
        exposed(&migrate_body(1, body).unwrap()),
        hex::encode(br#"{"min_app_version":"1.0.0"}"#)
    );
    for version in [0, 2] {
        assert_eq!(
            migrate_body(version, secret(b"{}")).err(),
            Some(CoreError::UnsupportedFormat {
                found: version.into()
            })
        );
    }
}
