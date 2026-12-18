//! `device.json` 보안 설정: V16(설정 HMAC과 다이제스트), 변조, 되돌리기, 같은 카운터의 다른 설정,
//! 다른 볼트, 중간 종료 회복, `device.json` 상한, 맵의 중복 키.
//!
//! V16 기대값은 저장소 밖 독립 구현(파이썬 `hashlib`·`hmac`, `canon`을 옮긴 인코더)으로 만든 것입니다.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 코드"
)]

use passvault_types::limits::{Limit as SharedLimit, MAX_SAFE_INTEGER};
use passvault_types::{Epoch, InstallId, KeyId, KeyRef, VaultId};
use serde_json::Value as Json;

use crate::kat::{hex_of, vector};
use crate::kat_vault::{fixture_unlocked, keys1, run, secret};
use crate::limits::{Limit, MAX_DEVICE_FILE};
use crate::{
    CoreError, SettingValue, Settings, SettingsRecord, SettingsReject, SignedSettings, Unlocked,
    VaultKeys,
};

const IID: InstallId = InstallId::from_bytes(run::<16>(0xc0));
const IID2: InstallId = InstallId::from_bytes(run::<16>(0xd0));
const KID2: KeyId = KeyId::from_bytes(run::<16>(0x80));

fn v16_settings() -> Settings {
    let mut s = Settings::new();
    s.insert("auto_lock_secs", SettingValue::Uint(600)).unwrap();
    s.insert("clipboard_clear_secs", SettingValue::Uint(30))
        .unwrap();
    s.insert("extension_enabled", SettingValue::Bool(true))
        .unwrap();
    s
}

/// 가장 안전한 기본값의 예.
fn defaults() -> Settings {
    let mut s = Settings::new();
    s.insert("auto_lock_secs", SettingValue::Uint(60)).unwrap();
    s.insert("extension_enabled", SettingValue::Bool(false))
        .unwrap();
    s
}

fn keys2() -> VaultKeys {
    let vk2: [u8; 32] = std::array::from_fn(|i| 0x20 + i as u8);
    VaultKeys::insecure_from_parts(
        *keys1().vault_id(),
        KeyRef {
            epoch: Epoch::new(2).unwrap(),
            key_id: KID2,
        },
        vk2,
    )
    .unwrap()
}

/// (2, `KID2`) 키 세대로 잠금 해제한 상태. 본문 `legacy_keys`에 (1, `KID1`)의 옛 키가 있습니다.
fn unlocked_with_legacy() -> Unlocked {
    let k1 = keys1();
    let k2 = keys2();
    let legacy = k2.seal_legacy(&k1).unwrap();
    let body = format!(
        r#"{{"min_app_version":"1.0.0","legacy_keys":{{"{}":{{"epoch":1,"nonce":"{}","ct":"{}","rotation_clock":{{}}}}}}}}"#,
        legacy.key.key_id,
        crate::json::b64_encode(&legacy.sealed.nonce),
        crate::json::b64_encode(&legacy.sealed.ct),
    );
    Unlocked {
        keys: k2,
        header: fixture_unlocked().header,
        body: secret(body.as_bytes()),
    }
}

fn rejected(r: SettingsReject) -> Option<CoreError> {
    Some(CoreError::SettingsRejected(r))
}

fn edited(s: &SignedSettings, f: impl FnOnce(&mut Json)) -> SignedSettings {
    let mut json: Json = serde_json::from_slice(&s.to_json().unwrap()).unwrap();
    f(&mut json);
    SignedSettings::parse(&serde_json::to_vec(&json).unwrap()).unwrap()
}

#[test]
fn v16_settings_mac_and_digest() {
    let v = vector("v16-settings.json");
    let k = keys1();
    let signed = k.sign_settings(&IID, 3, &v16_settings()).unwrap();
    let json = signed.to_json().unwrap();
    assert_eq!(String::from_utf8(json.clone()).unwrap(), v["device_json"]);
    let mac: Json = serde_json::from_slice(&json).unwrap();
    assert_eq!(
        hex::encode(
            crate::json::b64_decode_max(mac["settings_mac"].as_str().unwrap(), 32).unwrap()
        ),
        v["settings_mac"].as_str().unwrap()
    );
    let record = signed.record();
    assert_eq!(record.counter, 3);
    assert_eq!(record.digest.to_vec(), hex_of(&v["settings_digest"]));

    let parsed = SignedSettings::parse(&json).unwrap();
    assert_eq!(parsed, signed);
    assert_eq!(parsed.install_id(), &IID);
    assert_eq!(parsed.counter(), 3);
    assert_eq!(
        k.verify_settings(&IID, &parsed, None).unwrap(),
        v16_settings()
    );
    assert_eq!(
        k.verify_settings(&IID, &parsed, Some(&record)).unwrap(),
        v16_settings()
    );
}

#[test]
fn n12_rejections() {
    let k = keys1();
    let file = k.sign_settings(&IID, 3, &v16_settings()).unwrap();

    // 설정 값 하나, 카운터, 설치 ID를 바꾼 파일(MAC 그대로).
    let changed = edited(&file, |j| j["settings"]["auto_lock_secs"] = 6000.into());
    assert_eq!(
        k.verify_settings(&IID, &changed, None).err(),
        rejected(SettingsReject::Authentication)
    );
    let bumped = edited(&file, |j| j["settings_counter"] = 9.into());
    assert_eq!(
        k.verify_settings(&IID, &bumped, None).err(),
        rejected(SettingsReject::Authentication)
    );
    assert_eq!(
        k.verify_settings(&IID2, &file, None).err(),
        rejected(SettingsReject::Authentication)
    );

    // 기록보다 낮은 카운터의 옛 파일(되돌리기).
    let newer = k.sign_settings(&IID, 4, &defaults()).unwrap();
    assert_eq!(
        k.verify_settings(&IID, &file, Some(&newer.record())).err(),
        rejected(SettingsReject::Rollback)
    );

    // 같은 카운터에 다른 설정(변조 또는 설치 ID 복제).
    let other = k.sign_settings(&IID, 3, &defaults()).unwrap();
    assert_eq!(
        k.verify_settings(&IID, &file, Some(&other.record())).err(),
        rejected(SettingsReject::Conflict)
    );

    // 파일 카운터가 기록보다 높으면(본문이 옛 사본) 받아들입니다.
    let older = k.sign_settings(&IID, 2, &defaults()).unwrap();
    k.verify_settings(&IID, &file, Some(&older.record()))
        .unwrap();

    // 다른 볼트.
    let other_vault =
        VaultKeys::insecure_from_parts(VaultId::from_bytes([7; 16]), k.key_ref(), [9; 32]).unwrap();
    let foreign = other_vault.sign_settings(&IID, 3, &v16_settings()).unwrap();
    assert_eq!(
        k.verify_settings(&IID, &foreign, None).err(),
        rejected(SettingsReject::VaultMismatch)
    );

    // 다른 키 세대(옛 키 없음).
    assert_eq!(
        keys2().verify_settings(&IID, &file, None).err(),
        rejected(SettingsReject::KeyGeneration)
    );
}

#[test]
fn n12_interrupted_change_recovers() {
    let k = keys1();
    // 바꾸던 중 꺼짐: 본문 기록은 카운터 4로 저장됐고 device.json은 3으로 남음.
    let file = k.sign_settings(&IID, 3, &v16_settings()).unwrap();
    let rec = k.sign_settings(&IID, 4, &v16_settings()).unwrap().record();
    assert_eq!(
        k.verify_settings(&IID, &file, Some(&rec)).err(),
        rejected(SettingsReject::Rollback)
    );
    // 회복: 기본값을 max(4, 3) + 1 = 5로 서명하고 본문 기록도 5가 됩니다.
    let counter = SignedSettings::recovery_counter(Some(&file), Some(&rec)).unwrap();
    assert_eq!(counter, 5);
    let reset = k.sign_settings(&IID, counter, &defaults()).unwrap();
    let rec = reset.record();
    let written = SignedSettings::parse(&reset.to_json().unwrap()).unwrap();
    // 다음 잠금 해제는 거부 없이 기본값을 씁니다.
    assert_eq!(
        k.verify_settings(&IID, &written, Some(&rec)).unwrap(),
        defaults()
    );
    // device.json을 읽지 못했을 때와 기록이 없을 때.
    assert_eq!(SignedSettings::recovery_counter(None, Some(&rec)), Ok(6));
    assert_eq!(SignedSettings::recovery_counter(None, None), Ok(1));
    let at_max = SettingsRecord {
        counter: MAX_SAFE_INTEGER,
        digest: [0; 32],
    };
    assert_eq!(
        SignedSettings::recovery_counter(None, Some(&at_max)),
        Err(CoreError::LimitExceeded(Limit::Shared(
            SharedLimit::SafeInteger
        )))
    );
}

#[test]
fn old_generation_settings_use_legacy_keys() {
    let file = keys1().sign_settings(&IID, 3, &v16_settings()).unwrap();
    let with_legacy = unlocked_with_legacy();
    let header = with_legacy.header.clone();
    assert_eq!(
        with_legacy
            .verify_settings(&IID, &file, Some(&file.record()))
            .unwrap(),
        v16_settings()
    );
    let without = Unlocked {
        keys: keys2(),
        header,
        body: secret(br#"{"min_app_version":"1.0.0"}"#),
    };
    assert_eq!(
        without
            .verify_settings(&IID, &file, Some(&file.record()))
            .err(),
        rejected(SettingsReject::KeyGeneration)
    );
    // 지금 키 세대 파일은 그대로 확인합니다.
    let current = without
        .keys
        .sign_settings(&IID, 4, &v16_settings())
        .unwrap();
    without.verify_settings(&IID, &current, None).unwrap();
}

/// 옛 키 세대 파일은 카운터와 다이제스트가 모두 본문 기록과 같을 때만 받습니다.
/// 이 기기가 쓴 옛 키 세대 파일은 본문 기록을 먼저 저장한 뒤 썼으므로 기록이 있고 기록보다
/// 높을 수 없습니다. 기록이 없거나 높으면 물러난 키로 새로 서명한 파일입니다.
#[test]
fn old_generation_settings_must_match_the_record() {
    let k1 = keys1();
    let u = unlocked_with_legacy();
    let file = k1.sign_settings(&IID, 3, &v16_settings()).unwrap();
    let record = |counter, s: &Settings| k1.sign_settings(&IID, counter, s).unwrap().record();

    // 기록과 같으면 받습니다(교체 전에 쓴 정상 파일).
    assert_eq!(
        u.verify_settings(&IID, &file, Some(&file.record()))
            .unwrap(),
        v16_settings()
    );
    // 기록보다 높은 카운터: 지금 키 세대라면 받지만 옛 키 세대는 거부합니다.
    assert_eq!(
        u.verify_settings(&IID, &file, Some(&record(2, &defaults())))
            .err(),
        rejected(SettingsReject::KeyGeneration)
    );
    let current = u.keys.sign_settings(&IID, 3, &v16_settings()).unwrap();
    u.verify_settings(&IID, &current, Some(&record(2, &defaults())))
        .unwrap();
    // 낮은 카운터와 같은 카운터의 다른 설정은 지금 키 세대와 같은 거부입니다.
    assert_eq!(
        u.verify_settings(&IID, &file, Some(&record(4, &v16_settings())))
            .err(),
        rejected(SettingsReject::Rollback)
    );
    assert_eq!(
        u.verify_settings(&IID, &file, Some(&record(3, &defaults())))
            .err(),
        rejected(SettingsReject::Conflict)
    );
    // MAC이 틀리면 기록과 비교하기 전에 Authentication입니다.
    let changed = edited(&file, |j| j["settings"]["auto_lock_secs"] = 6000.into());
    assert_eq!(
        u.verify_settings(&IID, &changed, Some(&file.record()))
            .err(),
        rejected(SettingsReject::Authentication)
    );
    // 기록이 없으면 MAC이 맞아도 거부합니다: 이 기기가 쓴 옛 키 세대 파일에는 언제나 기록이 있으므로,
    // 기록이 없는 설치의 옛 키 세대 파일은 물러난 키로 새로 서명한 파일입니다. 지금 키 세대 파일은
    // 기록이 없으면 받습니다.
    assert_eq!(
        u.verify_settings(&IID, &file, None).err(),
        rejected(SettingsReject::KeyGeneration)
    );
    u.verify_settings(&IID, &current, None).unwrap();
    assert_eq!(
        u.verify_settings(&IID, &changed, None).err(),
        rejected(SettingsReject::Authentication)
    );
}

#[test]
fn device_json_strictness() {
    let k = keys1();
    let json = String::from_utf8(
        k.sign_settings(&IID, 3, &v16_settings())
            .unwrap()
            .to_json()
            .unwrap(),
    )
    .unwrap();
    let malformed = Some(CoreError::Malformed("device"));
    let mut bad = vec![
        json.replacen(r#""epoch":1,"#, r#""epoch":1,"extra":1,"#, 1),
        json.replacen(r#""epoch":1,"#, r#""epoch":1,"epoch":1,"#, 1),
        json.replacen(
            r#""auto_lock_secs":600,"#,
            r#""auto_lock_secs":600,"auto_lock_secs":601,"#,
            1,
        ),
        json.replacen(r#""auto_lock_secs":600"#, r#""auto_lock_secs":600.0"#, 1),
        json.replacen(r#""auto_lock_secs":600"#, r#""auto_lock_secs":-1"#, 1),
        json.replacen(r#""auto_lock_secs":600"#, r#""auto_lock_secs":"600""#, 1),
        json.replacen(r#""auto_lock_secs":600"#, r#""auto_lock_secs":null"#, 1),
        json.replacen(
            r#""auto_lock_secs":600"#,
            &format!(r#""auto_lock_secs":{}"#, MAX_SAFE_INTEGER + 1),
            1,
        ),
        json.replacen(r#""settings_counter":3"#, r#""settings_counter":0"#, 1),
        json.replacen(r#""epoch":1"#, r#""epoch":0"#, 1),
        json.replacen(r#""settings":{"#, r#""settings":{"nested":{},"#, 1),
        json.replacen(r#""vault_id":"a0"#, r#""vault_id":"A0"#, 1),
    ];
    // 객체 자리에 필드 순서의 배열.
    let parsed: Json = serde_json::from_str(&json).unwrap();
    let array = Json::Array(
        [
            "install_id",
            "vault_id",
            "epoch",
            "key_id",
            "settings_counter",
            "settings",
            "settings_mac",
        ]
        .iter()
        .map(|f| parsed[*f].clone())
        .collect(),
    );
    bad.push(serde_json::to_string(&array).unwrap());
    for text in bad {
        assert_ne!(text, json);
        assert_eq!(
            SignedSettings::parse(text.as_bytes()).err(),
            malformed,
            "{text}"
        );
    }
    // 정수 경계와 0은 받습니다.
    let edge = json.replacen(
        r#""auto_lock_secs":600"#,
        &format!(r#""auto_lock_secs":{MAX_SAFE_INTEGER}"#),
        1,
    );
    SignedSettings::parse(edge.as_bytes()).unwrap();
    SignedSettings::parse(json.replacen(":600", ":0", 1).as_bytes()).unwrap();
}

#[test]
fn n6_device_json_size() {
    let mut big = vec![b' '; MAX_DEVICE_FILE + 1];
    big[0] = b'{';
    assert_eq!(
        SignedSettings::parse(&big).err(),
        Some(CoreError::TooLarge {
            limit: MAX_DEVICE_FILE as u64
        })
    );
    // 다시 읽을 수 없는 크기의 device.json은 만들지 않습니다.
    let mut s = Settings::new();
    s.insert(&"k".repeat(MAX_DEVICE_FILE), SettingValue::Bool(true))
        .unwrap();
    let signed = keys1().sign_settings(&IID, 1, &s).unwrap();
    assert_eq!(
        signed.to_json().err(),
        Some(CoreError::LimitExceeded(Limit::DeviceFile))
    );
}

#[test]
fn sign_settings_checks_ranges() {
    let k = keys1();
    let range = Some(CoreError::LimitExceeded(Limit::Shared(
        SharedLimit::SafeInteger,
    )));
    assert_eq!(k.sign_settings(&IID, 0, &defaults()).err(), range);
    assert_eq!(
        k.sign_settings(&IID, MAX_SAFE_INTEGER + 1, &defaults())
            .err(),
        range
    );
    let mut s = Settings::new();
    assert_eq!(
        s.insert("x", SettingValue::Uint(MAX_SAFE_INTEGER + 1))
            .err(),
        range
    );
    s.insert("x", SettingValue::Uint(MAX_SAFE_INTEGER)).unwrap();
    assert_eq!(s.get("x"), Some(SettingValue::Uint(MAX_SAFE_INTEGER)));
    assert_eq!(s.iter().count(), 1);
}
