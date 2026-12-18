//! 포맷 호환: 포맷 버전마다 둔 고정 테스트 파일이 이 앱의 일반 해석과 잠금 해제로 계속 열리는지.
//! `test-params` 없이 공개 API만 씁니다.
//!
//! 고정 파일과 설명(`tests/fixtures/v<버전>.json`)은 저장소 밖 독립 구현으로 만든 것입니다. 포맷
//! 버전을 올리면 옛 파일을 지우지 않고 새 버전의 파일을 더합니다.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 코드"
)]

use passvault_core::{
    AppVersion, CoreError, KdfGate, MasterPassword, RecoveryPhrase, SecretString, VaultFile,
};
use serde_json::Value as Json;

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).expect(&path)
}

fn secret_string(s: &str) -> SecretString {
    SecretString::copy_from(&mut s.to_owned())
}

#[test]
fn v1_opens_with_password_and_recovery_phrase() {
    let meta: Json = serde_json::from_slice(&fixture("v1.json")).unwrap();
    let file = VaultFile::parse(&fixture("v1.passvault")).unwrap();
    assert_eq!(file.format_version, 1);
    let app: AppVersion = meta["app_version"].as_str().unwrap().parse().unwrap();
    let body = meta["body"].as_str().unwrap().as_bytes();

    let pw = MasterPassword::new(secret_string(meta["password"].as_str().unwrap())).unwrap();
    let unlocked = file
        .unlock_with_password(&pw, app, KdfGate::Baseline(None))
        .unwrap();
    assert!(unlocked.body.expose(|b| b == body));

    let rk =
        RecoveryPhrase::parse(secret_string(meta["recovery_phrase"].as_str().unwrap())).unwrap();
    let unlocked = file
        .unlock_with_recovery(&rk, app, KdfGate::Baseline(None))
        .unwrap();
    assert!(unlocked.body.expose(|b| b == body));
}

/// 고정 파일의 KDF 비용만 `test-params`의 낮은 설정(`m_kib` 8, `t` 1, `p` 1)으로 바꿉니다. KDF 범위는
/// MAC 전에 보므로 해석 결과만 봅니다.
fn with_test_cost(bytes: &[u8]) -> Vec<u8> {
    let mut json: Json = serde_json::from_slice(bytes).unwrap();
    let kdf = &mut json["key_header"]["kdf"];
    kdf["m_kib"] = 8.into();
    kdf["t"] = 1.into();
    kdf["p"] = 1.into();
    serde_json::to_vec(&json).unwrap()
}

/// 저장된 파일 읽기(`parse_stored`)는 일반 빌드에서 `parse`와 같아 테스트 비용 파일을 거부하고,
/// `test-params` 빌드에서만 받습니다. 워크스페이스 전체 테스트는 다른 크레이트의 dev
/// 의존이 기능을 켜므로 `test-params` 쪽을 보고, 일반 빌드 쪽은 `scripts/check.sh`가 이 파일을 기능
/// 없이 따로 돌려(`cargo test -p passvault-core --test fixtures`) 봅니다.
#[test]
fn stored_parse_accepts_test_cost_only_with_test_params() {
    let original = fixture("v1.passvault");
    assert_eq!(
        VaultFile::parse_stored(&original).unwrap(),
        VaultFile::parse(&original).unwrap()
    );

    let test_cost = with_test_cost(&original);
    assert_eq!(
        VaultFile::parse(&test_cost).err(),
        Some(CoreError::KdfOutOfRange)
    );
    let stored = VaultFile::parse_stored(&test_cost);
    if cfg!(feature = "test-params") {
        assert_eq!(stored.unwrap().header.kdf.cost().m_kib, 8);
    } else {
        assert_eq!(stored.err(), Some(CoreError::KdfOutOfRange));
    }
}
