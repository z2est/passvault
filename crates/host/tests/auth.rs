//! 토큰 질문-응답의 공개 API 테스트. 알려진 답 테스트는 `src/auth.rs`에 있습니다.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 코드"
)]

use passvault_host::auth::{AppAuth, AuthError, AuthKey, HostAuth, TOKEN_LEN};

const TOKEN: [u8; TOKEN_LEN] = [0x5a; TOKEN_LEN];

fn key() -> AuthKey {
    AuthKey::from_bytes(&TOKEN).unwrap()
}

#[test]
fn handshake_succeeds_with_the_same_token() {
    let (app, m1) = AppAuth::start().unwrap();
    let (host, m2) = HostAuth::respond(&key(), &m1).unwrap();
    let done = app.finish(&key(), &m2).unwrap();
    assert_eq!(done.proto, 1);
    assert_eq!(host.confirm(&done.confirm).unwrap(), 1);
}

#[test]
fn nonces_are_fresh_per_connection() {
    let (_, first) = AppAuth::start().unwrap();
    let (_, second) = AppAuth::start().unwrap();
    assert_ne!(first, second);
}

#[test]
fn wrong_token_fails_on_both_sides() {
    let other = AuthKey::from_bytes(&[0x5b; TOKEN_LEN]).unwrap();
    // 호스트의 토큰이 다름: 앱이 MAC_H에서 잡음.
    let (app, m1) = AppAuth::start().unwrap();
    let (_, m2) = HostAuth::respond(&other, &m1).unwrap();
    assert_eq!(app.finish(&key(), &m2).err(), Some(AuthError::Mac));
    // 앱의 토큰이 다름: 앱이 먼저 MAC_H에서 잡으므로 M3가 나오지 않음.
    let (app, m1) = AppAuth::start().unwrap();
    let (_, m2) = HostAuth::respond(&key(), &m1).unwrap();
    assert_eq!(app.finish(&other, &m2).err(), Some(AuthError::Mac));
}

fn flip_mac_char(message: &[u8]) -> Vec<u8> {
    let text = std::str::from_utf8(message).unwrap();
    let at = text.find(r#""mac":""#).unwrap() + r#""mac":""#.len();
    let mut bytes = message.to_vec();
    bytes[at] = if bytes[at] == b'0' { b'1' } else { b'0' };
    bytes
}

#[test]
fn tampered_macs_are_rejected() {
    let (app, m1) = AppAuth::start().unwrap();
    let (_, m2) = HostAuth::respond(&key(), &m1).unwrap();
    assert_eq!(
        app.finish(&key(), &flip_mac_char(&m2)).err(),
        Some(AuthError::Mac)
    );

    let (app, m1) = AppAuth::start().unwrap();
    let (host, m2) = HostAuth::respond(&key(), &m1).unwrap();
    let done = app.finish(&key(), &m2).unwrap();
    assert_eq!(
        host.confirm(&flip_mac_char(&done.confirm)),
        Err(AuthError::Mac)
    );
}

#[test]
fn messages_from_another_connection_are_rejected() {
    // 연결 1을 엿봄
    let (app1, m1_old) = AppAuth::start().unwrap();
    let (_, m2_old) = HostAuth::respond(&key(), &m1_old).unwrap();
    let m3_old = app1.finish(&key(), &m2_old).unwrap().confirm;

    // 연결 2의 앱에 옛 M2를 다시 보냄
    let (app2, _) = AppAuth::start().unwrap();
    assert_eq!(app2.finish(&key(), &m2_old).err(), Some(AuthError::Mac));

    // 연결 2의 호스트에 옛 M3를 다시 보냄(가짜 앱이 옛 M1을 다시 보내도 호스트 넌스가 새로 생김)
    let (host2, _) = HostAuth::respond(&key(), &m1_old).unwrap();
    assert_eq!(host2.confirm(&m3_old), Err(AuthError::Mac));
}

#[test]
fn unknown_versions_are_rejected() {
    let nonce = "ab".repeat(32);
    // 앱이 호스트가 모르는 판만 제시함
    let m1 = format!(r#"{{"t":"challenge","proto":[2,3],"nonce":"{nonce}"}}"#);
    assert_eq!(
        HostAuth::respond(&key(), m1.as_bytes()).err(),
        Some(AuthError::Version)
    );

    // 호스트가 앱이 제시한 범위 밖의 판을 고름
    let (app, _) = AppAuth::start().unwrap();
    let m2 = format!(r#"{{"t":"response","proto":2,"nonce":"{nonce}","mac":"{nonce}"}}"#);
    assert_eq!(
        app.finish(&key(), m2.as_bytes()).err(),
        Some(AuthError::Version)
    );
}

#[test]
fn malformed_messages_are_rejected() {
    let nonce = "ab".repeat(32);
    let bad_m1 = [
        format!(r#"{{"t":"challenge","proto":[0,1],"nonce":"{nonce}"}}"#),
        format!(r#"{{"t":"challenge","proto":[1,0],"nonce":"{nonce}"}}"#),
        format!(r#"{{"t":"challenge","proto":[1],"nonce":"{nonce}"}}"#),
        format!(r#"{{"t":"challenge","proto":[1,256],"nonce":"{nonce}"}}"#),
        format!(
            r#"{{"t":"challenge","proto":[1,1],"nonce":"{}"}}"#,
            nonce.to_uppercase()
        ),
        format!(
            r#"{{"t":"challenge","proto":[1,1],"nonce":"{}"}}"#,
            &nonce[2..]
        ),
        format!(r#"{{"t":"challenge","proto":[1,1],"nonce":"{nonce}","x":0}}"#),
        format!(r#"{{"t":"challenge","proto":[1,1],"nonce":"{nonce}","nonce":"{nonce}"}}"#),
        format!(r#"{{"t":"confirm","mac":"{nonce}"}}"#),
        format!(r#"{{"t":"hello","proto":[1,1],"nonce":"{nonce}"}}"#),
        format!(r#"{{"proto":[1,1],"nonce":"{nonce}"}}"#),
        format!(
            r#"{{"t":"challenge","proto":[1,1],"nonce":"{nonce}","pad":"{}"}}"#,
            "a".repeat(1024)
        ),
        "not json".to_owned(),
    ];
    for m1 in bad_m1 {
        let err = HostAuth::respond(&key(), m1.as_bytes()).err();
        assert!(
            matches!(err, Some(AuthError::Malformed | AuthError::Version)),
            "{m1}"
        );
    }

    let (app, m1) = AppAuth::start().unwrap();
    // 앱에 M2 대신 M1을 돌려보냄
    assert_eq!(app.finish(&key(), &m1).err(), Some(AuthError::Malformed));

    let (_, m1) = AppAuth::start().unwrap();
    let (host, m2) = HostAuth::respond(&key(), &m1).unwrap();
    // 호스트에 M3 대신 M2를 돌려보냄
    assert_eq!(host.confirm(&m2), Err(AuthError::Malformed));
}

#[test]
fn token_must_be_32_bytes() {
    assert_eq!(
        AuthKey::from_bytes(&[0; 31]).err(),
        Some(AuthError::TokenLength)
    );
    assert_eq!(
        AuthKey::from_bytes(&[0; 33]).err(),
        Some(AuthError::TokenLength)
    );
    assert_eq!(AuthKey::from_bytes(&[]).err(), Some(AuthError::TokenLength));
}

#[test]
fn errors_do_not_carry_message_bytes() {
    let text = AuthError::Mac.to_string();
    assert_eq!(text, "mac mismatch");
}
