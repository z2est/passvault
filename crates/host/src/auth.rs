//! 토큰 질문-응답.
//!
//! ISO/IEC 9798-4의 3단계 상호 인증을 검사 함수 HMAC-SHA256(RFC 2104), 키는 토큰([`AuthKey`])으로
//! 씁니다. 새 구성을 만들지 않고 4.2의 바이트를 그대로 계산합니다.
//!
//! | 순서 | 방향 | 메시지 |
//! |---|---|---|
//! | M1 | 앱 → 호스트 | `{ "t": "challenge", "proto": [min, max], "nonce": R_A }` |
//! | M2 | 호스트 → 앱 | `{ "t": "response", "proto": p, "nonce": R_H, "mac": MAC_H }` |
//! | M3 | 앱 → 호스트 | `{ "t": "confirm", "mac": MAC_A }` |
//!
//! ```text
//! MAC_H = HMAC-SHA256(K, "passvault/ext/v1/host-to-app" || u8(min) || u8(max) || u8(p) || R_H || R_A)
//! MAC_A = HMAC-SHA256(K, "passvault/ext/v1/app-to-host" || u8(min) || u8(max) || u8(p) || R_A || R_H)
//! ```
//!
//! 앱은 [`AppAuth`](M1 만들기 → M2 확인·M3 만들기), 호스트는 [`HostAuth`](M1 받고 M2 만들기 → M3
//! 확인)를 씁니다. 메시지는 [`crate::frame::SOCKET_AUTH`] 틀(1 KiB)에 담습니다. 어느 단계든 오류면
//! 상대에게 아무것도 보내지 않고 연결을 닫습니다.
//!
//! # Security
//!
//! - MAC은 `subtle`로 상수 시간에 비교합니다.
//! - 넌스는 연결마다 OS 난수(`getrandom`)로 새로 만들고, 상대 넌스가 자기 넌스와 같으면 거부합니다(반사).
//! - 앱이 제시한 판 범위와 고른 판이 두 MAC에 모두 들어가 하향을 잡습니다.
//! - 토큰은 [`AuthKey`]에만 담고 버릴 때 지웁니다. 호스트는 M2를 만들 때 M3에서 기대할 MAC_A를 함께
//!   계산해 두므로 토큰을 M2를 만든 직후 버릴 수 있습니다.
//! - `hmac` 0.13.0 `HmacCore`가 키 ⊕ ipad·opad를 만드는 지역 버퍼는 지우지 못합니다(core의
//!   `hmac_key32`와 같은 한계).

use hmac::{Hmac, KeyInit, Mac};
use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize, Serializer};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::frame::AUTH_MAX;

/// 토큰 길이(바이트).
pub const TOKEN_LEN: usize = 32;
/// 넌스 길이(바이트). JSON에서는 소문자 hex 64자입니다.
pub const NONCE_LEN: usize = 32;
/// MAC 길이(HMAC-SHA256, 자르지 않음).
pub const MAC_LEN: usize = 32;

/// MAC_H의 라벨. MAC_A의 라벨과 길이가 같아(28바이트) 경계가 겹치지 않습니다.
const LABEL_HOST_TO_APP: &[u8; 28] = b"passvault/ext/v1/host-to-app";
/// MAC_A의 라벨.
const LABEL_APP_TO_HOST: &[u8; 28] = b"passvault/ext/v1/app-to-host";
/// SHA-256 블록 길이(HMAC 키 블록).
const HMAC_BLOCK_LEN: usize = 64;

/// 질문-응답 실패. 어느 경우든 연결을 닫습니다.
///
/// # Security
///
/// 넌스, MAC, 토큰, 받은 바이트를 담지 않습니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AuthError {
    /// 메시지 모양이 틀림(JSON, 종류 `t`, 모르는 키, hex, 판 범위 모양, 1 KiB 초과).
    #[error("malformed auth message")]
    Malformed,
    /// 함께 쓸 수 있는 판이 없음(호스트), 고른 판이 제시한 범위 밖(앱).
    #[error("no common protocol version")]
    Version,
    /// 상대 넌스가 자기 넌스와 같음(반사).
    #[error("reflected nonce")]
    Reflection,
    /// MAC이 맞지 않음.
    #[error("mac mismatch")]
    Mac,
    /// 토큰 길이가 32바이트가 아님.
    #[error("token length")]
    TokenLength,
    /// OS 난수를 얻지 못함.
    #[error("random source failed")]
    Rng,
}

/// 토큰 `K`. 앱이 실행마다 만든 32바이트입니다.
///
/// # Security
///
/// `Debug`, `Clone`, `Serialize`를 두지 않고 버릴 때 지웁니다.
pub struct AuthKey(Zeroizing<[u8; TOKEN_LEN]>);

impl AuthKey {
    /// 토큰 바이트로 만듭니다. 32바이트가 아니면 [`AuthError::TokenLength`]입니다. 넘긴 버퍼는
    /// 호출한 쪽이 지웁니다.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AuthError> {
        if bytes.len() != TOKEN_LEN {
            return Err(AuthError::TokenLength);
        }
        let mut key = Zeroizing::new([0u8; TOKEN_LEN]);
        key.copy_from_slice(bytes);
        Ok(Self(key))
    }

    /// `label || u8(min) || u8(max) || u8(proto) || first || second`의 HMAC-SHA256.
    fn mac(
        &self,
        label: &[u8; 28],
        range: ProtoRange,
        proto: u8,
        first: &Nonce,
        second: &Nonce,
    ) -> MacValue {
        // 키를 블록 길이로 채워 실패하는 경로가 없는 `KeyInit::new`를 씁니다(RFC 2104 2장: 짧은 키는
        // 끝에 0을 채움). 채운 블록은 이 함수가 끝나면 지워집니다.
        let mut block = Zeroizing::new([0u8; HMAC_BLOCK_LEN]);
        block[..TOKEN_LEN].copy_from_slice(&*self.0);
        let block: &hmac::digest::Key<Hmac<Sha256>> = (&*block).into();
        let mut mac = <Hmac<Sha256> as KeyInit>::new(block);
        mac.update(label);
        mac.update(&[range.min, range.max, proto]);
        mac.update(&first.0);
        mac.update(&second.0);
        MacValue(mac.finalize().into_bytes().into())
    }
}

/// 넌스(32바이트). JSON에서는 소문자 hex 64자입니다.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
struct Nonce(#[serde(with = "hex32")] [u8; NONCE_LEN]);

impl Nonce {
    fn random() -> Result<Self, AuthError> {
        let mut out = [0u8; NONCE_LEN];
        getrandom::fill(&mut out).map_err(|_| AuthError::Rng)?;
        Ok(Self(out))
    }
}

/// MAC 값. JSON에서는 소문자 hex 64자입니다. 기대한 값을 담는 동안 버릴 때 지웁니다.
#[derive(Serialize, Deserialize)]
#[serde(transparent)]
struct MacValue(#[serde(with = "hex32")] [u8; MAC_LEN]);

impl MacValue {
    fn matches(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Drop for MacValue {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// 32바이트를 소문자 hex 64자로 직렬화합니다. 받을 때 대문자 hex를 거부합니다.
mod hex32 {
    use serde::Serializer;
    use serde::de::{self, Deserialize, Deserializer};

    pub(super) fn serialize<S: Serializer>(
        bytes: &[u8; 32],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<[u8; 32], D::Error> {
        let text = <&str>::deserialize(deserializer)?;
        if !crate::is_lower_hex(text) {
            return Err(de::Error::custom("hex"));
        }
        let mut out = [0u8; 32];
        hex::decode_to_slice(text, &mut out).map_err(|_| de::Error::custom("hex"))?;
        Ok(out)
    }
}

/// 앱이 받는 판의 범위 `[min, max]`(정수 1~255, `min ≤ max`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProtoRange {
    min: u8,
    max: u8,
}

impl ProtoRange {
    fn new(min: u8, max: u8) -> Result<Self, AuthError> {
        if 1 <= min && min <= max {
            Ok(Self { min, max })
        } else {
            Err(AuthError::Version)
        }
    }

    fn contains(self, proto: u8) -> bool {
        (self.min..=self.max).contains(&proto)
    }
}

/// 이 빌드가 아는 질문-응답 판의 범위(앱이 M1에 담는 `[min, max]`, 호스트가 고르는 판).
const KNOWN: ProtoRange = ProtoRange { min: 1, max: 1 };

impl Serialize for ProtoRange {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        [self.min, self.max].serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ProtoRange {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let [min, max] = <[u8; 2]>::deserialize(deserializer)?;
        Self::new(min, max).map_err(|_| de::Error::custom("proto"))
    }
}

/// M1~M3. JSON에서는 `t` 키로 나눕니다.
#[derive(Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case", deny_unknown_fields)]
enum AuthMessage {
    Challenge {
        proto: ProtoRange,
        nonce: Nonce,
    },
    Response {
        proto: u8,
        nonce: Nonce,
        mac: MacValue,
    },
    Confirm {
        mac: MacValue,
    },
}

impl AuthMessage {
    fn encode(&self) -> Result<Vec<u8>, AuthError> {
        let bytes = serde_json::to_vec(self).map_err(|_| AuthError::Malformed)?;
        if bytes.len() > AUTH_MAX {
            return Err(AuthError::Malformed);
        }
        Ok(bytes)
    }

    fn decode(payload: &[u8]) -> Result<Self, AuthError> {
        if payload.len() > AUTH_MAX {
            return Err(AuthError::Malformed);
        }
        serde_json::from_slice(payload).map_err(|_| AuthError::Malformed)
    }
}

/// 앱 쪽 질문-응답: M1을 보내고 M2를 확인해 M3를 만듭니다.
pub struct AppAuth {
    range: ProtoRange,
    nonce: Nonce,
}

/// 앱 쪽 질문-응답을 마친 결과.
pub struct AppAuthDone {
    /// 정한 판.
    pub proto: u8,
    /// 호스트에 보낼 M3. 보낸 뒤에 들어온 틀만 요청으로 받습니다.
    pub confirm: Vec<u8>,
}

impl AppAuth {
    /// 새 넌스와 이 빌드가 아는 판의 범위(1판은 `[1, 1]`)로 M1을 만듭니다. 돌려준 바이트를 호스트에
    /// 보냅니다.
    pub fn start() -> Result<(Self, Vec<u8>), AuthError> {
        Self::start_with(KNOWN, Nonce::random()?)
    }

    fn start_with(range: ProtoRange, nonce: Nonce) -> Result<(Self, Vec<u8>), AuthError> {
        let m1 = AuthMessage::Challenge {
            proto: range,
            nonce,
        }
        .encode()?;
        Ok((Self { range, nonce }, m1))
    }

    /// 호스트의 M2를 확인하고 M3를 만듭니다. 실패하면 닫습니다.
    ///
    /// 고른 판이 제시한 범위 밖이면 [`AuthError::Version`], 호스트 넌스가 자기 넌스와 같으면
    /// [`AuthError::Reflection`], `MAC_H`가 맞지 않으면 [`AuthError::Mac`]입니다.
    pub fn finish(self, key: &AuthKey, m2: &[u8]) -> Result<AppAuthDone, AuthError> {
        let AuthMessage::Response {
            proto,
            nonce: host_nonce,
            mac,
        } = AuthMessage::decode(m2)?
        else {
            return Err(AuthError::Malformed);
        };
        if !self.range.contains(proto) {
            return Err(AuthError::Version);
        }
        if host_nonce == self.nonce {
            return Err(AuthError::Reflection);
        }
        let expected = key.mac(
            LABEL_HOST_TO_APP,
            self.range,
            proto,
            &host_nonce,
            &self.nonce,
        );
        if !expected.matches(&mac) {
            return Err(AuthError::Mac);
        }
        let mac_a = key.mac(
            LABEL_APP_TO_HOST,
            self.range,
            proto,
            &self.nonce,
            &host_nonce,
        );
        let confirm = AuthMessage::Confirm { mac: mac_a }.encode()?;
        Ok(AppAuthDone { proto, confirm })
    }
}

/// 호스트 쪽 질문-응답: M1을 받아 M2를 만들고 M3를 확인합니다.
pub struct HostAuth {
    proto: u8,
    expected_confirm: MacValue,
}

impl HostAuth {
    /// 앱의 M1에 답할 M2를 만듭니다. 돌려준 바이트를 앱에 보냅니다.
    ///
    /// 판은 제시한 범위 안에서 이 빌드가 아는 판 중 가장 높은 것을 고르고, 없으면
    /// [`AuthError::Version`]입니다. 토큰은 이 함수 뒤에 쓰지 않으므로 곧바로 버려도 됩니다.
    pub fn respond(key: &AuthKey, m1: &[u8]) -> Result<(Self, Vec<u8>), AuthError> {
        Self::respond_with(key, m1, Nonce::random()?)
    }

    fn respond_with(key: &AuthKey, m1: &[u8], nonce: Nonce) -> Result<(Self, Vec<u8>), AuthError> {
        let AuthMessage::Challenge {
            proto: range,
            nonce: app_nonce,
        } = AuthMessage::decode(m1)?
        else {
            return Err(AuthError::Malformed);
        };
        let proto = (KNOWN.min..=KNOWN.max)
            .rev()
            .find(|p| range.contains(*p))
            .ok_or(AuthError::Version)?;
        if app_nonce == nonce {
            return Err(AuthError::Reflection);
        }
        let mac = key.mac(LABEL_HOST_TO_APP, range, proto, &nonce, &app_nonce);
        let expected_confirm = key.mac(LABEL_APP_TO_HOST, range, proto, &app_nonce, &nonce);
        let m2 = AuthMessage::Response { proto, nonce, mac }.encode()?;
        Ok((
            Self {
                proto,
                expected_confirm,
            },
            m2,
        ))
    }

    /// 앱의 M3를 확인합니다. 맞으면 정한 판을 돌려주고, 그 뒤에야 확장의 요청을 앱에 보냅니다.
    pub fn confirm(self, m3: &[u8]) -> Result<u8, AuthError> {
        let AuthMessage::Confirm { mac } = AuthMessage::decode(m3)? else {
            return Err(AuthError::Malformed);
        };
        if self.expected_confirm.matches(&mac) {
            Ok(self.proto)
        } else {
            Err(AuthError::Mac)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [0x11; 32];
    const R_A: Nonce = Nonce([0xa1; 32]);
    const R_H: Nonce = Nonce([0xb2; 32]);

    /// 알려진 답: 이 구현과 따로 Python 표준 라이브러리 `hmac`(RFC 2104)으로 계산한 값입니다.
    ///
    /// ```text
    /// import hmac, hashlib
    /// K, RA, RH = bytes([0x11] * 32), bytes([0xa1] * 32), bytes([0xb2] * 32)
    /// hmac.new(K, b"passvault/ext/v1/host-to-app" + bytes([1, 1, 1]) + RH + RA, hashlib.sha256).hexdigest()
    /// hmac.new(K, b"passvault/ext/v1/app-to-host" + bytes([1, 1, 1]) + RA + RH, hashlib.sha256).hexdigest()
    /// ```
    const MAC_H_KAT: &str = "b4c6ec341521c4b244afa84205953e5a13a3660aed68413aa3a87fc021b547ac";
    const MAC_A_KAT: &str = "154cd93840f8dd94616f7fa64fd57c7ecc7eee61bdc4c5d9b02bb01fde1ec473";

    fn run(range: ProtoRange) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let key = AuthKey::from_bytes(&KEY).unwrap();
        let (app, m1) = AppAuth::start_with(range, R_A).unwrap();
        let (host, m2) = HostAuth::respond_with(&key, &m1, R_H).unwrap();
        let done = app.finish(&key, &m2).unwrap();
        assert_eq!(done.proto, 1);
        assert_eq!(host.confirm(&done.confirm).unwrap(), 1);
        (m1, m2, done.confirm)
    }

    #[test]
    fn known_answer_bytes() {
        let (m1, m2, m3) = run(ProtoRange::new(1, 1).unwrap());
        let r_a = "a1".repeat(32);
        let r_h = "b2".repeat(32);
        assert_eq!(
            String::from_utf8(m1).unwrap(),
            format!(r#"{{"t":"challenge","proto":[1,1],"nonce":"{r_a}"}}"#)
        );
        assert_eq!(
            String::from_utf8(m2).unwrap(),
            format!(r#"{{"t":"response","proto":1,"nonce":"{r_h}","mac":"{MAC_H_KAT}"}}"#)
        );
        assert_eq!(
            String::from_utf8(m3).unwrap(),
            format!(r#"{{"t":"confirm","mac":"{MAC_A_KAT}"}}"#)
        );
    }

    #[test]
    fn host_picks_highest_known_version_in_range() {
        // 앱이 더 넓은 범위(1~3)를 제시해도 호스트는 아는 판 중 가장 높은 1을 고르고, 범위가 두 MAC에
        // 들어가므로 1~1 범위의 MAC과 다릅니다(하향 감지).
        let (_, m2_wide, _) = run(ProtoRange::new(1, 3).unwrap());
        let (_, m2_narrow, _) = run(ProtoRange::new(1, 1).unwrap());
        assert_ne!(m2_wide, m2_narrow);
    }

    #[test]
    fn mac_covers_every_input() {
        let key = AuthKey::from_bytes(&KEY).unwrap();
        let range = ProtoRange::new(1, 1).unwrap();
        let base = key.mac(LABEL_HOST_TO_APP, range, 1, &R_H, &R_A).0;
        let other_key = AuthKey::from_bytes(&[0x12; 32]).unwrap();
        let variants = [
            other_key.mac(LABEL_HOST_TO_APP, range, 1, &R_H, &R_A).0,
            key.mac(LABEL_APP_TO_HOST, range, 1, &R_H, &R_A).0,
            key.mac(
                LABEL_HOST_TO_APP,
                ProtoRange::new(1, 2).unwrap(),
                1,
                &R_H,
                &R_A,
            )
            .0,
            key.mac(LABEL_HOST_TO_APP, range, 2, &R_H, &R_A).0,
            key.mac(LABEL_HOST_TO_APP, range, 1, &R_A, &R_H).0,
        ];
        for v in variants {
            assert_ne!(v, base);
        }
    }

    #[test]
    fn reflected_nonce_is_rejected() {
        let key = AuthKey::from_bytes(&KEY).unwrap();
        let (_, m1) = AppAuth::start_with(ProtoRange::new(1, 1).unwrap(), R_A).unwrap();
        assert!(matches!(
            HostAuth::respond_with(&key, &m1, R_A),
            Err(AuthError::Reflection)
        ));

        // 앱 쪽: 호스트가 앱의 넌스를 그대로 돌려줌.
        let (app, _) = AppAuth::start_with(ProtoRange::new(1, 1).unwrap(), R_A).unwrap();
        let range = ProtoRange::new(1, 1).unwrap();
        let mac = key.mac(LABEL_HOST_TO_APP, range, 1, &R_A, &R_A);
        let m2 = AuthMessage::Response {
            proto: 1,
            nonce: R_A,
            mac,
        }
        .encode()
        .unwrap();
        assert!(matches!(app.finish(&key, &m2), Err(AuthError::Reflection)));
    }
}
