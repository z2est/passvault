//! JSON 표기 규칙: 바이트는 base64, ID는 소문자 hex. 크레이트 안에서만 씁니다.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Serializer;
use serde::de::{self, Deserializer, Visitor};
use std::fmt;

/// base64(RFC 4648 4절 표준 알파벳, 패딩 있음)로 씁니다.
pub(crate) fn b64_encode(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// `#[serde(serialize_with)]`용 base64 직렬화.
pub(crate) fn serialize_b64<T: AsRef<[u8]>, S: Serializer>(
    bytes: &T,
    s: S,
) -> Result<S::Ok, S::Error> {
    s.serialize_str(&b64_encode(bytes.as_ref()))
}

/// 패딩 누락, 공백, URL 알파벳, 남는 비트가 0이 아닌 비정규 인코딩을 거부하고 정확히 `N`바이트만 받습니다.
pub(crate) fn b64_decode_exact<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N.div_ceil(3) * 4 {
        return None;
    }
    let mut out = [0u8; N];
    match STANDARD.decode_slice(s, &mut out) {
        Ok(n) if n == N => Some(out),
        _ => None,
    }
}

/// [`b64_decode_exact`]와 같은 규칙으로, 디코딩한 길이가 `max` 이하일 때만 받습니다.
/// 디코딩하기 전에 문자열 길이로 정확한 결과 길이를 구해 상한을 확인하고 그만큼만 잡습니다.
pub(crate) fn b64_decode_max(s: &str, max: usize) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(4) {
        return None;
    }
    let padding = s.bytes().rev().take_while(|&c| c == b'=').count();
    let len = (s.len() / 4 * 3).checked_sub(padding)?;
    if len > max {
        return None;
    }
    let mut out = vec![0u8; len];
    match STANDARD.decode_slice(s, &mut out) {
        Ok(n) if n == len => Some(out),
        _ => None,
    }
}

/// 소문자 hex `N * 2`자만 받습니다. `hex` 크레이트는 대문자를 받으므로 글자를 먼저 검사합니다.
pub(crate) fn hex_decode_exact<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 || !s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

/// 문자열 하나를 받아 `parse`로 바꾸는 역직렬화. 실패하면 `expected`만 담은 오류를 냅니다.
pub(crate) fn deserialize_str<'de, D, T>(
    deserializer: D,
    expected: &'static str,
    parse: fn(&str) -> Option<T>,
) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
{
    struct StrVisitor<T> {
        expected: &'static str,
        parse: fn(&str) -> Option<T>,
    }
    impl<T> Visitor<'_> for StrVisitor<T> {
        type Value = T;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.expected)
        }
        fn visit_str<E: de::Error>(self, v: &str) -> Result<T, E> {
            // 입력 값을 오류에 담지 않습니다.
            (self.parse)(v).ok_or_else(|| E::custom(self.expected))
        }
    }
    deserializer.deserialize_str(StrVisitor { expected, parse })
}

/// 1 ~ `2^53 - 1` 정수만 받는 역직렬화. 실수, 지수 표기, 음수를 거부합니다.
pub(crate) fn deserialize_counter<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    let n = <u64 as serde::Deserialize>::deserialize(d)?;
    crate::limits::check_counter(n).map_err(|_| de::Error::custom("counter out of range"))
}
