//! 볼트 파일과 `device.json`의 JSON 표기 도우미. 크레이트 안에서만 씁니다.
//!
//! 바이트는 base64(RFC 4648 4절 표준 알파벳, 패딩 있음)이고, 패딩 누락, 공백, URL 알파벳, 남는
//! 비트가 0이 아닌 값(비정규 인코딩)을 거부합니다. `types`의 같은 도우미는 그 크레이트 안에서만
//! 공개되어 있어 같은 규칙으로 따로 둡니다.

use std::borrow::Cow;
use std::fmt;
use std::marker::PhantomData;

use base64::Engine as _;
use base64::display::Base64Display;
use base64::engine::general_purpose::STANDARD;
use serde::de::value::MapAccessDeserializer;
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serializer};

/// base64로 씁니다(테스트에서 JSON을 만들 때).
#[cfg(test)]
pub(crate) fn b64_encode(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// `#[serde(serialize_with)]`용 base64 직렬화. 큰 본문 암호문을 임시 `String`에 만들지 않고 출력에
/// 바로 씁니다.
pub(crate) fn serialize_b64<T: AsRef<[u8]>, S: Serializer>(
    bytes: &T,
    s: S,
) -> Result<S::Ok, S::Error> {
    s.collect_str(&Base64Display::new(bytes.as_ref(), &STANDARD))
}

/// base64로 쓴 길이(패딩 포함).
pub(crate) const fn b64_len(n: usize) -> usize {
    n.div_ceil(3) * 4
}

/// 정확히 `N`바이트인 정규 base64만 받습니다.
pub(crate) fn b64_decode_exact<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != b64_len(N) {
        return None;
    }
    let mut out = [0u8; N];
    match STANDARD.decode_slice(s, &mut out) {
        Ok(n) if n == N => Some(out),
        _ => None,
    }
}

/// 디코딩한 길이가 `max` 이하인 정규 base64만 받습니다. 디코딩하기 전에 문자열 길이로 결과 길이를
/// 구해 상한을 확인하고 정확히 그만큼만 잡습니다.
pub(crate) fn b64_decode_max(s: &str, max: usize) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(4) {
        return None;
    }
    let padding = s.bytes().rev().take_while(|&c| c == b'=').count();
    let len = (s.len() / 4 * 3).checked_sub(padding)?;
    if len > max {
        return None;
    }
    let mut out = Vec::new();
    out.try_reserve_exact(len).ok()?;
    out.resize(len, 0);
    match STANDARD.decode_slice(s, &mut out) {
        Ok(n) if n == len => Some(out),
        _ => None,
    }
}

/// 이스케이프가 없으면 입력을 빌리는 문자열(큰 base64 값을 복사하지 않음).
#[derive(Deserialize)]
#[serde(transparent)]
pub(crate) struct Text<'a>(#[serde(borrow)] pub(crate) Cow<'a, str>);

/// 정확히 `N`바이트인 base64 문자열을 읽습니다. 오류 문구에 입력을 담지 않습니다.
pub(crate) fn deserialize_b64_exact<'de, D: Deserializer<'de>, const N: usize>(
    d: D,
) -> Result<[u8; N], D::Error> {
    let text = Text::deserialize(d)?;
    b64_decode_exact(&text.0).ok_or_else(|| serde::de::Error::custom("base64"))
}

/// JSON 객체만 받아 `T`로 읽습니다.
///
/// `serde` derive 구조체는 객체 자리에 필드 순서의 배열도 받습니다(`visit_seq`).
/// `deny_unknown_fields`도 이것을 막지 않아, 같은 내용의 다른 바이트 표현을 받으면 다른 구현과
/// 해석이 갈립니다. 이 래퍼는 `deserialize_map`으로 객체만 받고 `T`에는 그 맵을 그대로 넘깁니다.
/// 이스케이프가 없는 문자열은 계속 입력을 빌립니다.
pub(crate) struct ObjectOnly<T>(pub(crate) T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for ObjectOnly<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for V<T> {
            type Value = T;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("object")
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map))
            }
        }
        d.deserialize_map(V(PhantomData)).map(Self)
    }
}
