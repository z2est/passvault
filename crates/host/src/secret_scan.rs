//! 응답 바이트에 비밀값이 나오는지 찾는 테스트 도구.
//!
//! 앱의 응답 생성 테스트가 씁니다: 테스트 볼트(비밀값 `test-secret-0001` 등)로 `site`·`search`·`copy`의
//! 응답을 만들고([`crate::protocol::Response::encode`]), 그 바이트에 어떤 비밀 칸 값도 나오지 않는지
//! [`find_secret`]으로 봅니다.

/// `bytes`에 `secrets` 중 하나가 나오면 그 번호를 돌려줍니다.
///
/// 세 가지로 찾습니다.
/// 1. UTF-8 바이트 그대로.
/// 2. JSON 문자열로 이스케이프한 모양(`"`, `\`, 제어 문자가 든 값).
/// 3. `bytes`가 JSON이면 해석해 모든 문자열 값과 키를 풀어 본 결과(`\u` 이스케이프 등 어떤 표기든).
///
/// 빈 비밀값은 어디에나 나오는 것으로 봅니다(테스트가 빈 값을 넘기는 실수를 놓치지 않게).
pub fn find_secret(bytes: &[u8], secrets: &[&str]) -> Option<usize> {
    let parsed = serde_json::from_slice::<serde_json::Value>(bytes).ok();
    secrets.iter().position(|secret| {
        if secret.is_empty() || contains(bytes, secret.as_bytes()) {
            return true;
        }
        // 문자열 JSON은 늘 따옴표 한 쌍으로 싸여 있으므로 안쪽만 찾습니다.
        let quoted = serde_json::to_string(secret).unwrap_or_default();
        let escaped = quoted
            .get(1..quoted.len().saturating_sub(1))
            .unwrap_or_default();
        if !escaped.is_empty() && contains(bytes, escaped.as_bytes()) {
            return true;
        }
        parsed
            .as_ref()
            .is_some_and(|value| value_contains(value, secret))
    })
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn value_contains(value: &serde_json::Value, secret: &str) -> bool {
    use serde_json::Value;
    match value {
        Value::String(text) => text.contains(secret),
        Value::Array(items) => items.iter().any(|v| value_contains(v, secret)),
        Value::Object(map) => map
            .iter()
            .any(|(k, v)| k.contains(secret) || value_contains(v, secret)),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_raw_escaped_and_unicode_escaped_values() {
        let secrets = ["test-secret-0001", "pa\"ss", "비밀"];
        assert_eq!(
            find_secret(br#"{"title":"x test-secret-0001 y"}"#, &secrets),
            Some(0)
        );
        assert_eq!(find_secret(br#"{"title":"pa\"ss"}"#, &secrets), Some(1));
        // \ube44\ubc00 = "비밀"
        assert_eq!(
            find_secret(br#"{"title":"\ube44\ubc00"}"#, &secrets),
            Some(2)
        );
        assert_eq!(find_secret(br#"{"title":"public"}"#, &secrets), None);
        assert_eq!(find_secret(b"anything", &[""]), Some(0));
    }
}
