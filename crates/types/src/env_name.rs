//! 환경변수 이름 규칙.

use crate::TypesError;
use crate::limits::{Limit, MAX_FIELD_PATH_PART_LEN};

/// 환경변수 이름이 규칙에 맞는지 봅니다. 규칙이 있는 곳은 이 함수 하나입니다.
///
/// 규칙: `[A-Za-z_][A-Za-z0-9_]*`이고 1 ~ [`MAX_FIELD_PATH_PART_LEN`]바이트입니다. 대소문자를
/// 구분합니다. 이름이 칸 경로 `["env", <이름>]`의 한 부분이므로 길이 상한이 칸 경로 부분 하나의
/// 상한과 같습니다.
///
/// - [`MAX_FIELD_PATH_PART_LEN`]바이트를 넘으면 `LimitExceeded(FieldPathPartLen)`입니다. 길이를 글자
///   검사보다 먼저 봅니다.
/// - 빈 이름, 숫자로 시작하는 이름, 그 밖의 글자(`=`, 줄바꿈, NUL, 공백, 탭, `#`, `.`, `-`, ASCII 밖
///   글자)가 든 이름은 `Malformed("env_name")`입니다.
/// - ASCII만 받으므로 유니코드 정규화(NFC·NFKC)는 할 것이 없습니다. 받는 이름은 어느 정규화로도
///   바뀌지 않습니다.
///
/// 셸과 `.env` 파일이 모두 받는 이름만 허용합니다. `=`·줄바꿈·공백·`#`이 든 이름은 `.env`로 내보낼
/// 때 다른 변수 줄이나 주석을 만들 수 있고, 유니코드 이름은 같아 보이는 두 이름이 서로 다른 변수가
/// 되기 때문입니다.
///
/// 부르는 곳: `passvault-core`의 `validate_env_name`(가져오기, 앱의 입력, `.env` 내보내기)은 이
/// 오류를 `CoreError`로 그대로 옮기고(`LimitExceeded(Shared(FieldPathPartLen))`,
/// `Malformed("env_name")`), `passvault-crdt`의 칸 경로 목록(`FieldClass::of`, 쓰기와 본문 해석)은
/// 통과 여부만 봅니다.
///
/// # Security
///
/// 오류에는 이름의 일부를 담지 않습니다. 환경변수 이름은 볼트 본문에서 공개 칸이고
/// 비밀 칸 AAD에 들어갑니다.
pub fn check_env_name(name: &str) -> Result<(), TypesError> {
    if name.len() > MAX_FIELD_PATH_PART_LEN {
        return Err(TypesError::LimitExceeded(Limit::FieldPathPartLen));
    }
    let mut bytes = name.bytes();
    let valid = bytes
        .next()
        .is_some_and(|c| c == b'_' || c.is_ascii_alphabetic())
        && bytes.all(|c| c == b'_' || c.is_ascii_alphanumeric());
    if valid {
        Ok(())
    } else {
        Err(TypesError::Malformed("env_name"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_portable_names() {
        for name in ["A", "_", "_A1", "DATABASE_URL", "path", "a_b_C_9"] {
            assert_eq!(check_env_name(name), Ok(()), "{name}");
        }
        assert_eq!(check_env_name(&"A".repeat(MAX_FIELD_PATH_PART_LEN)), Ok(()));
    }

    #[test]
    fn rejects_other_names() {
        for name in [
            "", "1A", "A-B", "A.B", "A B", "A=B", "A\nB", "A\0B", "A\tB", "A#", " A", "A ", "변수",
            "É", "A\u{301}", "Ａ",
        ] {
            assert_eq!(
                check_env_name(name),
                Err(TypesError::Malformed("env_name")),
                "{name:?}"
            );
        }
    }

    #[test]
    fn length_is_checked_before_characters() {
        let long = "A".repeat(MAX_FIELD_PATH_PART_LEN + 1);
        let bad_and_long = format!("1{long}");
        for name in [long.as_str(), bad_and_long.as_str()] {
            assert_eq!(
                check_env_name(name),
                Err(TypesError::LimitExceeded(Limit::FieldPathPartLen))
            );
        }
    }
}
