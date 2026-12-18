//! 환경변수 이름 규칙.

use crate::CoreError;

/// 환경변수 이름이 규칙에 맞는지 봅니다. 가져오기, 앱의 입력 화면, `.env` 내보내기가
/// 같은 규칙을 씁니다.
///
/// 규칙: `[A-Za-z_][A-Za-z0-9_]*`이고 1 ~ [`MAX_ENV_NAME`](crate::limits::MAX_ENV_NAME)바이트입니다. 대소문자를 구분합니다.
/// 규칙은 `passvault-types`의 [`passvault_types::check_env_name`] 한 곳에 있고, `crdt`의 칸 경로
/// 목록(`FieldClass::of`)도 같은 함수를 부릅니다.
///
/// - 빈 이름, 숫자로 시작하는 이름, 그 밖의 글자(`=`, 줄바꿈, NUL, 공백, 탭, `#`, `.`, `-`, ASCII
///   밖 글자)가 든 이름은 `Malformed("env_name")`입니다.
/// - [`MAX_ENV_NAME`](crate::limits::MAX_ENV_NAME)바이트를 넘으면 `LimitExceeded(Shared(FieldPathPartLen))`입니다. 길이를 글자
///   검사보다 먼저 봅니다.
///
/// # Security
///
/// 오류에는 이름의 일부를 담지 않습니다. 환경변수 이름은 볼트 본문에서 공개 칸이고
/// 비밀 칸 AAD에 들어갑니다.
pub fn validate_env_name(name: &str) -> Result<(), CoreError> {
    passvault_types::check_env_name(name).map_err(CoreError::from)
}

#[cfg(test)]
mod tests {
    use passvault_types::limits::Limit as SharedLimit;

    use super::*;
    use crate::limits::{Limit, MAX_ENV_NAME};

    // 규칙 자체(받는 이름과 거부하는 이름)는 `passvault_types::check_env_name`의 테스트가 보고, crdt와 같은
    // 결과인지는 crdt 시나리오 테스트(`env_name`)가 봅니다. 여기서는 오류를 core 오류로 바꾸는 것만 봅니다.
    #[test]
    fn maps_the_shared_rule_to_core_errors() {
        assert_eq!(validate_env_name("DATABASE_URL"), Ok(()));
        assert_eq!(validate_env_name(&"A".repeat(MAX_ENV_NAME)), Ok(()));
        assert_eq!(
            validate_env_name("1A"),
            Err(CoreError::Malformed("env_name"))
        );
    }

    #[test]
    fn length_limit_plus_one() {
        assert_eq!(
            validate_env_name(&"A".repeat(MAX_ENV_NAME + 1)),
            Err(CoreError::LimitExceeded(Limit::Shared(
                SharedLimit::FieldPathPartLen
            )))
        );
    }
}
