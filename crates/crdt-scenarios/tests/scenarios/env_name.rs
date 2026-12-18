//! 환경변수 이름 규칙: 규칙은 `passvault_types::check_env_name` 한 곳이고, core의
//! `validate_env_name`(가져오기, 앱 입력, `.env` 내보내기)과 crdt의 칸 경로 목록(`paths::env`,
//! `FieldClass::of`, 쓰기와 본문 해석)이 같은 이름을 받고 같은 이름을 거부하는지 봅니다.
//!
//! 오류 종류의 대응: core `LimitExceeded(Shared(FieldPathPartLen))` ↔ crdt
//! `Types(LimitExceeded(FieldPathPartLen))`(`FieldPath::new`), core `Malformed("env_name")` ↔ crdt
//! `PathNotAllowed`.

use passvault_core::limits::Limit as CoreLimit;
use passvault_core::{CoreError, FieldPath, TypesError, validate_env_name};
use passvault_crdt::{CrdtError, FieldClass, paths};
use passvault_types::limits::{Limit, MAX_FIELD_PATH_PART_LEN};
use proptest::prelude::*;

/// 두 크레이트의 판정을 같은 말로 바꿉니다: 받음, 너무 김, 규칙 위반.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Ok,
    TooLong,
    Invalid,
}

fn core_verdict(name: &str) -> Verdict {
    match validate_env_name(name) {
        Ok(()) => Verdict::Ok,
        Err(CoreError::LimitExceeded(CoreLimit::Shared(Limit::FieldPathPartLen))) => {
            Verdict::TooLong
        }
        Err(CoreError::Malformed("env_name")) => Verdict::Invalid,
        Err(e) => panic!("core: {e:?}"),
    }
}

fn crdt_verdict(name: &str) -> Verdict {
    let verdict = match paths::env(name) {
        Ok(_) => Verdict::Ok,
        Err(CrdtError::Types(TypesError::LimitExceeded(Limit::FieldPathPartLen))) => {
            Verdict::TooLong
        }
        Err(CrdtError::PathNotAllowed) => Verdict::Invalid,
        Err(e) => panic!("crdt: {e:?}"),
    };
    // 본문 해석과 쓰기가 쓰는 경로 분류도 같은 판정입니다.
    if let Ok(path) = FieldPath::new(vec!["env".to_owned(), name.to_owned()]) {
        assert_eq!(
            FieldClass::of(&path) == Some(FieldClass::Secret),
            verdict == Verdict::Ok,
            "{name:?}"
        );
    }
    verdict
}

#[test]
fn fixed_names_agree() {
    let long = "A".repeat(MAX_FIELD_PATH_PART_LEN);
    let too_long = "A".repeat(MAX_FIELD_PATH_PART_LEN + 1);
    let cases = [
        ("A", Verdict::Ok),
        ("_", Verdict::Ok),
        ("DATABASE_URL", Verdict::Ok),
        ("a_b_C_9", Verdict::Ok),
        (long.as_str(), Verdict::Ok),
        ("", Verdict::Invalid),
        ("1A", Verdict::Invalid),
        ("A-B", Verdict::Invalid),
        ("A=B", Verdict::Invalid),
        ("A\nB", Verdict::Invalid),
        ("A B", Verdict::Invalid),
        ("A#", Verdict::Invalid),
        ("변수", Verdict::Invalid),
        ("Ａ", Verdict::Invalid),
        (too_long.as_str(), Verdict::TooLong),
    ];
    for (name, expected) in cases {
        assert_eq!(core_verdict(name), expected, "{name:?}");
        assert_eq!(crdt_verdict(name), expected, "{name:?}");
    }
}

proptest! {
    #[test]
    fn random_names_agree(name in "[A-Za-z0-9_=. #\\-\n\u{e9}\u{d55c}]{0,8}|[A-Za-z_][A-Za-z0-9_]{250,260}") {
        prop_assert_eq!(core_verdict(&name), crdt_verdict(&name));
    }
}
