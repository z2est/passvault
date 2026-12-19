//! 배포 확인(`scripts/verify-macos-app.sh`)이 쓰는 서명 요구 조건 글과 실행 중의 [`requirement`]를 대조합니다.
//! 글은 `scripts/check-entitlements.mjs`가 만듭니다. 한쪽만 고치면 이 테스트가 실패합니다.
//!
//! `node`가 PATH에 있어야 합니다(`scripts/check.sh`의 환경). 외부 프로그램 실행 금지를 이 파일에서만
//! 풀고, `scripts/check.sh`의 해제 허용 목록에 이 파일이 있습니다. 보안 상수 파일(`src/identity.rs`)은 그 목록에
//! 넣지 않으려고 이 테스트를 통합 테스트로 둡니다.

#![allow(clippy::unwrap_used, clippy::expect_used, reason = "테스트 코드")]

use passvault_host::identity::{APP_IDENTIFIER, HOST_IDENTIFIER, requirement};

#[test]
#[allow(
    clippy::disallowed_methods,
    reason = "저장소의 scripts/check-entitlements.mjs를 node로 실행해 글을 대조합니다(외부 네트워크 없음)"
)]
fn release_check_builds_the_same_requirement() {
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/check-entitlements.mjs");
    for (name, identifier) in [
        ("APP_IDENTIFIER", APP_IDENTIFIER),
        ("HOST_IDENTIFIER", HOST_IDENTIFIER),
    ] {
        let output = std::process::Command::new("node")
            .arg(&script)
            .args(["identity", "requirement", name])
            .output()
            .expect("node 실행");
        assert!(output.status.success(), "{name}: {output:?}");
        assert_eq!(
            String::from_utf8(output.stdout).unwrap().trim_end(),
            requirement(identifier, None),
            "{name}"
        );
    }
}
