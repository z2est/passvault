//! 호스트와 앱이 서로를 찾고 확인할 때 쓰는 고정 이름.
//!
//! 호스트 바이너리와 앱(3-6: 소켓·토큰 자리, 호스트 서명 요구 조건, 매니페스트)이 같은 값을 씁니다.

/// Native Messaging 호스트 이름. 매니페스트 파일 이름은 이 값에 `.json`을 붙입니다.
pub const HOST_NAME: &str = "com.passvault.host";

/// 고정한 확장 ID. 매니페스트 `allowed_origins`와 호스트의 첫 인자 확인이 씁니다.
///
/// `extension/manifest.json`의 `key`(개발용 공개 키)가 정하는 ID입니다. 확장 ID는 공개 키의 해시라
/// 고를 수 없으므로 `key`를 바꾸면(웹 스토어 키) 이 값도 바꿉니다. 둘이 어긋나면
/// `extension/src/manifest.test.ts`가 실패합니다.
pub const EXTENSION_ID: &str = "hleldcggiocfecighgjfhlonkknemich";

/// Chrome이 호스트의 첫 인자로 넘기는 호출자 출처 `chrome-extension://<ID>/`.
pub fn extension_origin() -> String {
    format!("chrome-extension://{EXTENSION_ID}/")
}

/// PassVault 팀 ID.
pub const TEAM_ID: &str = "6YQ436K769";

/// 호스트의 서명 식별자(`codesign --identifier`).
pub const HOST_IDENTIFIER: &str = "com.passvault.host";

/// 앱의 서명 식별자(`tauri.conf.json`의 `identifier`).
pub const APP_IDENTIFIER: &str = "com.passvault.passvault";

/// 앱 실행 파일 이름. 번들(`PassVault.app/Contents/MacOS/`)과 개발 빌드(`target/<프로필>/`) 모두 호스트
/// 실행 파일(`passvault-host`)과 같은 폴더에 있습니다.
pub const APP_EXECUTABLE: &str = "passvault-app";

/// 호스트 실행 파일 이름. 번들은 `Contents/MacOS/`, 개발 빌드는 `target/<프로필>/`에서 앱 실행 파일 옆입니다.
pub const HOST_EXECUTABLE: &str = "passvault-host";

/// 볼트 폴더 이름. macOS는 `~/Library/Application Support/PassVault`입니다(앱 `state.rs`의
/// `VAULT_FOLDER_NAME`과 같은 값, 3.1).
pub const VAULT_FOLDER: &str = "PassVault";

/// 볼트 폴더 안에서 소켓과 토큰을 두는 폴더.
pub const EXT_DIR: &str = "ext";
/// 소켓 파일 이름.
pub const SOCKET_FILE: &str = "host.sock";
/// 토큰 파일 이름.
pub const TOKEN_FILE: &str = "token";

/// 소켓 경로(`sockaddr_un.sun_path`)의 최대 바이트 수. NUL을 포함해 104바이트입니다.
pub const MAX_SOCKET_PATH: usize = 103;

/// Developer ID로 서명한 코드만 받는 조건. Apple이 발급한 사슬이고, 중간 인증서가 Developer ID
/// Certification Authority(OID `1.2.840.113635.100.6.2.6`), 말단 인증서가 Developer ID Application(OID
/// `1.2.840.113635.100.6.1.13`)입니다. 같은 팀의 Apple Development·Apple Distribution 인증서와 Apple 자체 서명
/// (운영체제 실행 파일)은 이 OID가 없어 받지 않습니다.
pub const DEVELOPER_ID: &str = "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists";

/// 서명 요구 조건(Code Signing Requirement Language).
///
/// - 배포판(자기 서명에 팀 ID가 있음): Developer ID 인증서([`DEVELOPER_ID`]), 팀 ID, 식별자.
/// - ad-hoc·개발 빌드: 같은 번들(개발 빌드는 같은 폴더) 안 상대 실행 파일의 cdhash 하나.
///
/// 요구 조건을 끄거나 바꾸는 설정, 환경변수, 명령줄 인자는 없습니다.
pub fn requirement(identifier: &str, cdhash: Option<&[u8]>) -> String {
    match cdhash {
        None => format!(
            "{DEVELOPER_ID} and certificate leaf[subject.OU] = \"{TEAM_ID}\" and identifier \"{identifier}\""
        ),
        Some(hash) => format!("cdhash H\"{}\"", hex::encode(hash)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requirements_match_the_document() {
        // 상수를 쓰지 않고 글을 그대로 적어 고정합니다(scripts/check-entitlements.mjs의 글은 아래 테스트가 대조).
        let developer_id = "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists";
        assert_eq!(
            requirement(APP_IDENTIFIER, None),
            format!(
                r#"{developer_id} and certificate leaf[subject.OU] = "6YQ436K769" and identifier "com.passvault.passvault""#
            )
        );
        assert_eq!(
            requirement(HOST_IDENTIFIER, None),
            format!(
                r#"{developer_id} and certificate leaf[subject.OU] = "6YQ436K769" and identifier "com.passvault.host""#
            )
        );
        // ad-hoc·개발 빌드는 그대로 cdhash 하나입니다.
        assert_eq!(
            requirement(APP_IDENTIFIER, Some(&[0xab, 0x01])),
            r#"cdhash H"ab01""#
        );
    }

    /// 배포 확인(`scripts/verify-macos-app.sh`)이 쓰는 요구 조건 글은 `scripts/check-entitlements.mjs`가 만듭니다. 그
    /// 글이 실행 중의 [`requirement`]와 같아야 배포판에서 앱과 호스트가 서로를 받습니다. 한쪽만
    /// 고치면 이 테스트가 실패합니다. `node`가 필요합니다(`scripts/check.sh`의 환경).
    #[test]
    #[allow(
        clippy::disallowed_methods,
        reason = "저장소의 scripts/check-entitlements.mjs를 node로 실행해 글을 대조합니다(외부 네트워크 없음)"
    )]
    fn release_check_builds_the_same_requirement() {
        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../scripts/check-entitlements.mjs");
        for name in ["APP_IDENTIFIER", "HOST_IDENTIFIER"] {
            let output = std::process::Command::new("node")
                .arg(&script)
                .args(["identity", "requirement", name])
                .output()
                .expect("node 실행");
            assert!(output.status.success(), "{name}: {output:?}");
            let identifier = match name {
                "APP_IDENTIFIER" => APP_IDENTIFIER,
                _ => HOST_IDENTIFIER,
            };
            assert_eq!(
                String::from_utf8(output.stdout).unwrap().trim_end(),
                requirement(identifier, None),
                "{name}"
            );
        }
    }

    #[test]
    fn extension_id_has_the_chrome_shape() {
        // Chrome 확장 ID는 a~p 32글자입니다.
        assert_eq!(EXTENSION_ID.len(), 32);
        assert!(EXTENSION_ID.bytes().all(|b| (b'a'..=b'p').contains(&b)));
        assert_eq!(
            extension_origin(),
            format!("chrome-extension://{EXTENSION_ID}/")
        );
    }
}
