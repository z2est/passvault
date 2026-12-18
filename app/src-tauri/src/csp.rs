//! 화면 CSP를 isolation 패턴에 맞춥니다.
//!
//! - **`frame-src`를 isolation iframe 하나로 좁힙니다.** `tauri.conf.json`의 CSP는 `default-src 'self'`이고
//!   `frame-src`가 없어 `default-src`를 따릅니다. Tauri는 isolation 출처를 `default-src`에 더하므로(tauri
//!   2.13 `manager/mod.rs`), 이대로면 앱 자신의 출처(`'self'`)도 iframe으로 열 수 있습니다. isolation
//!   출처의 스킴(`isolation-<uuid>`)은 빌드마다 무작위라 설정 파일에 적을 수 없어, 앱을 만들기 전에
//!   `Context`의 설정에 더합니다.
//! - **isolation iframe을 숨기는 style을 허용합니다.** Tauri는 화면에 `<style>`(`IFRAME_STYLE`)을 넣어
//!   isolation iframe을 숨기는데, 그 해시를 isolation 페이지의 CSP에만 넣습니다(tauri-codegen 2.8
//!   `map_isolation`). 화면 CSP가 그 style을 막으면 iframe이 본문 아래에 보이고 세로 스크롤이 생깁니다.
//!   그 style 하나의 해시만 `style-src`에 더합니다(`'unsafe-inline'` 아님).
//!
//! # Security
//!
//! - 데스크톱 `tauri dev`는 Vite 개발 서버의 화면을 그대로 불러와 CSP 헤더가 붙지 않습니다(Tauri는
//!   모바일에서만 개발 서버를 거쳐 보냄). CSP는 `tauri build`로 만든 앱에서 확인합니다.
//! - isolation 패턴이 아니면(설정이 바뀐 경우) iframe을 모두 막고 style 해시를 더하지 않습니다.

use std::collections::HashMap;

use tauri::utils::config::{Csp, CspDirectiveSources};
use tauri::{Context, Pattern, Runtime};

use crate::window::local_origin;

/// `context`의 CSP와 개발 CSP를 isolation 패턴에 맞춥니다(모듈 문서).
pub(crate) fn fit_isolation<R: Runtime>(context: &mut Context<R>) {
    let isolation = match context.pattern() {
        Pattern::Isolation { schema, .. } => Some(isolation_source(schema)),
        _ => None,
    };
    let security = &mut context.config_mut().app.security;
    for csp in [&mut security.csp, &mut security.dev_csp] {
        if let Some(policy) = csp.take() {
            *csp = Some(fitted(policy, isolation.as_deref()));
        }
    }
}

/// Tauri가 isolation iframe을 여는 주소(tauri 2.13 `pattern::format_real_schema`: 출처 + `/`).
fn isolation_source(schema: &str) -> String {
    format!("{}/", local_origin(schema))
}

/// Tauri가 isolation iframe을 숨기려고 화면에 넣는 style(`tauri::utils::pattern::isolation::IFRAME_STYLE`)의
/// CSP 해시. Tauri를 올려 style이 바뀌면 테스트가 실패합니다.
const IFRAME_STYLE_HASH: &str = "'sha256-YEercZJImS+vUX2bz7vkQ0aA4rtBIPLuCEWz+yraQ/g='";

/// `frame-src`를 isolation 출처 하나(없으면 `'none'`)로 바꾸고, isolation이면 `style-src`에
/// `'self'`와 iframe을 숨기는 style의 해시를 둡니다. 다른 지시어는 그대로 둡니다.
fn fitted(csp: Csp, isolation: Option<&str>) -> Csp {
    let mut directives: HashMap<String, CspDirectiveSources> = csp.into();
    let frame = isolation.unwrap_or("'none'").to_owned();
    directives.insert(
        "frame-src".to_owned(),
        CspDirectiveSources::List(vec![frame]),
    );
    if isolation.is_some() {
        let style = directives.entry("style-src".to_owned()).or_default();
        for source in ["'self'", IFRAME_STYLE_HASH].map(str::to_owned) {
            if !style.contains(&source) {
                style.push(source);
            }
        }
    }
    Csp::DirectiveMap(directives)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn directives(csp: &Csp) -> Vec<String> {
        let mut parts: Vec<String> = csp.to_string().split("; ").map(str::to_owned).collect();
        parts.sort();
        parts
    }

    #[test]
    fn isolation_narrows_frames_and_allows_only_the_iframe_style() {
        let csp = Csp::Policy(
            "default-src 'self'; connect-src ipc: http://ipc.localhost; frame-src 'self' https:"
                .into(),
        );
        let source = isolation_source("isolation-1234");
        assert_eq!(
            directives(&fitted(csp, Some(&source))),
            [
                "connect-src ipc: http://ipc.localhost".to_owned(),
                "default-src 'self'".to_owned(),
                format!("frame-src {source}"),
                format!("style-src 'self' {IFRAME_STYLE_HASH}"),
            ]
        );
    }

    #[test]
    fn without_isolation_no_frames_and_no_style_hash() {
        let narrowed = fitted(Csp::Policy("default-src 'self'".into()), None);
        assert_eq!(
            directives(&narrowed),
            ["default-src 'self'", "frame-src 'none'"]
        );
    }

    #[test]
    fn style_hash_matches_tauri_iframe_style() {
        use base64::Engine as _;
        use sha2::{Digest, Sha256};
        use tauri::utils::pattern::isolation::IFRAME_STYLE;

        let digest = Sha256::digest(IFRAME_STYLE.as_bytes());
        let expected = format!(
            "'sha256-{}'",
            base64::engine::general_purpose::STANDARD.encode(digest)
        );
        assert_eq!(IFRAME_STYLE_HASH, expected);
    }

    #[test]
    fn isolation_source_matches_platform_scheme() {
        let source = isolation_source("isolation-1234");
        if cfg!(any(windows, target_os = "android")) {
            assert_eq!(source, "http://isolation-1234.localhost/");
        } else {
            assert_eq!(source, "isolation-1234://localhost/");
        }
    }
}
