//! Windows WebView2 설정.
//!
//! Tauri가 노출하지 않는 WebView2 설정을 COM 인터페이스로 직접 겁니다.
#![allow(unsafe_code)]

use tauri::webview::PlatformWebview;
use webview2_com::Microsoft::Web::WebView2::Win32::{
    ICoreWebView2Settings4, ICoreWebView2Settings8,
};
use windows::core::Interface;

use crate::process_guard::{EXIT_FAILED, terminate};

/// 비밀번호 저장과 SmartScreen 평판 확인을 끕니다. 자동 완성은 창 빌더의
/// `general_autofill_enabled(false)`가 끄고, SmartScreen 기능은 wry 기본 실행 인자도 끕니다.
/// 걸지 못하면 그 창을 쓰지 않고 앱을 끝냅니다.
///
/// `window::build_main`이 `with_webview` 콜백(WebView2가 만들어진 UI 스레드)에서, 첫 페이지로
/// 이동하기 전에 부릅니다.
///
/// 자체 크래시 보고(`IsCustomCrashReportingEnabled`)는 환경을 만들 때만 정할 수 있는데,
/// Tauri 2.13(wry 0.58)은 이 옵션을 노출하지 않아 여기서 걸지 못합니다.
pub(crate) fn harden(webview: &PlatformWebview) {
    // SAFETY: with_webview 콜백 안이라 WebView2가 만들어진 UI 스레드이고, controller와 settings는
    // 살아 있는 COM 객체입니다. 설정 setter는 bool만 받습니다.
    let result = unsafe {
        webview
            .controller()
            .CoreWebView2()
            .and_then(|core| core.Settings())
            .and_then(|settings| {
                let s4: ICoreWebView2Settings4 = settings.cast()?;
                s4.SetIsPasswordAutosaveEnabled(false)?;
                let s8: ICoreWebView2Settings8 = settings.cast()?;
                s8.SetIsReputationCheckingRequired(false)
            })
    };
    if result.is_err() {
        // 설정을 걸지 못한 창은 쓰지 않습니다. abort는 WER을 부르므로 쓰지 않습니다(process_guard).
        terminate(EXIT_FAILED);
    }
}
