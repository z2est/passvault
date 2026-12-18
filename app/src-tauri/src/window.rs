//! main 창 만들기.
//!
//! 창은 설정 파일이 아니라 [`build_main`]에서만 만듭니다. 이동 차단, 새 창 차단, 비영속 데이터
//! 저장소, 개발자 도구 설정을 한곳에서 걸기 위해서입니다.
//!
//! 순서는 다음과 같습니다. 보안 설정을 걸기 전에 앱 화면이 열리거나 창이 보이지 않게 합니다.
//!
//! 1. 창을 숨긴 채 앱 주소로 만듭니다. 창 빌더가 거는 설정(비영속 저장소, 자동 완성 끔, 개발자
//!    도구, 이동·새 창 차단)은 이때 걸립니다. 이동 처리기는 "문"이 열릴 때까지 첫 페이지를 포함한
//!    모든 이동을 막습니다.
//! 2. WebView가 만들어진 UI 스레드에서(`with_webview`) 빌더 밖의 설정을 겁니다(Windows
//!    `webview2::harden`). 걸지 못하면 앱을 끝냅니다.
//! 3. 같은 콜백에서 문을 열고 첫 페이지로 이동합니다. 1에서 막힌 이동이 있었어도 첫 페이지는 2가
//!    끝난 뒤에만 열립니다. 막힌 이동이 없었으면(첫 이동 결정이 문을 연 뒤에 옴) 같은 주소로 두 번
//!    이동하고 페이지는 한 번 읽힙니다.
//! 4. 앱 출처의 페이지가 다 읽히면(`PageLoadEvent::Finished`) 창을 보입니다.
//!
//! 빈 페이지(`about:blank`)로 만들고 나중에 앱 주소로 옮기면 IPC가 응답하지 않아(Tauri 2.13,
//! macOS에서 확인) 앱 주소로 만들고 문으로 막습니다.
//!
//! **잠글 때**([`replace_main`]): 지금 창을 폐기한 뒤 같은 자리와 크기로 새 창을
//! 같은 순서로 만듭니다. 새 창은 새 비영속 데이터 저장소와 새 렌더러 프로세스로 시작합니다. 옛 창을 먼저 폐기해
//! 새 창이 옛 렌더러를 이어 쓰지 않게 합니다. 새 창은 옛 창의 폐기 알림이 온 뒤에 만듭니다. macOS(tao)는 NSWindow
//! 주소를 창 번호로 써서, 먼저 만든 새 창이 옛 창의 주소를 이어받으면 늦게 온 옛 창의 폐기 알림이 새 창을
//! 지웁니다. `replace_main`은 main 스레드가 아닌 곳에서만 부릅니다(`lock.rs` "스레드 규칙"). 그래야 `destroy`와 새 창 만들기가 같은 이벤트 루프 줄에 차례로 들어가 옛 창이 먼저 폐기되고,
//! 교체를 하나씩 하는 잠금(`REPLACE_LOCK`)을 잡은 채 main 스레드를 기다려도 main 스레드가 그 잠금을 기다리지
//! 않습니다. 창이 잠깐 하나도 없는 동안 Tauri가 앱을 끝내지 않도록
//! [`replacing`]이 참이면 앱 종료 요청을 막습니다(`lib.rs`). 렌더러 프로세스가 실제로 끝나는지는 OS 도구로 수동
//! 확인합니다.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tauri::webview::{NewWindowResponse, PageLoadEvent};
use tauri::{
    LogicalPosition, LogicalSize, Manager, Runtime, Url, WebviewUrl, WebviewWindow,
    WebviewWindowBuilder,
};

use crate::process_guard::{EXIT_FAILED, terminate};

/// 첫 main 창의 이름입니다. 잠글 때 새로 만드는 창은 `main-<번호>`입니다(`capabilities/main.json`의 `windows`).
const MAIN_WINDOW: &str = "main";

/// 처음 창 크기(논리 px)입니다.
const DEFAULT_SIZE: (f64, f64) = (960.0, 640.0);

/// 잠글 때 만든 창의 번호입니다.
static NEXT_WINDOW: AtomicU64 = AtomicU64::new(1);

/// 창을 바꾸는 중입니다. 새 창의 첫 페이지가 다 읽히면 거짓이 됩니다.
static REPLACING: AtomicBool = AtomicBool::new(false);

/// 창 바꾸기가 겹치지 않게 합니다(자동 잠금과 시스템 알림이 함께 올 때).
static REPLACE_LOCK: Mutex<()> = Mutex::new(());

/// 창 교체가 옛 창의 폐기 알림을 기다리는 상한입니다([`replace_main`]). 알림은 보통 수십 밀리초 안에 옵니다.
const DESTROYED_WAIT: Duration = Duration::from_secs(2);

/// 앞으로 가져오기([`bring_to_front`])가 창 교체를 기다리는 상한입니다. 새 창은 보통 수십 밀리초 안에 첫 페이지를 다
/// 읽습니다.
const FRONT_WAIT: Duration = Duration::from_secs(5);

/// 창 교체를 기다리는 동안 다시 보는 간격입니다.
const FRONT_POLL: Duration = Duration::from_millis(50);

/// 창을 바꾸는 중이면 참입니다. 이때 창이 하나도 없어도 앱을 끝내지 않습니다(`lib.rs`의 종료 요청 처리).
pub(crate) fn replacing() -> bool {
    REPLACING.load(Ordering::Acquire)
}

/// 새 창의 자리와 보이는 방법입니다. 옛 창에서 가져옵니다.
#[derive(Debug, Clone, Copy, Default)]
struct Placement {
    position: Option<(f64, f64)>,
    size: Option<(f64, f64)>,
    /// 옛 창에 초점이 있었으면 새 창도 초점을 받습니다. 없었으면(다른 앱을 쓰는 중 자동 잠금) 가져오지 않습니다.
    focused: bool,
    /// 옛 창이 내려가 있었으면 새 창도 보인 뒤 내립니다.
    minimized: bool,
}

impl Placement {
    const FIRST: Self = Self {
        position: None,
        size: None,
        focused: true,
        minimized: false,
    };

    fn of<R: Runtime>(window: &WebviewWindow<R>) -> Self {
        let scale = window.scale_factor().unwrap_or(1.0);
        Self {
            position: window.outer_position().ok().map(|p| {
                let p: LogicalPosition<f64> = p.to_logical(scale);
                (p.x, p.y)
            }),
            size: window.inner_size().ok().map(|s| {
                let s: LogicalSize<f64> = s.to_logical(scale);
                (s.width, s.height)
            }),
            focused: window.is_focused().unwrap_or(false),
            minimized: window.is_minimized().unwrap_or(false),
        }
    }
}

/// 데스크톱 최소 창(design/tokens.json `window-min-w`·`window-min-h`, 테스트가 확인합니다).
const MIN_SIZE: (f64, f64) = (720.0, 480.0);

/// 현재 플랫폼에서 Tauri가 커스텀 스킴(`tauri`, `isolation-<uuid>`)을 내주는 출처입니다(tauri 2.13
/// `protocol::origin`). macOS·Linux·iOS는 `<스킴>://localhost`, Windows·Android는
/// `http://<스킴>.localhost`입니다. 다른 플랫폼의 형식은 실제 네트워크 요청이 되어 `*.localhost`
/// 루프백으로 풀리므로 허용하지 않습니다. Tauri 기본값(`useHttpsScheme` 꺼짐)에 맞춘 값입니다. 그
/// 설정을 켜면 여기도 고칩니다.
pub(crate) fn local_origin(scheme: &str) -> String {
    if cfg!(any(windows, target_os = "android")) {
        format!("http://{scheme}.localhost")
    } else {
        format!("{scheme}://localhost")
    }
}

/// 앱 자산의 출처([`local_origin`]의 `tauri` 스킴).
fn app_origin() -> Result<Url, tauri::Error> {
    Url::parse(&local_origin("tauri")).map_err(tauri::Error::InvalidUrl)
}

/// main 창을 숨긴 채 만들고, 보안 설정을 건 뒤 첫 페이지를 엽니다(모듈 문서의 순서).
///
/// # Errors
///
/// Tauri가 창을 만들지 못하거나, 개발 빌드인데 `devUrl`이 없으면 오류를 돌려줍니다.
pub(crate) fn build_main<R: Runtime, M: Manager<R>>(app: &M) -> Result<(), tauri::Error> {
    build(app, MAIN_WINDOW, Placement::FIRST)
}

/// 지금 main 창을 폐기하고 같은 자리에 새로 만듭니다(모듈 문서 "잠글 때"). 새 창은 숨긴 채 만들고 첫 페이지가
/// 다 읽히면 보입니다.
///
/// # Errors
///
/// 옛 창을 폐기하지 못하거나 새 창을 만들지 못하면 오류입니다. 호출한 쪽은 앱을 끝냅니다.
pub(crate) fn replace_main<R: Runtime, M: Manager<R>>(app: &M) -> Result<(), tauri::Error> {
    let _one_at_a_time = REPLACE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let old: Vec<WebviewWindow<R>> = app.webview_windows().into_values().collect();
    let placement = old.first().map(Placement::of).unwrap_or(Placement::FIRST);
    REPLACING.store(true, Ordering::Release);
    let label = format!(
        "{MAIN_WINDOW}-{}",
        NEXT_WINDOW.fetch_add(1, Ordering::Relaxed)
    );
    // 옛 창의 폐기 알림(`Destroyed`)을 받은 뒤에 새 창을 만듭니다. macOS(tao)는 NSWindow 주소를 창 번호로 쓰고
    // Tauri는 그 번호로 창을 찾습니다. 알림이 오기 전에 새 창이 옛 창의 주소를 이어받으면 늦게 온 옛 창의 폐기
    // 알림이 새 창을 지워, 창이 하나도 없고 교체 표시만 남습니다("지금 잠그기" 뒤 창이 사라짐). 상한까지 오지
    // 않으면 그대로 만듭니다.
    let (destroyed, wait) = std::sync::mpsc::channel();
    for window in &old {
        let destroyed = destroyed.clone();
        window.on_window_event(move |event| {
            if matches!(event, tauri::WindowEvent::Destroyed) {
                let _ = destroyed.send(());
            }
        });
    }
    drop(destroyed);
    let result = old
        .iter()
        .try_for_each(WebviewWindow::destroy)
        .and_then(|()| {
            let deadline = Instant::now() + DESTROYED_WAIT;
            for _ in &old {
                let left = deadline.saturating_duration_since(Instant::now());
                if wait.recv_timeout(left).is_err() {
                    break;
                }
            }
            build(app, &label, placement)
        });
    if result.is_err() {
        REPLACING.store(false, Ordering::Release);
    }
    result
}

fn build<R: Runtime, M: Manager<R>>(
    app: &M,
    label: &str,
    placement: Placement,
) -> Result<(), tauri::Error> {
    let dev_url = app.config().build.dev_url.as_ref();
    let start = start_url(dev_url)?;
    let allowed = AppOrigins::new(dev_url);
    let show_on = allowed.clone();
    // 보안 설정을 모두 걸 때까지 닫혀 있는 문. 닫힌 동안에는 첫 페이지를 포함한 모든 이동을 막습니다.
    let gate = Arc::new(AtomicBool::new(false));
    let gate_for_navigation = Arc::clone(&gate);

    let (width, height) = placement.size.unwrap_or(DEFAULT_SIZE);
    let mut builder = WebviewWindowBuilder::new(app, label, WebviewUrl::default())
        .title("PassVault")
        .inner_size(width, height)
        .min_inner_size(MIN_SIZE.0, MIN_SIZE.1)
        .focused(placement.focused)
        .visible(false)
        // macOS: WKWebsiteDataStore.nonPersistentDataStore, Windows: InPrivate.
        .incognito(true)
        .devtools(cfg!(debug_assertions))
        .general_autofill_enabled(false)
        .on_navigation(move |url| {
            gate_for_navigation.load(Ordering::Acquire) && allowed.contains(url)
        })
        .on_new_window(|_, _| NewWindowResponse::Deny)
        .on_page_load(move |window, payload| {
            if payload.event() != PageLoadEvent::Finished || !show_on.contains(payload.url()) {
                return;
            }
            if window.show().is_err() {
                // 보이지 않는 창으로 남지 않게 끝냅니다.
                terminate(EXIT_FAILED);
            }
            if placement.minimized {
                let _ = window.minimize();
            } else if placement.focused {
                // 초점이 있던 창을 폐기하면 macOS가 다른 앱을 앞으로 올릴 수 있습니다("지금 잠그기"). 새 창이 초점을
                // 받고 앱도 앞에 둡니다.
                let _ = window.set_focus();
            }
            REPLACING.store(false, Ordering::Release);
        });
    if let Some((x, y)) = placement.position {
        builder = builder.position(x, y);
    }
    let window = builder.build()?;
    // 잠금 해제 명령은 이 창에서 온 것만 받습니다(state.rs `Session::window`).
    app.state::<crate::state::AppState>().attach_window(label);

    let loader = window.clone();
    window.with_webview(move |_webview| {
        #[cfg(windows)]
        crate::webview2::harden(&_webview);
        gate.store(true, Ordering::Release);
        if loader.navigate(start).is_err() {
            terminate(EXIT_FAILED);
        }
    })
}

/// Dock 아이콘을 눌렀을 때(`RunEvent::Reopen`) main 창을 앞으로 가져옵니다. 이 이벤트는 main 스레드에서 오므로
/// [`bring_to_front`]를 새 스레드에서 부릅니다. 스레드를 만들지 못하면 아무것도 하지 않습니다.
#[cfg_attr(
    not(target_os = "macos"),
    expect(dead_code, reason = "Dock 아이콘 이벤트는 macOS에만 있습니다")
)]
pub(crate) fn reopen<R: Runtime>(app: &tauri::AppHandle<R>) {
    let handle = app.clone();
    let _ = std::thread::Builder::new()
        .name("passvault-reopen".into())
        .spawn(move || bring_to_front(&handle));
}

/// main 창을 앞으로 가져옵니다(Dock 아이콘, 두 번째 실행 `crate::single_instance`). 내려가 있으면 올리고 숨어 있으면
/// 보인 뒤 초점을 줍니다. main 스레드에서 부르지 않습니다(Tauri가 main 스레드의 답을 기다림). 실패해도 아무것도 하지
/// 않습니다.
///
/// 잠금으로 창을 바꾸는 중이면 [`FRONT_WAIT`]까지 기다립니다. 새 창은 첫 페이지를 읽은 뒤 스스로 보이므로, 그때도
/// 바꾸는 중이면 건드리지 않습니다. 창이 하나도 없으면(교체 중 새 창이 지워진 v0.1.0의 상태) 잠그고 새 창을 만듭니다
/// (`crate::lock::lock_now`). 새 창은 잠금 화면부터 시작합니다.
pub(crate) fn bring_to_front<R: Runtime, M: Manager<R>>(app: &M) {
    let deadline = Instant::now() + FRONT_WAIT;
    while replacing() && Instant::now() < deadline {
        std::thread::sleep(FRONT_POLL);
    }
    let windows = app.webview_windows();
    if windows.is_empty() {
        crate::lock::lock_now(app.app_handle());
        return;
    }
    if replacing() {
        return;
    }
    for window in windows.into_values() {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// 첫 페이지 주소. `tauri dev`(Tauri의 `dev` 설정)는 Vite 개발 서버, 그 밖은 앱 자산의 출처입니다.
/// Tauri가 `WebviewUrl::App("index.html")`을 푸는 방법(tauri 2.13 `manager/webview.rs`)과 같습니다.
/// 모바일 개발 빌드의 개발 서버 대리(proxy)는 5단계에서 맞춥니다.
fn start_url(dev_url: Option<&Url>) -> Result<Url, tauri::Error> {
    match dev_url {
        Some(url) if tauri::is_dev() => Ok(url.clone()),
        _ => app_origin(),
    }
}

/// 앱 내부 주소의 출처(origin) 목록입니다. 이 밖의 주소로는 이동하지 않습니다.
#[derive(Clone)]
struct AppOrigins(Vec<Url>);

impl AppOrigins {
    /// 앱 자산의 출처와, 디버그 빌드에서만 개발 서버 주소를 허용합니다.
    fn new(dev_url: Option<&Url>) -> Self {
        let mut origins: Vec<Url> = app_origin().into_iter().collect();
        if cfg!(debug_assertions) {
            origins.extend(dev_url.cloned());
        }
        Self(origins)
    }

    /// 스킴, 호스트, 포트가 모두 같아야 합니다. `tauri://`는 표준 스킴이 아니라
    /// `Url::origin()`이 불투명 출처를 돌려주므로 세 값을 직접 비교합니다.
    fn contains(&self, url: &Url) -> bool {
        fn key(u: &Url) -> (&str, Option<&str>, Option<u16>) {
            (u.scheme(), u.host_str(), u.port_or_known_default())
        }
        let target = key(url);
        target.1.is_some() && self.0.iter().any(|allowed| key(allowed) == target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn min_size_matches_design_tokens() {
        let tokens: serde_json::Value =
            serde_json::from_str(include_str!("../../../design/tokens.json")).unwrap();
        let px = |name: &str| -> f64 {
            let token = tokens["layout"]["tokens"]
                .as_array()
                .unwrap()
                .iter()
                .find(|t| t["name"] == name)
                .unwrap();
            token["value"]
                .as_str()
                .unwrap()
                .trim_end_matches("px")
                .parse()
                .unwrap()
        };
        assert_eq!(MIN_SIZE, (px("window-min-w"), px("window-min-h")));
    }

    #[test]
    fn allows_current_platform_app_origin() {
        let origins = AppOrigins::new(None);
        let app = local_origin("tauri");
        assert!(origins.contains(&url(&format!("{app}/settings?x=1#y"))));
    }

    #[test]
    fn rejects_other_platform_app_origin() {
        let other = ["tauri://localhost", "http://tauri.localhost"]
            .into_iter()
            .find(|o| *o != local_origin("tauri"))
            .unwrap();
        assert!(!AppOrigins::new(None).contains(&url(&format!("{other}/index.html"))));
    }

    #[test]
    fn rejects_other_origins() {
        let origins = AppOrigins::new(None);
        for s in [
            "about:blank",
            "https://example.com/",
            "https://tauri.localhost/",
            "http://tauri.localhost.example.com/",
            "http://localhost:1420/",
            "file:///etc/passwd",
            "data:text/html,hi",
            "javascript:alert(1)",
        ] {
            assert!(!origins.contains(&url(s)), "{s}");
        }
    }

    #[test]
    fn dev_url_only_in_debug() {
        let dev = url("http://127.0.0.1:1420");
        let origins = AppOrigins::new(Some(&dev));
        assert_eq!(
            origins.contains(&url("http://127.0.0.1:1420/x")),
            cfg!(debug_assertions)
        );
        assert!(!origins.contains(&url("http://127.0.0.1:1421/")));
    }

    #[test]
    fn start_url_is_allowed_origin() {
        let dev = url("http://127.0.0.1:1420");
        let start = start_url(Some(&dev)).unwrap();
        assert!(AppOrigins::new(Some(&dev)).contains(&start));
        assert_eq!(start == dev, tauri::is_dev());
    }
}
