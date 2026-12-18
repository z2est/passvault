//! 크롬 확장 통로: 앱 소켓, 호스트 확인과 질문-응답, 요청 처리, 제한, 확인 대화상자, 호스트
//! 등록과 변조 감지.
//!
//! - [`start`]: 앱을 만들 때 한 번. 볼트 폴더 안 `ext/`에 토큰과 소켓을 두고 듣기 스레드 하나가 받습니다. 연결마다
//!   스레드 하나(동시 4개)가 `conn::serve`로 인증하고 `request::handle`로 답합니다. 시작할 때 호스트 등록도 봅니다.
//! - [`stop`]: 끝낼 때 소켓과 토큰 파일을 지웁니다.
//! - 화면 쪽이 쓰는 것: [`pending_confirm`], [`answer_confirm`], [`registration`], [`connection_changed`],
//!   [`open_notification_settings`], [`reveal_system_manifest`]. 이벤트 이름은 [`EVENT_CONFIRM`], [`EVENT_COPIED`].
//! - 소켓은 앱이 실행 중이면 늘 듣습니다. "브라우저 확장 연결"이 꺼져 있어도 인증을 마친 호스트에 `disabled`를 답합니다.
//!   중복 실행 방지 잠금을 쥔 처음 실행만 듣습니다.
//! - Windows 판은 아직 만들지 않았습니다. 그때까지 [`start`]는 아무것도 하지 않습니다.
//!
//! # Security
//!
//! 비밀값은 소켓으로 나가지 않습니다. 복사는 화면 복사와 같은 클립보드 경로로 앱이 넣습니다. 앱에는 아직 로그
//! 장치가 없어 인증 실패는 제한에만 쓰고 변조 감지는 등록 상태로만 알립니다(출처·검색어·항목·토큰·경로는 어디에도
//! 남기지 않음).
// Windows 통로(이름 있는 파이프)는 아직 만들지 않았습니다. 그때까지 macOS 밖에서는 요청 처리와 제한이 쓰이지 않습니다.
#![cfg_attr(
    not(target_os = "macos"),
    expect(dead_code, reason = "macOS 밖의 확장 통로는 아직 만들지 않았습니다")
)]

mod confirm;
#[cfg(unix)]
mod conn;
#[cfg(all(test, target_os = "macos"))]
mod e2e;
mod limits;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(unix)]
mod register;
mod request;
#[cfg(target_os = "macos")]
mod socket;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use passvault_host::protocol::CopyField;
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, Runtime};

pub(crate) use confirm::{ConfirmView, Pending};

use crate::clipboard::Copied;
use crate::commands::CommandError;
use crate::state::AppState;

use self::limits::Limits;

/// 확인 대화상자를 띄우라는 Rust → 화면 이벤트. 내용은 [`ConfirmView`]입니다.
pub(crate) const EVENT_CONFIRM: &str = "ext-confirm";
/// 확장 요청으로 넣었다는 Rust → 화면 이벤트(창이 앞에 있을 때의 Toast). 내용은 [`CopiedEvent`]입니다.
pub(crate) const EVENT_COPIED: &str = "ext-copied";

/// 동시 연결 상한.
const MAX_CONNECTIONS: usize = 4;

/// `accept`가 실패했을 때 다시 받기 전에 쉬는 시간.
#[cfg(target_os = "macos")]
const ACCEPT_RETRY: std::time::Duration = std::time::Duration::from_millis(100);

/// 시스템 영역 매니페스트 폴더. 앱은 이 폴더의 파일을 쓰거나 지우지 않습니다.
const SYSTEM_MANIFEST_DIR: &str = "/Library/Google/Chrome/NativeMessagingHosts";

/// 시스템 영역 매니페스트 파일.
fn system_manifest() -> std::path::PathBuf {
    std::path::Path::new(SYSTEM_MANIFEST_DIR)
        .join(format!("{}.json", passvault_host::identity::HOST_NAME))
}

/// 호스트 등록 상태(설정의 "브라우저 확장" 묶음).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Registration {
    /// 우리 매니페스트가 지금 앱의 호스트를 가리킴.
    Ok,
    /// 남의 매니페스트(사용자 영역이나 시스템 영역). "다시 등록"이 대응입니다.
    Changed,
    /// 쓰지 못했거나 개발 실행이라 쓰지 않음.
    Missing,
    /// Chrome 폴더가 없음. 설정 묶음은 등록 줄을 보이지 않습니다.
    Absent,
}

/// "다시 등록"의 결과(설정 위 Notice를 고름).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Reregistered {
    /// 다시 썼고 남의 매니페스트가 없음.
    Ok,
    /// 사용자 영역은 다시 썼지만 시스템 영역에 남의 매니페스트가 남음(앱이 지울 수 없음).
    Remains,
    /// 쓰지 못함(쓰기 오류, 번들이 아닌 개발 실행).
    Failed,
    /// Chrome 폴더가 없음.
    Absent,
}

/// [`EVENT_COPIED`]의 내용. 제목, 칸, 비울 때까지 남은 초만 담습니다(아이디, 주소, 비밀값 없음).
#[derive(Debug, Clone, Serialize)]
pub(crate) struct CopiedEvent {
    pub(crate) title: String,
    /// `username` 또는 `password`.
    pub(crate) field: CopyField,
    /// 클립보드를 비울 때까지 남은 초(Toast의 남은 시간).
    pub(crate) seconds: u64,
}

/// 확장 통로의 전역 상태. Tauri가 관리합니다(`Manager::manage`).
///
/// 잠금 순서: 세션 잠금 안에서 [`Hub::limits`]를 잡을 수 있고(확인 대기, `confirm`), 그 반대는 없습니다.
#[derive(Default)]
pub(crate) struct Hub {
    limits: Mutex<Limits>,
    next_request: AtomicU64,
    #[cfg(unix)]
    connections: Mutex<Connections>,
    #[cfg(target_os = "macos")]
    files: Mutex<Option<socket::Files>>,
}

/// 열린 연결. 연결을 끌 때 모두 닫으려고 소켓 사본을 둡니다.
#[cfg(unix)]
#[derive(Default)]
struct Connections {
    next: u64,
    open: Vec<(u64, std::os::unix::net::UnixStream)>,
}

/// `target`을 무작위 이름 임시 파일(같은 폴더, `O_EXCL`·`O_NOFOLLOW`, 권한 `mode`)에 쓰고 이름을 바꿔 바꿉니다
/// (토큰 4.1, 매니페스트 7.3). `write`가 내용을 씁니다. 실패하면 임시 파일을 지웁니다.
#[cfg(unix)]
fn write_replacing(
    target: &std::path::Path,
    mode: u32,
    write: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>,
) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    let (Some(dir), Some(name)) = (target.parent(), target.file_name()) else {
        return Err(std::io::ErrorKind::InvalidInput.into());
    };
    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix).map_err(|_| std::io::ErrorKind::Other)?;
    let suffix: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
    let temp = dir.join(format!(".{}.{suffix}.tmp", name.to_string_lossy()));
    let written = (|| {
        let mut file = std::fs::File::options()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temp)?;
        write(&mut file)?;
        file.sync_all()?;
        std::fs::rename(&temp, target)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    written
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Hub {
    fn limits(&self) -> MutexGuard<'_, Limits> {
        locked(&self.limits)
    }

    /// 확인 대기 요청 번호(앱 안의 증가 값).
    fn next_request(&self) -> u64 {
        self.next_request.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// 새 연결을 받을지. 인증 실패가 잦아 막는 동안이거나 동시 연결이 4개면 `None`이고 곧바로 닫습니다.
    #[cfg(unix)]
    fn admit(&self, stream: &std::os::unix::net::UnixStream, now: Instant) -> Option<u64> {
        if self.limits().blocked(now) {
            return None;
        }
        let mut connections = locked(&self.connections);
        if connections.open.len() >= MAX_CONNECTIONS {
            return None;
        }
        let copy = stream.try_clone().ok()?;
        connections.next += 1;
        let id = connections.next;
        connections.open.push((id, copy));
        Some(id)
    }

    #[cfg(unix)]
    fn release(&self, id: u64) {
        locked(&self.connections)
            .open
            .retain(|(open, _)| *open != id);
    }

    /// 열린 확장 연결을 모두 닫습니다("브라우저 확장 연결"을 끔). 연결 스레드는 읽기가 끝나 스스로 끝납니다.
    fn disconnect_all(&self) {
        #[cfg(unix)]
        for (_, stream) in locked(&self.connections).open.drain(..) {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    }

    /// 인증 실패 하나.
    fn note_untrusted(&self, now: Instant) {
        self.limits().note_auth_failure(now);
    }
}

/// 확장 복사를 어떻게 알릴지. main 창이 앞에 있으면 Toast, 뒤에 있고 OS 알림 권한이 있으면 OS 알림이고, 그 밖은
/// 알릴 수 없어 `None`입니다. 그 복사는 앱 확인으로 돌립니다. 창이 앞에 있으면 권한을 묻지 않습니다.
pub(crate) fn route(focused: bool, allowed: impl FnOnce() -> bool) -> Option<request::Channel> {
    if focused {
        return Some(request::Channel::Toast);
    }
    allowed().then_some(request::Channel::System)
}

/// OS 알림을 보낼 수 있는지(권한이 있음). 거부했거나 아직 묻지 않았거나 알림 센터를 쓸 수 없으면(macOS 밖, 번들이 아닌
/// 개발 실행) 거짓입니다. 블로킹 스레드에서 부릅니다(알림 센터의 답을 잠깐 기다림).
pub(crate) fn notifications_allowed() -> bool {
    #[cfg(target_os = "macos")]
    return macos::notifications_allowed();
    #[cfg(not(target_os = "macos"))]
    false
}

/// OS 알림의 제목.
const NOTIFICATION_TITLE: &str = "PassVault";

/// OS 알림 본문. 화면의 Toast(`toast.copiedByExtension`)와 같은 한 문장이고, 언어는 화면과 같은 규칙(OS 언어 목록에서
/// 처음 맞는 ko·en, 없으면 en)으로 고릅니다. 아이디·주소·비밀값을 넣지 않습니다. "비밀번호"·"아이디"는 받침이 없어
/// 목적격 조사가 늘 "를"입니다.
fn notification_body(languages: &[String], title: &str, field: CopyField) -> String {
    let korean = languages
        .iter()
        .find_map(
            |tag| match tag.to_ascii_lowercase().split(['-', '_']).next() {
                Some("ko") => Some(true),
                Some("en") => Some(false),
                _ => None,
            },
        )
        .unwrap_or(false);
    match (korean, field) {
        (true, CopyField::Username) => format!("확장 요청으로 {title} 아이디를 복사했습니다"),
        (true, CopyField::Password) => format!("확장 요청으로 {title} 비밀번호를 복사했습니다"),
        (false, CopyField::Username) => {
            format!("{title} username copied at the extension’s request")
        }
        (false, CopyField::Password) => {
            format!("{title} password copied at the extension’s request")
        }
    }
}

/// main 창에 이벤트를 보내고 OS 알림을 보내는 [`request::Notify`].
struct WindowNotify<R: Runtime> {
    app: AppHandle<R>,
}

impl<R: Runtime> WindowNotify<R> {
    fn main_window(&self) -> Option<tauri::WebviewWindow<R>> {
        let label = self.app.state::<AppState>().main_window()?;
        self.app.get_webview_window(&label)
    }

    fn emit<S: Serialize + Clone>(&self, event: &str, payload: S) {
        if let Some(window) = self.main_window() {
            let _ = window.emit_to(window.label(), event, payload);
        }
    }
}

impl<R: Runtime> request::Notify for WindowNotify<R> {
    fn channel(&self) -> Option<request::Channel> {
        let focused = self
            .main_window()
            .and_then(|window| window.is_focused().ok())
            .unwrap_or(false);
        route(focused, notifications_allowed)
    }

    fn copied(&self, channel: request::Channel, title: &str, field: CopyField, seconds: u64) {
        match channel {
            request::Channel::Toast => self.emit(
                EVENT_COPIED,
                CopiedEvent {
                    title: title.to_owned(),
                    field,
                    seconds,
                },
            ),
            request::Channel::System => {
                #[cfg(target_os = "macos")]
                macos::post_notification(
                    NOTIFICATION_TITLE,
                    &notification_body(&macos::preferred_languages(), title, field),
                );
            }
        }
    }

    /// 대화상자를 띄우라고 알리고 main 창을 앞으로 가져옵니다. 내려가 있으면 올리고, 숨었으면 보이고, 초점을
    /// 줍니다. macOS 14의 협조적 활성화로 앞으로 오지 못할 수 있어 Dock 아이콘도 튀게 합니다.
    fn confirm(&self, view: &ConfirmView) {
        self.emit(EVENT_CONFIRM, view.clone());
        if let Some(window) = self.main_window() {
            let _ = window.unminimize();
            let _ = window.show();
            let _ = window.set_focus();
            let _ = window.request_user_attention(Some(tauri::UserAttentionType::Informational));
        }
    }
}

/// 확장 통로를 엽니다. 앱을 만들 때 중복 실행 방지 잠금을 쥔 처음 실행만 부릅니다. 실패하면 듣지 않고(팝업은
/// `app_offline`), 앱은 그대로 씁니다.
pub(crate) fn start<R: Runtime>(app: &AppHandle<R>) {
    #[cfg(target_os = "macos")]
    listen::start(app);
    #[cfg(not(target_os = "macos"))]
    let _ = app;
}

/// 끝낼 때 소켓과 토큰 파일을 지웁니다(`RunEvent::Exit`).
pub(crate) fn stop<R: Runtime>(app: &AppHandle<R>) {
    #[cfg(target_os = "macos")]
    if let Some(files) = locked(&app.state::<Hub>().files).take() {
        files.remove();
    }
    #[cfg(not(target_os = "macos"))]
    let _ = app;
}

#[cfg(target_os = "macos")]
mod listen {
    //! 듣기 스레드와 연결 스레드.

    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    use std::time::Instant;

    use passvault_core::{CoreError, SecretBytes};
    use passvault_host::auth::AuthKey;
    use tauri::{AppHandle, Manager, Runtime};

    use super::conn::{self, End, Timeouts};
    use super::macos;
    use super::request::{self, Conn, Ctx};
    use super::{Hub, WindowNotify, locked, socket};
    use crate::state::AppState;

    pub(super) fn start<R: Runtime>(app: &AppHandle<R>) {
        let handle = app.clone();
        let _ = std::thread::Builder::new()
            .name("passvault-ext-listen".into())
            .spawn(move || listen(&handle));
        // 시작할 때마다 등록과 변조를 봅니다. 결과는 설정 화면을 열 때 다시 봅니다.
        let _ = std::thread::Builder::new()
            .name("passvault-ext-register".into())
            .spawn(super::registration);
    }

    fn listen<R: Runtime>(app: &AppHandle<R>) {
        let state = app.state::<AppState>();
        // 볼트 폴더를 만들거나 확인합니다(링크 거부, 사용자 전용 권한). `ext/`는 그 안입니다.
        if state.with_dir(|_| Ok::<_, CoreError>(())).is_err() {
            return;
        }
        let Ok(listening) = socket::open(state.root(), macos::uid()) else {
            return;
        };
        let hub = app.state::<Hub>();
        *locked(&hub.files) = Some(listening.files.clone());
        let peer = &macos::context().requirement;
        let token = Arc::new(listening.token);
        for stream in listening.listener.incoming() {
            let Ok(stream) = stream else {
                // 디스크립터 한도(EMFILE) 같은 오류가 이어질 때 곧바로 다시 돌며 CPU를 쓰지 않게 잠깐 쉽니다.
                std::thread::sleep(super::ACCEPT_RETRY);
                continue;
            };
            let Some(id) = hub.admit(&stream, Instant::now()) else {
                continue;
            };
            let (app, token) = (app.clone(), Arc::clone(&token));
            let spawned = std::thread::Builder::new()
                .name("passvault-ext-conn".into())
                .spawn(move || {
                    serve(&app, stream, peer, &token);
                    app.state::<Hub>().release(id);
                });
            if spawned.is_err() {
                hub.release(id);
            }
        }
    }

    fn serve<R: Runtime>(
        app: &AppHandle<R>,
        mut stream: UnixStream,
        peer: &macos::HostRequirement,
        token: &SecretBytes,
    ) {
        let Ok(key) = token.expose(AuthKey::from_bytes) else {
            return;
        };
        let state = app.state::<AppState>();
        let hub = app.state::<Hub>();
        let notify = WindowNotify { app: app.clone() };
        let ctx = Ctx {
            state: &state,
            hub: &hub,
            notify: &notify,
        };
        let mut conn = Conn::default();
        let end = conn::serve(&mut stream, peer, key, Timeouts::DEFAULT, |req| {
            request::handle(&ctx, &mut conn, req)
        });
        if let End::Untrusted(_) = end {
            hub.note_untrusted(Instant::now());
        }
    }
}

/// 지금 열려 있는 확인 대기 요청. 화면이 이벤트를 놓쳤거나 창을 새로 만든 뒤 물을 때 씁니다.
pub(crate) fn pending_confirm<R: Runtime>(app: &AppHandle<R>) -> Option<ConfirmView> {
    confirm::current(
        &app.state::<AppState>(),
        &app.state::<Hub>(),
        Instant::now(),
    )
}

/// 확인 대화상자의 답. `copy`가 참이면 넣고 남은 초, 취소면 `None`입니다. 오류는 `confirm::answer`와 같습니다.
pub(crate) fn answer_confirm<R: Runtime>(
    app: &AppHandle<R>,
    window: &str,
    request: u64,
    copy: bool,
) -> Result<Option<Copied>, CommandError> {
    confirm::answer(
        &app.state::<AppState>(),
        &app.state::<Hub>(),
        window,
        request,
        copy,
        Instant::now(),
    )
}

/// "브라우저 확장 연결"을 바꾼 뒤(`settings_set` 저장 성공 뒤) 부릅니다. 끄면 열린 연결을 모두 닫고 확인 대기 요청을
/// 버립니다. 켜면 알림 권한을 묻고(본인 확인을 마친 직후) 등록과 변조를 보고 그 결과를 돌려줍니다.
pub(crate) fn connection_changed<R: Runtime>(
    app: &AppHandle<R>,
    enabled: bool,
) -> Option<Registration> {
    if enabled {
        #[cfg(target_os = "macos")]
        macos::request_notification_permission();
        return Some(registration());
    }
    app.state::<Hub>().disconnect_all();
    confirm::discard(&app.state::<AppState>());
    None
}

/// 등록에 쓰는 자리(macOS). 홈 폴더나 앱 옆 호스트를 찾지 못하면 `None`입니다.
#[cfg(target_os = "macos")]
fn places() -> Option<register::Places> {
    let context = macos::context();
    let (Some(home), Some((host, bundled))) = (&context.home, &context.host) else {
        return None;
    };
    Some(register::Places {
        chrome: home.join("Library/Application Support/Google/Chrome"),
        system: system_manifest(),
        host: host.clone(),
        bundled: *bundled,
    })
}

/// 호스트 등록 상태를 봅니다. 디스크와 서명 확인을 하므로 블로킹 스레드에서 부르고, 세션 잠금을 잡지 않습니다.
pub(crate) fn registration() -> Registration {
    #[cfg(target_os = "macos")]
    return places().map_or(Registration::Missing, |places| {
        register::check(&places, &macos::context().requirement)
    });
    #[cfg(not(target_os = "macos"))]
    Registration::Absent
}

/// "다시 등록". [`registration`]과 같은 스레드 규칙입니다.
pub(crate) fn reregister() -> Reregistered {
    #[cfg(target_os = "macos")]
    return places().map_or(Reregistered::Failed, |places| {
        register::reregister(&places, &macos::context().requirement)
    });
    #[cfg(not(target_os = "macos"))]
    Reregistered::Absent
}

/// 시스템 설정의 알림 화면을 엽니다(설정 묶음의 "시스템 설정 열기"). 열지 못하면 `file_failed`입니다.
pub(crate) fn open_notification_settings() -> Result<(), CommandError> {
    #[cfg(target_os = "macos")]
    if macos::open_notification_settings() {
        return Ok(());
    }
    Err(CommandError::FileFailed)
}

/// 시스템 영역 매니페스트를 Finder에서 골라 보여 줍니다(다시 등록 뒤에도 남은 남의 매니페스트, "폴더 열기"). 경로는
/// 화면에 보내지 않습니다. 보여 주지 못하면 `file_failed`입니다.
pub(crate) fn reveal_system_manifest<R: Runtime>(app: &AppHandle<R>) -> Result<(), CommandError> {
    crate::attachment::reveal(app, &system_manifest())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ext::request::Channel;

    /// 창이 앞이면 Toast, 뒤이고 알림 권한이 있으면 OS 알림입니다. 권한을 거부했거나 아직 묻지 않았거나 알림 센터를 쓸
    /// 수 없으면(개발 실행) 알릴 수 없어 앱 확인으로 돌립니다. 창이 앞이면 권한을 묻지 않습니다.
    #[test]
    fn unnotifiable_copies_go_to_the_app() {
        assert_eq!(
            route(true, || unreachable!("창이 앞이면 권한을 묻지 않습니다")),
            Some(Channel::Toast)
        );
        assert_eq!(route(false, || true), Some(Channel::System));
        assert_eq!(route(false, || false), None);
    }

    /// 동시 연결은 넷까지이고, 놓은 자리에는 다시 받습니다. 인증 실패가 잦아 막는 동안은 받지 않습니다.
    #[cfg(unix)]
    #[test]
    fn admit_caps_connections_and_honours_the_auth_block() {
        use std::os::unix::net::UnixStream;

        let hub = Hub::default();
        let now = Instant::now();
        let pairs: Vec<_> = (0..=MAX_CONNECTIONS)
            .map(|_| UnixStream::pair().unwrap())
            .collect();
        let ids: Vec<_> = pairs[..MAX_CONNECTIONS]
            .iter()
            .map(|(ours, _)| hub.admit(ours, now).expect("넷까지 받음"))
            .collect();
        assert_eq!(hub.admit(&pairs[MAX_CONNECTIONS].0, now), None);
        hub.release(ids[0]);
        assert!(hub.admit(&pairs[MAX_CONNECTIONS].0, now).is_some());

        let blocked = Hub::default();
        // 1분 안에 다섯 번을 넘으면 막습니다.
        for _ in 0..6 {
            blocked.note_untrusted(now);
        }
        assert_eq!(blocked.admit(&pairs[0].0, now), None);
    }

    /// 연결을 끄면 열린 연결을 모두 닫아, 상대(호스트) 쪽 읽기가 끝납니다.
    #[cfg(unix)]
    #[test]
    fn disconnect_all_closes_open_connections() {
        use std::io::Read;
        use std::os::unix::net::UnixStream;

        let hub = Hub::default();
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let id = hub.admit(&ours, Instant::now()).unwrap();
        hub.disconnect_all();
        theirs
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut byte = [0u8; 1];
        assert_eq!(
            theirs.read(&mut byte).unwrap(),
            0,
            "상대 쪽은 끝(EOF)을 읽습니다"
        );
        // 목록이 비었으므로 연결 스레드가 끝내며 놓는 것은 아무 일도 하지 않습니다.
        hub.release(id);
        assert!(locked(&hub.connections).open.is_empty());
    }

    /// OS 알림 문장은 Toast와 같고, 언어는 OS 목록에서 처음 맞는 ko·en입니다.
    #[test]
    fn notification_text_follows_the_toast() {
        let langs = |tags: &[&str]| tags.iter().map(|t| (*t).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            notification_body(&langs(&["ko-KR", "en-US"]), "GitHub", CopyField::Password),
            "확장 요청으로 GitHub 비밀번호를 복사했습니다"
        );
        assert_eq!(
            notification_body(&langs(&["fr-FR", "ko"]), "GitHub", CopyField::Username),
            "확장 요청으로 GitHub 아이디를 복사했습니다"
        );
        assert_eq!(
            notification_body(&langs(&["en-GB", "ko-KR"]), "GitHub", CopyField::Password),
            "GitHub password copied at the extension’s request"
        );
        assert_eq!(
            notification_body(&langs(&["ja-JP"]), "GitHub", CopyField::Username),
            "GitHub username copied at the extension’s request"
        );
    }
}
