//! 끝에서 끝까지: 실제 `passvault-host` 바이너리와 앱의 확장 통로를 테스트용 HOME에서
//! 잇습니다.
//!
//! - **호스트**: `scripts/check.sh`가 `e2e-home` 기능으로 따로 된 target 폴더에 빌드한 바이너리입니다(경로는 환경변수
//!   [`HOST_ENV`]). 이 기능은 홈 폴더만 환경변수에서 받고 서명 확인은 그대로입니다. 배포 빌드에는 없습니다.
//! - **확장 쪽**: 이 테스트가 Native Messaging 틀(길이 앞붙임 JSON)로 호스트의 표준 입출력에 붙습니다.
//! - **앱 쪽**: 실제 앱과 같은 소켓·토큰(`socket::open`), 연결 처리(`conn::serve`), 요청 처리(`request::handle`)를 쓰고, 듣기
//!   스레드(`listen`)만 Tauri 없이 이 테스트가 돌립니다. 클립보드는 테스트 대역이고 시스템 클립보드는 건드리지 않습니다.
//! - **서명 확인**: 대역 없이 양쪽 모두 실제로 합니다. 개발 빌드의 요구 조건은 같은 폴더 상대 실행 파일의 cdhash
//!   하나이므로, 테스트용 HOME 안 `bin/`에 호스트와 이 테스트 실행 파일(`passvault-app` 이름)을 나란히 둡니다.
//!   그러면 호스트는 이 프로세스를 앱으로, 앱(이 프로세스)은 그 호스트를 호스트로 확인합니다. 끝에서는 앱 자리에 다른
//!   실행 파일(`/usr/bin/true`)을 둔 호스트 사본이 이 프로세스를 `app_untrusted`로 거부하는지 봅니다.
//! - **폴더**: 볼트, 소켓, 토큰, 실행 파일 사본은 모두 테스트용 HOME 안입니다. 사용자 볼트 폴더와 Chrome 폴더, 시스템
//!   Native Messaging 폴더에는 닿지 않습니다(등록 코드를 부르지 않음).
//!
//! 평소 `cargo test`에서는 건너뛰고(`#[ignore]`), `check.sh`의 "끝에서 끝까지" 단계가 돌립니다.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 코드"
)]

use std::fs;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use passvault_core::{SecretBytes, VaultDir};
use passvault_host::auth::AuthKey;
use passvault_host::frame::{NM_INBOUND, NM_OUTBOUND};
use passvault_host::identity::{
    APP_EXECUTABLE, EXT_DIR, HOST_EXECUTABLE, SOCKET_FILE, TOKEN_FILE, VAULT_FOLDER,
    extension_origin,
};
use passvault_host::protocol::{
    CopyField, CopyOk, ErrorCode, LinkState, OkBody, Query, Req, Request, Response, decode_reply,
};
use passvault_host::secret_scan::find_secret;

use super::conn::{self, End, Timeouts};
use super::macos::{self, HostRequirement};
use super::request::{self, Channel, Conn, Ctx, Notify};
use super::{ConfirmView, Hub, socket};
use crate::clipboard::tests::{FakeBoard, fake};
use crate::commands::edit::save_entry;
use crate::edit::{EntryEdit, KindName, SecretText};
use crate::state::{AppState, EditSlot};
use crate::test_support::{created_at, unlock};

/// `e2e-home` 기능으로 빌드한 호스트 바이너리의 경로.
const HOST_ENV: &str = "PASSVAULT_E2E_HOST";
/// 호스트가 홈 폴더로 쓰는 환경변수(`e2e-home` 기능).
const HOME_ENV: &str = "PASSVAULT_E2E_HOME";

const PASSWORD: &str = "test-secret-e2e-0001";
const NOTE: &str = "test-secret-e2e-note-0002";
/// 응답에 나오면 안 되는 값(비밀번호, 메모 본문).
const SECRETS: [&str; 2] = [PASSWORD, NOTE];
const TAB: u32 = 3;
const SITE: &str = "https://github.com";
const OTHER_SITE: &str = "https://example.org";

/// 창 대역: 늘 앞에 있어 Toast로 알리고, 알림과 확인 요청을 적어 둡니다.
#[derive(Default)]
struct Window {
    copied: Mutex<Vec<(String, CopyField)>>,
    confirms: Mutex<Vec<ConfirmView>>,
}

impl Notify for Window {
    fn channel(&self) -> Option<Channel> {
        Some(Channel::Toast)
    }

    fn copied(&self, _: Channel, title: &str, field: CopyField, _: u64) {
        self.copied.lock().unwrap().push((title.to_owned(), field));
    }

    fn confirm(&self, view: &ConfirmView) {
        self.confirms.lock().unwrap().push(view.clone());
    }
}

/// 앱 쪽: 열린 볼트, 확장 상태, 창 대역. 듣기 스레드와 연결 스레드가 함께 씁니다.
struct App {
    state: AppState,
    hub: Hub,
    window: Window,
    peer: HostRequirement,
    ends: Mutex<Vec<End>>,
}

/// 실제 앱의 듣기 스레드(`listen`)와 같은 일을 Tauri 없이 합니다: 받을 연결이면 스레드 하나에서 끝까지 다룹니다.
fn listen(app: Arc<App>, listener: UnixListener, token: SecretBytes) {
    let token = Arc::new(token);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let Some(id) = app.hub.admit(&stream, Instant::now()) else {
                continue;
            };
            let (app, token) = (Arc::clone(&app), Arc::clone(&token));
            std::thread::spawn(move || {
                let key = token.expose(AuthKey::from_bytes).unwrap();
                let ctx = Ctx {
                    state: &app.state,
                    hub: &app.hub,
                    notify: &app.window,
                };
                let mut conn = Conn::default();
                let end = conn::serve(&mut stream, &app.peer, key, Timeouts::DEFAULT, |req| {
                    request::handle(&ctx, &mut conn, req)
                });
                app.ends.lock().unwrap().push(end);
                app.hub.release(id);
            });
        }
    });
}

/// 확장 노릇: 호스트 프로세스 하나의 표준 입출력에 Native Messaging 틀로 요청하고 답을 받습니다.
struct Extension {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
    next: u32,
}

impl Extension {
    /// Chrome처럼 첫 인자에 확장 출처를 주고 호스트를 띄웁니다. 환경은 비우고 `home`이 있으면 그것만 둡니다.
    #[allow(
        clippy::disallowed_methods,
        reason = "테스트용 HOME에 복사한 PassVault 호스트 바이너리를 Chrome처럼 띄웁니다(외부 프로그램 아님)"
    )]
    fn spawn(host: &Path, home: Option<&Path>) -> Self {
        let mut command = Command::new(host);
        command
            .arg(extension_origin())
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(home) = home {
            command.env(HOME_ENV, home);
        }
        let mut child = command.spawn().expect("호스트 실행");
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        Self {
            child,
            stdin,
            stdout,
            next: 0,
        }
    }

    /// 요청 하나를 보내고 날 응답 틀을 받습니다. 모든 응답에서 비밀값을 찾아봅니다.
    fn send(&mut self, req: Req) -> (Request, Vec<u8>) {
        self.next += 1;
        let request = Request::new(self.next, req);
        NM_INBOUND
            .write(&mut self.stdin, &request.encode().unwrap())
            .unwrap();
        let raw = NM_OUTBOUND
            .read(&mut self.stdout)
            .unwrap()
            .expect("호스트 응답")
            .to_vec();
        assert_eq!(
            find_secret(&raw, &SECRETS),
            None,
            "응답에 비밀값이 있습니다: {}",
            String::from_utf8_lossy(&raw)
        );
        (request, raw)
    }

    /// 앱이 낸 응답을 해석합니다(호스트가 앱의 답을 그대로 넘김).
    fn ask(&mut self, req: Req) -> Response {
        let (request, raw) = self.send(req);
        decode_reply(&raw, &request).unwrap_or_else(|error| {
            panic!(
                "앱 응답이어야 합니다({error:?}): {}",
                String::from_utf8_lossy(&raw)
            )
        })
    }

    /// 앱까지 가지 못하고 호스트가 낸 오류 응답의 코드입니다(날 응답, `decode_reply`를 거치지 않음).
    fn host_error(&mut self) -> serde_json::Value {
        let (_, raw) = self.send(Req::Status {});
        let reply: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        reply["err"]["code"].clone()
    }

    fn copy(&mut self, origin: &str, id: &str, field: CopyField) -> Response {
        self.ask(Req::Copy {
            tab_id: TAB,
            origin: Some(origin.to_owned()),
            id: id.to_owned(),
            field,
        })
    }
}

impl Drop for Extension {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn ok(response: &Response) -> &OkBody {
    response
        .outcome()
        .unwrap_or_else(|error| panic!("성공이어야 합니다: {error:?}"))
}

fn code(response: &Response) -> Option<ErrorCode> {
    response.outcome().err().map(|error| error.code())
}

fn item_ids(body: &OkBody) -> Vec<String> {
    match body {
        OkBody::Site(site) => site.items.iter().map(|item| item.id.clone()).collect(),
        OkBody::Search(search) => search.items.iter().map(|item| item.id.clone()).collect(),
        other => panic!("항목 목록이어야 합니다: {other:?}"),
    }
}

/// 테스트용 HOME 안에 로그인 항목 하나(아이디, 비밀번호, 메모, 주소)가 든 볼트를 만들고 엽니다.
fn vault(root: &Path) -> (VaultDir, AppState, Arc<FakeBoard>, String) {
    let (dir, _) = created_at(root);
    let mut open = unlock(&dir);
    let mut slot = EditSlot::default();
    let edit = EntryEdit {
        id: None,
        kind: KindName::Login,
        title: Some("GitHub".to_owned()),
        tags: None,
        username: Some("dev@example.com".to_owned()),
        url: Some(SITE.to_owned()),
        password: Some(SecretText::new(PASSWORD)),
        notes: Some(SecretText::new(NOTE)),
        vars: None,
        env_paste: None,
        file: false,
    };
    let id = save_entry(&dir, &mut open, &mut slot, edit).unwrap().id;
    open.extension_connection = true;
    let (clipboard, board) = fake();
    let state = AppState::with_clipboard(root.to_path_buf(), clipboard);
    state.open_for_tests(open);
    (dir, state, board, id)
}

/// 테스트용 HOME 안 `bin/`에 호스트와 이 테스트 실행 파일(앱 이름)을 나란히 둡니다. 개발 빌드의 서명 요구 조건(같은 폴더
/// 상대의 cdhash, 3.4)을 대역 없이 그대로 만족시키려는 것입니다.
fn binaries(home: &Path) -> PathBuf {
    let built = std::env::var_os(HOST_ENV).unwrap_or_else(|| {
        panic!("{HOST_ENV}가 없습니다. scripts/check.sh의 끝에서 끝까지 단계로 돌리십시오.")
    });
    let bin = home.join("bin");
    fs::create_dir(&bin).unwrap();
    let host = bin.join(HOST_EXECUTABLE);
    fs::copy(&built, &host).unwrap();
    fs::copy(std::env::current_exe().unwrap(), bin.join(APP_EXECUTABLE)).unwrap();
    host
}

#[test]
#[ignore = "scripts/check.sh의 끝에서 끝까지 단계가 e2e-home 호스트를 빌드해 돌립니다"]
fn extension_copy_goes_through_the_real_host_and_clears() {
    // 소켓 경로가 sun_path 상한(103바이트) 안에 들도록 짧은 임시 폴더를 씁니다.
    let tmp = tempfile::Builder::new()
        .prefix("pv-e2e-")
        .tempdir_in("/private/tmp")
        .unwrap();
    let home = tmp.path().to_path_buf();
    let support = home.join("Library/Application Support");
    fs::create_dir_all(&support).unwrap();
    let root = support.join(VAULT_FOLDER);
    let (dir, state, board, id) = vault(&root);
    let host = binaries(&home);

    let listening = socket::open(&root, macos::uid()).unwrap();
    // 경로가 테스트용 HOME 밖으로 새지 않습니다.
    let socket_path = root.join(EXT_DIR).join(SOCKET_FILE);
    let token_path = root.join(EXT_DIR).join(TOKEN_FILE);
    for path in [&root, &socket_path, &token_path, &host] {
        assert!(
            path.starts_with(&home),
            "테스트용 HOME 밖: {}",
            path.display()
        );
        assert!(
            fs::symlink_metadata(path).is_ok(),
            "없음: {}",
            path.display()
        );
    }
    let app = Arc::new(App {
        state,
        hub: Hub::default(),
        window: Window::default(),
        peer: HostRequirement::for_host(&host),
        ends: Mutex::new(Vec::new()),
    });
    listen(Arc::clone(&app), listening.listener, listening.token);

    let mut ext = Extension::spawn(&host, Some(&home));

    // 상태: 볼트가 열려 있고 연결이 켜져 있습니다. 호스트는 앱의 서명과 토큰을, 앱은 호스트의 서명을 확인했습니다.
    let status = ext.ask(Req::Status {});
    assert!(matches!(ok(&status), OkBody::Status(s) if s.state == LinkState::Unlocked));

    // 이 사이트 항목과 검색: 항목은 보이고 비밀값은 없습니다(`send`가 모든 응답에서 봄).
    let site = ext.ask(Req::Site {
        tab_id: TAB,
        origin: Some(SITE.to_owned()),
    });
    assert_eq!(item_ids(ok(&site)), [id.as_str()]);
    let search = ext.ask(Req::Search {
        tab_id: TAB,
        origin: Some(SITE.to_owned()),
        query: Query::new("GitHub".to_owned()),
    });
    assert_eq!(item_ids(ok(&search)), [id.as_str()]);

    // 복사: 응답에는 남은 초만 있고, 값은 앱의 클립보드(대역)에 들어갑니다.
    let copied = ext.copy(SITE, &id, CopyField::Password);
    assert!(matches!(
        ok(&copied),
        OkBody::Copy(CopyOk::Copied { seconds: 30 })
    ));
    assert_eq!(board.text().as_deref(), Some(PASSWORD));
    assert_eq!(
        app.window.copied.lock().unwrap().as_slice(),
        [("GitHub".to_owned(), CopyField::Password)]
    );

    // 비우기: 시계를 30초 뒤로 당기면 앱이 비웁니다.
    let clipboard = app.state.clipboard();
    assert!(
        clipboard.expire(Instant::now()).is_some(),
        "아직 비우지 않음"
    );
    assert_eq!(
        clipboard.expire(Instant::now() + Duration::from_secs(31)),
        None
    );
    assert_eq!(board.text(), None);

    // 맞지 않는 사이트의 비밀번호: 넣지 않고 앱 확인으로 갑니다.
    let other = ext.copy(OTHER_SITE, &id, CopyField::Password);
    assert!(matches!(ok(&other), OkBody::Copy(CopyOk::ConfirmInApp {})));
    assert_eq!(board.text(), None);
    assert_eq!(app.window.confirms.lock().unwrap().len(), 1);

    // 잠금 뒤 요청은 거절됩니다. 다시 열면 이어집니다.
    app.state.lock();
    let locked = ext.ask(Req::Status {});
    assert!(matches!(ok(&locked), OkBody::Status(s) if s.state == LinkState::Locked));
    assert_eq!(
        code(&ext.copy(SITE, &id, CopyField::Username)),
        Some(ErrorCode::Locked)
    );
    assert_eq!(board.text(), None);
    let mut open = unlock(&dir);
    open.extension_connection = true;
    app.state.open_for_tests(open);

    // 요청 횟수 제한: 복사 버킷(크기 5)을 넘으면 `rate_limited`이고 넣지 않습니다.
    let limited = (0..10)
        .map(|_| ext.copy(SITE, &id, CopyField::Username))
        .find(|response| code(response) == Some(ErrorCode::RateLimited))
        .expect("복사 횟수 제한");
    assert!(limited.outcome().unwrap_err().retry_after().is_some());

    // 연결은 인증을 마친 채 하나였습니다(호스트가 다시 붙지 않음).
    drop(ext);
    let deadline = Instant::now() + Duration::from_secs(5);
    while app.ends.lock().unwrap().is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(app.ends.lock().unwrap().as_slice(), [End::Closed]);

    // 테스트용 HOME을 주지 않은 호스트는 사용자 홈으로 돌아가지 않고 앱이 없는 것으로 답합니다.
    let mut lost = Extension::spawn(&host, None);
    assert_eq!(lost.host_error(), "app_offline");

    // 상대 서명 확인의 거부 쪽: 같은 폴더의 앱 실행 파일이 다른 프로그램이면, 호스트는 소켓 건너편의 이
    // 프로세스를 앱으로 받지 않습니다.
    let stranger = home.join("bin-stranger");
    fs::create_dir(&stranger).unwrap();
    fs::copy(&host, stranger.join(HOST_EXECUTABLE)).unwrap();
    fs::copy("/usr/bin/true", stranger.join(APP_EXECUTABLE)).unwrap();
    let mut untrusted = Extension::spawn(&stranger.join(HOST_EXECUTABLE), Some(&home));
    assert_eq!(untrusted.host_error(), "app_untrusted");
}
