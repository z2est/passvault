//! 가짜 앱 시험 도구와 중계 테스트.
//!
//! 앱 쪽 소켓이 없어도 중계를 시험할 수 있게, 소켓 쌍(`UnixStream::pair`)의 한쪽에서 앱 노릇을
//! 하는 스레드([`FakeApp`])와 OS 호출을 대본대로 답하는 [`FakeOs`]를 둡니다. 가짜 앱은 이 크레이트의 라이브러리로
//! 질문-응답(`AppAuth`)과 요청 해석(`RequestGate`)을 하고, 시험마다 틀리게 굴 수 있습니다(다른 토큰,
//! 변조한 M3, 침묵, 큰 틀, 틀린 응답, 답 전에 닫기).
//!
//! 서명 확인과 audit token은 실제로는 macOS가 답하므로, 여기서는 [`FakeOs`]의 대본(확인 결과, 물을
//! 때마다 돌려줄 token 차례)으로 바꿉니다. 실제 호출은 `macos.rs`의 테스트가 봅니다.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 코드"
)]

use std::cell::{Ref, RefCell};
use std::collections::VecDeque;
use std::io::{self, Cursor};
use std::os::unix::net::UnixStream;
use std::rc::Rc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use passvault_host::auth::{AppAuth, AuthKey, TOKEN_LEN};
use passvault_host::frame::{
    NM_INBOUND, NM_OUTBOUND, REQUEST_MAX, RESPONSE_MAX, SOCKET_AUTH, SOCKET_REQUEST,
};
use passvault_host::protocol::{
    LinkState, OkBody, Req, Request, RequestGate, Response, SiteOk, StatusOk,
};

use crate::relay::{Os, PeerToken, Relay};

const KEY: [u8; TOKEN_LEN] = [0x42; TOKEN_LEN];
const T0: PeerToken = [1; 32];
const OTHER: PeerToken = [2; 32];
const SHORT: Duration = Duration::from_millis(300);

// ---------------------------------------------------------------------------------------------
// 가짜 OS

/// 대본대로 답하는 OS. 테스트가 끝난 뒤 들여다볼 수 있게 상태를 함께 가집니다.
#[derive(Default)]
struct Script {
    /// `connect`가 차례로 돌려줄 연결. 비면 연결 거부.
    streams: VecDeque<UnixStream>,
    /// `peer_token`이 차례로 돌려줄 값. 비면 `T0`.
    tokens: VecDeque<Option<PeerToken>>,
    /// 서명 확인 결과(기본 통과).
    reject_signature: bool,
    /// 토큰 파일이 없음(기본은 `KEY`가 든 파일).
    token_missing: bool,
    /// 앱 열기 결과.
    open_app: bool,
    /// 부른 횟수와 진단.
    connects: usize,
    verified: Vec<PeerToken>,
    diagnostics: Vec<&'static str>,
}

#[derive(Clone, Default)]
struct FakeOs(Rc<RefCell<Script>>);

impl FakeOs {
    /// 테스트가 끝난 뒤 대본(부른 횟수, 진단)을 봅니다.
    fn script(&self) -> Ref<'_, Script> {
        self.0.borrow()
    }
}

impl Os for FakeOs {
    type Stream = UnixStream;

    fn connect(&self) -> io::Result<UnixStream> {
        let mut s = self.0.borrow_mut();
        s.connects += 1;
        s.streams
            .pop_front()
            .ok_or_else(|| io::ErrorKind::ConnectionRefused.into())
    }

    fn peer_token(&self, _: &UnixStream) -> Option<PeerToken> {
        self.0.borrow_mut().tokens.pop_front().unwrap_or(Some(T0))
    }

    fn verify_app(&self, token: &PeerToken) -> bool {
        let mut s = self.0.borrow_mut();
        s.verified.push(*token);
        !s.reject_signature
    }

    fn read_token(&self) -> Option<AuthKey> {
        if self.0.borrow().token_missing {
            return None;
        }
        AuthKey::from_bytes(&KEY).ok()
    }

    fn set_timeout(&self, stream: &UnixStream, timeout: Option<Duration>) -> io::Result<()> {
        stream.set_read_timeout(timeout)?;
        stream.set_write_timeout(timeout)
    }

    fn open_app(&self) -> bool {
        self.0.borrow().open_app
    }

    fn diagnose(&self, kind: &'static str) {
        self.0.borrow_mut().diagnostics.push(kind);
    }
}

// ---------------------------------------------------------------------------------------------
// 가짜 앱

/// 가짜 앱이 어떻게 굴지.
#[derive(Clone, Copy)]
enum Behavior {
    /// 정상: 질문-응답 뒤 요청마다 [`answer`]로 답함.
    Normal,
    /// 다른 토큰으로 질문-응답.
    WrongKey,
    /// M3의 MAC 한 글자를 바꿈.
    TamperedConfirm,
    /// 아무것도 보내지 않고 기다림.
    Silent,
    /// 질문-응답 뒤 요청을 받고 답하지 않고 닫음.
    CloseBeforeReply,
    /// 64 KiB를 넘는 응답 틀.
    OversizedReply,
    /// 요청과 `id`가 다른 응답.
    WrongIdReply,
}

/// 가짜 앱이 본 것.
#[derive(Debug, Default)]
struct Seen {
    /// 질문-응답을 마쳤는지(M2가 맞았는지).
    authenticated: bool,
    /// M2를 받았는지.
    got_m2: bool,
    /// 받은 요청 틀(바이트 그대로).
    requests: Vec<Vec<u8>>,
}

/// 앱 쪽 끝에서 도는 가짜 앱.
struct FakeApp;

impl FakeApp {
    /// 소켓 쌍을 만들어 앱 쪽 끝에서 가짜 앱을 띄우고 호스트 쪽 끝을 돌려줍니다.
    fn spawn(behavior: Behavior) -> (UnixStream, JoinHandle<Seen>) {
        let (host_end, app_end) = UnixStream::pair().unwrap();
        let handle = thread::spawn(move || Self::serve(app_end, behavior));
        (host_end, handle)
    }

    fn serve(mut stream: UnixStream, behavior: Behavior) -> Seen {
        let mut seen = Seen::default();
        // 호스트가 이미 끝을 닫았으면 macOS는 EINVAL을 돌려줍니다. 그때는 아래 읽기가 곧바로 끝납니다.
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        if let Behavior::Silent = behavior {
            // 호스트가 제한 시간 뒤 닫을 때까지 기다립니다.
            let _ = SOCKET_AUTH.read(&mut stream);
            return seen;
        }
        let (auth, m1) = AppAuth::start().unwrap();
        if SOCKET_AUTH.write(&mut stream, &m1).is_err() {
            return seen;
        }
        let Ok(Some(m2)) = SOCKET_AUTH.read(&mut stream) else {
            return seen;
        };
        seen.got_m2 = true;
        let key = match behavior {
            Behavior::WrongKey => [0x43; TOKEN_LEN],
            _ => KEY,
        };
        let Ok(done) = auth.finish(&AuthKey::from_bytes(&key).unwrap(), &m2) else {
            return seen;
        };
        seen.authenticated = true;
        let mut confirm = done.confirm;
        if let Behavior::TamperedConfirm = behavior {
            let at = confirm.len() - 3;
            confirm[at] = if confirm[at] == b'0' { b'1' } else { b'0' };
        }
        if SOCKET_AUTH.write(&mut stream, &confirm).is_err() {
            return seen;
        }
        let mut gate = RequestGate::new();
        while let Ok(Some(frame)) = SOCKET_REQUEST.read(&mut stream) {
            seen.requests.push(frame.to_vec());
            let reply = match gate.accept(&frame) {
                Ok(request) => answer(&request, behavior),
                Err(rejected) => rejected.encode(),
            };
            if let Behavior::CloseBeforeReply = behavior {
                return seen;
            }
            if write_unchecked(&mut stream, &reply).is_err() {
                return seen;
            }
        }
        seen
    }
}

/// 앱의 답. `status`는 `unlocked`, `site`는 빈 목록.
fn answer(request: &Request, behavior: Behavior) -> Vec<u8> {
    match behavior {
        Behavior::OversizedReply => return vec![b' '; RESPONSE_MAX + 1],
        Behavior::WrongIdReply => {
            let body = OkBody::Status(StatusOk {
                state: LinkState::Unlocked,
            });
            return Response::ok(request.id + 1, body).encode();
        }
        _ => {}
    }
    let body = match request.req {
        Req::Status {} => OkBody::Status(StatusOk {
            state: LinkState::Unlocked,
        }),
        _ => OkBody::Site(SiteOk {
            site: None,
            items: vec![],
            more: false,
        }),
    };
    Response::ok(request.id, body).encode()
}

/// 상한을 보지 않고 big-endian 틀을 씁니다(큰 틀을 보내는 시험용).
fn write_unchecked(stream: &mut UnixStream, payload: &[u8]) -> io::Result<()> {
    use std::io::Write;
    stream.write_all(&u32::try_from(payload.len()).unwrap().to_be_bytes())?;
    stream.write_all(payload)
}

// ---------------------------------------------------------------------------------------------
// 확장 쪽

/// 확장이 보내는 틀들(Native Messaging).
fn extension_input(requests: &[&str]) -> Cursor<Vec<u8>> {
    let mut wire = Vec::new();
    for request in requests {
        NM_INBOUND.write(&mut wire, request.as_bytes()).unwrap();
    }
    Cursor::new(wire)
}

/// 호스트가 확장에 쓴 응답들(JSON 값).
fn extension_output(wire: Vec<u8>) -> Vec<serde_json::Value> {
    let mut reader = Cursor::new(wire);
    let mut out = Vec::new();
    while let Some(frame) = NM_OUTBOUND.read(&mut reader).unwrap() {
        out.push(serde_json::from_slice(&frame).unwrap());
    }
    out
}

fn status(id: u32) -> String {
    format!(r#"{{"v":1,"id":{id},"req":{{"type":"status"}}}}"#)
}

fn site(id: u32) -> String {
    format!(
        r#"{{"v":1,"id":{id},"req":{{"type":"site","tabId":3,"origin":"https://github.com"}}}}"#
    )
}

fn code(value: &serde_json::Value) -> &str {
    value["err"]["code"].as_str().unwrap_or("")
}

/// 대본과 확장 요청으로 중계를 돌리고 확장이 받은 응답을 돌려줍니다.
fn run(os: &FakeOs, requests: &[&str]) -> Vec<serde_json::Value> {
    let mut input = extension_input(requests);
    let mut output = Vec::new();
    Relay::with_auth_timeout(os.clone(), SHORT).run(&mut input, &mut output);
    extension_output(output)
}

fn os_with(streams: Vec<UnixStream>) -> FakeOs {
    let os = FakeOs::default();
    os.0.borrow_mut().streams = streams.into();
    os
}

/// 가짜 앱 하나와 대본으로 중계를 끝까지 돌립니다. 확장이 받은 응답, 가짜 앱이 본 것, 대본을 돌려줍니다.
fn attempt(
    behavior: Behavior,
    tweak: impl FnOnce(&mut Script),
    requests: &[&str],
) -> (Vec<serde_json::Value>, Seen, FakeOs) {
    let (stream, app) = FakeApp::spawn(behavior);
    let os = os_with(vec![stream]);
    tweak(&mut os.0.borrow_mut());
    let out = run(&os, requests);
    // 중계가 끝나며 앱 연결을 닫았으므로 가짜 앱도 끝납니다.
    (out, app.join().unwrap(), os)
}

fn untouched(_: &mut Script) {}

// ---------------------------------------------------------------------------------------------
// 테스트

#[test]
fn relays_requests_over_one_authenticated_connection() {
    let (out, seen, os) = attempt(Behavior::Normal, untouched, &[&status(1), &site(2)]);
    assert_eq!(
        out[0],
        serde_json::json!({ "v": 1, "id": 1, "ok": { "state": "unlocked" } })
    );
    assert_eq!(out[1]["ok"]["items"], serde_json::json!([]));
    assert_eq!(out.len(), 2);
    assert!(seen.authenticated);
    assert_eq!(seen.requests.len(), 2);
    assert_eq!(os.script().connects, 1);
    assert_eq!(os.script().verified, vec![T0]);
}

#[test]
fn requests_are_reserialized_not_passed_through() {
    // 공백과 이스케이프가 든 요청을 받아도 앱에는 해석한 값을 다시 만든 바이트가 갑니다.
    let raw = r#" { "v" : 1 , "id" : 1 , "req" : { "type" : "site" , "tabId" : 3 , "origin" : "https:\/\/github.com" } } "#;
    let (out, seen, _) = attempt(Behavior::Normal, untouched, &[raw]);
    assert!(out[0].get("ok").is_some());
    let origin = Some("https://github.com".into());
    let expected = Request::new(1, Req::Site { tab_id: 3, origin })
        .encode()
        .unwrap();
    assert_eq!(seen.requests, vec![expected.to_vec()]);
}

#[test]
fn rejected_requests_are_answered_without_the_app() {
    let os = os_with(vec![]);
    let out = run(&os, &[r#"{"v":2,"id":1,"req":{"type":"x"}}"#, "not json"]);
    assert_eq!(code(&out[0]), "version_mismatch");
    assert_eq!(out[0]["id"], 1);
    assert_eq!(code(&out[1]), "bad_request");
    assert_eq!(os.script().connects, 0);
}

#[test]
fn open_app_is_handled_by_the_host() {
    let open = r#"{"v":1,"id":1,"req":{"type":"open_app"}}"#;
    let os = os_with(vec![]);
    os.0.borrow_mut().open_app = true;
    let out = run(&os, &[open]);
    assert_eq!(out[0]["ok"], serde_json::json!({ "opened": true }));
    assert_eq!(os.script().connects, 0);

    let out = run(&os_with(vec![]), &[open]);
    assert_eq!(code(&out[0]), "app_launch_failed");
}

#[test]
fn offline_app_is_retried_on_the_next_request() {
    // 첫 요청은 연결 거부, 둘째 요청 전에 앱이 뜸("앱 열기" 뒤 status 다시 묻기).
    let os = os_with(vec![]);
    let mut relay = Relay::with_auth_timeout(os.clone(), SHORT);
    let mut output = Vec::new();
    relay.run(&mut extension_input(&[&status(1)]), &mut output);
    let (stream, app) = FakeApp::spawn(Behavior::Normal);
    os.0.borrow_mut().streams.push_back(stream);
    relay.run(&mut extension_input(&[&status(2)]), &mut output);
    // 중계를 버려 앱 연결을 닫아야 가짜 앱이 끝납니다.
    drop(relay);
    let out = extension_output(output);
    assert_eq!(code(&out[0]), "app_offline");
    assert_eq!(out[1]["ok"]["state"], "unlocked");
    assert!(app.join().unwrap().authenticated);
    assert_eq!(os.script().connects, 2);
}

#[test]
fn signature_failure_sends_nothing_to_the_app() {
    let (out, seen, os) = attempt(
        Behavior::Normal,
        |s| s.reject_signature = true,
        &[&status(1)],
    );
    assert_eq!(code(&out[0]), "app_untrusted");
    assert!(!seen.got_m2, "서명 확인 전에 M2를 보냈습니다");
    assert!(os.script().diagnostics.contains(&"app_signature"));
}

#[test]
fn unavailable_peer_token_is_untrusted() {
    let (out, seen, os) = attempt(
        Behavior::Normal,
        |s| s.tokens = vec![None].into(),
        &[&status(1)],
    );
    assert_eq!(code(&out[0]), "app_untrusted");
    assert!(!seen.got_m2);
    assert!(os.script().verified.is_empty());
}

#[test]
fn token_mismatch_is_untrusted() {
    // 앱의 토큰이 다름: 앱이 MAC_H에서 끊고, 호스트는 M3를 받지 못함.
    let (out, seen, _) = attempt(Behavior::WrongKey, untouched, &[&status(1)]);
    assert_eq!(code(&out[0]), "app_untrusted");
    assert!(!seen.authenticated);

    // 앱이 M3를 변조: 호스트가 MAC_A에서 끊고 요청을 보내지 않음.
    let (out, seen, os) = attempt(Behavior::TamperedConfirm, untouched, &[&status(1)]);
    assert_eq!(code(&out[0]), "app_untrusted");
    assert!(seen.requests.is_empty());
    assert!(os.script().diagnostics.contains(&"auth"));

    // 토큰 파일이 없음
    let (out, seen, _) = attempt(Behavior::Normal, |s| s.token_missing = true, &[&status(1)]);
    assert_eq!(code(&out[0]), "app_untrusted");
    assert!(!seen.got_m2);
}

#[test]
fn silent_app_times_out_during_authentication() {
    let started = std::time::Instant::now();
    let (out, _, _) = attempt(Behavior::Silent, untouched, &[&status(1)]);
    assert_eq!(code(&out[0]), "app_untrusted");
    assert!(started.elapsed() < SHORT * 5);
}

#[test]
fn peer_change_right_after_authentication_is_untrusted() {
    // 처음 확인 T0, 인증 직후 다른 프로세스
    let tokens = |s: &mut Script| s.tokens = vec![Some(T0), Some(OTHER)].into();
    let (out, seen, os) = attempt(Behavior::Normal, tokens, &[&status(1)]);
    assert_eq!(code(&out[0]), "app_untrusted");
    assert!(seen.requests.is_empty());
    assert!(os.script().diagnostics.contains(&"peer_changed"));
}

#[test]
fn peer_change_on_a_response_frame_closes_the_connection() {
    // 처음, 인증 직후, 첫 응답은 T0. 둘째 응답 틀을 읽은 뒤 다른 프로세스.
    let tokens = |s: &mut Script| s.tokens = vec![Some(T0), Some(T0), Some(T0), Some(OTHER)].into();
    let (out, _, _) = attempt(
        Behavior::Normal,
        tokens,
        &[&status(1), &status(2), &status(3)],
    );
    assert_eq!(out[0]["ok"]["state"], "unlocked");
    assert_eq!(code(&out[1]), "app_untrusted");
    // 그 틀을 쓰지 않고 끝나므로 셋째 요청은 처리하지 않습니다.
    assert_eq!(out.len(), 2);

    // 물을 수 없게 됨(상대 프로세스가 끝남)도 같습니다.
    let tokens = |s: &mut Script| s.tokens = vec![Some(T0), Some(T0), None].into();
    let (out, _, _) = attempt(Behavior::Normal, tokens, &[&status(1), &status(2)]);
    assert_eq!(code(&out[0]), "app_untrusted");
    assert_eq!(out.len(), 1);
}

#[test]
fn oversized_extension_frame_closes_without_reply() {
    let os = os_with(vec![]);
    let mut wire = Vec::new();
    wire.extend_from_slice(&u32::try_from(REQUEST_MAX + 1).unwrap().to_ne_bytes());
    wire.extend(vec![b' '; REQUEST_MAX + 1]);
    wire.extend(extension_input(&[&status(1)]).into_inner());
    let mut output = Vec::new();
    Relay::with_auth_timeout(os.clone(), SHORT).run(&mut Cursor::new(wire), &mut output);
    assert!(output.is_empty());
    assert_eq!(os.script().connects, 0);
}

#[test]
fn bad_app_replies_end_the_connection() {
    let cases = [
        (Behavior::OversizedReply, "app_untrusted"),
        (Behavior::WrongIdReply, "internal"),
        (Behavior::CloseBeforeReply, "app_offline"),
    ];
    for (behavior, expected) in cases {
        let (out, _, _) = attempt(behavior, untouched, &[&status(1), &status(2)]);
        assert_eq!(code(&out[0]), expected);
        // 앱 연결이 끝나면 호스트도 끝나 다음 요청을 처리하지 않습니다.
        assert_eq!(out.len(), 1);
    }
}

#[test]
fn clean_end_of_input_ends_quietly() {
    let os = os_with(vec![]);
    let out = run(&os, &[]);
    assert!(out.is_empty());
    assert!(os.script().diagnostics.is_empty());
}
