//! 호스트 연결 하나: 처음 확인 → 질문-응답 → 인증 직후 확인 → 요청과 응답(틀마다 확인).
//!
//! 상대 확인(audit token과 코드 서명)은 [`Peer`]로 받아, 실제 macOS 구현(`ext::macos`)과 시험용 대역을 함께 씁니다.
//!
//! # Security
//!
//! - 상대가 아무것도 보내기 전에 처음 확인을 하고, 그 audit token을 `T0`로 기억합니다. 인증 직후(M3를 보낸 뒤)와 요청
//!   틀을 하나 읽을 때마다 다시 물어 `T0`와 32바이트를 비교하고, 다르면 그 틀을 쓰지 않고 닫습니다.
//! - 인증 단계 전체(처음 확인부터 M3까지)에 2초 제한을 둡니다. 인증 단계의 틀은 1 KiB 상한이라 그사이 온 요청 틀은
//!   M2로 읽히지 않아 닫힙니다.
//! - 인증 실패와 틀 길이 오류는 응답 없이 닫습니다. 받은 틀은 [`passvault_host::frame::Frame`]이 버릴 때 지웁니다.

use std::io;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use passvault_host::auth::{AppAuth, AuthKey};
use passvault_host::frame::{SOCKET_AUTH, SOCKET_REQUEST, SOCKET_RESPONSE};
use passvault_host::protocol::{Request, RequestGate, Response};

/// 상대 소켓의 audit token(`audit_token_t`, 32바이트).
pub(crate) type PeerToken = [u8; 32];

/// 연결 상대 확인.
pub(crate) trait Peer: Send + Sync {
    /// 상대의 audit token. 물을 수 없으면 `None`입니다(상대 프로세스가 끝남 등).
    fn token(&self, stream: &UnixStream) -> Option<PeerToken>;
    /// 처음 확인: 이 token의 프로세스가 현재 사용자이고 PassVault 호스트 서명인지.
    fn verify(&self, token: &PeerToken) -> bool;
}

/// 시간 제한.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Timeouts {
    /// 인증 단계 전체.
    pub(crate) auth: Duration,
    /// 요청 없이 이만큼 지나면 닫습니다.
    pub(crate) idle: Duration,
    /// 응답 쓰기.
    pub(crate) write: Duration,
}

impl Timeouts {
    /// 문서의 값: 인증 2초, 쉬는 연결 10분, 응답 쓰기 2초.
    pub(crate) const DEFAULT: Self = Self {
        auth: Duration::from_secs(2),
        idle: Duration::from_secs(600),
        write: Duration::from_secs(2),
    };
}

/// 연결이 끝난 까닭.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    /// 인증을 마치기 전에 닫았습니다(종류만, 인증 실패로 셈).
    Untrusted(&'static str),
    /// 인증을 마친 뒤 닫았습니다(상대가 닫음, 쉬는 시간, 틀 오류, 상대가 바뀜).
    Closed,
}

/// 연결 하나를 끝까지 다룹니다. `handle`은 받아들인 요청마다 한 번 불립니다. 토큰 `key`는 인증을 마치면 버립니다.
pub(crate) fn serve(
    stream: &mut UnixStream,
    peer: &dyn Peer,
    key: AuthKey,
    timeouts: Timeouts,
    mut handle: impl FnMut(&Request) -> Response,
) -> End {
    let authenticated = authenticate(stream, peer, &key, timeouts.auth);
    drop(key);
    let first = match authenticated {
        Ok(token) => token,
        Err(kind) => return End::Untrusted(kind),
    };
    if stream.set_read_timeout(Some(timeouts.idle)).is_err()
        || stream.set_write_timeout(Some(timeouts.write)).is_err()
    {
        return End::Closed;
    }
    let mut gate = RequestGate::new();
    loop {
        let Ok(Some(frame)) = SOCKET_REQUEST.read(stream) else {
            return End::Closed;
        };
        if peer.token(stream) != Some(first) {
            return End::Closed;
        }
        let response = match gate.accept(&frame) {
            Ok(request) => handle(&request),
            Err(rejected) => rejected,
        };
        drop(frame);
        if SOCKET_RESPONSE.write(stream, &response.encode()).is_err() {
            return End::Closed;
        }
    }
}

/// 처음 확인과 질문-응답. 성공하면 처음 audit token입니다.
fn authenticate(
    stream: &mut UnixStream,
    peer: &dyn Peer,
    key: &AuthKey,
    limit: Duration,
) -> Result<PeerToken, &'static str> {
    let deadline = Instant::now() + limit;
    arm(stream, deadline)?;
    let first = peer.token(stream).ok_or("peer_token")?;
    if !peer.verify(&first) {
        return Err("peer_untrusted");
    }
    let (auth, m1) = AppAuth::start().map_err(|_| "rng")?;
    arm(stream, deadline)?;
    SOCKET_AUTH.write(stream, &m1).map_err(|_| "auth_io")?;
    arm(stream, deadline)?;
    let m2 = SOCKET_AUTH.read(stream).ok().flatten().ok_or("auth_io")?;
    let done = auth.finish(key, &m2).map_err(|_| "auth")?;
    arm(stream, deadline)?;
    SOCKET_AUTH
        .write(stream, &done.confirm)
        .map_err(|_| "auth_io")?;
    if peer.token(stream) != Some(first) {
        return Err("peer_changed");
    }
    Ok(first)
}

/// 읽기·쓰기 제한 시간을 `deadline`까지 남은 시간으로 둡니다. 이미 지났으면 실패입니다.
fn arm(stream: &UnixStream, deadline: Instant) -> Result<(), &'static str> {
    let left = deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or("auth_timeout")?;
    let set = |stream: &UnixStream| -> io::Result<()> {
        stream.set_read_timeout(Some(left))?;
        stream.set_write_timeout(Some(left))
    };
    set(stream).map_err(|_| "auth_timeout")
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    use passvault_host::auth::HostAuth;
    use passvault_host::protocol::{LinkState, OkBody, Req, StatusOk, decode_reply};

    use super::*;

    /// 시험용 상대. `changes_after`번째 질문부터 다른 token을 돌려줍니다.
    pub(crate) struct FakePeer {
        pub(crate) trusted: bool,
        pub(crate) changes_after: usize,
        asked: AtomicUsize,
    }

    impl FakePeer {
        pub(crate) fn new(trusted: bool) -> Self {
            Self {
                trusted,
                changes_after: usize::MAX,
                asked: AtomicUsize::new(0),
            }
        }
    }

    impl Peer for FakePeer {
        fn token(&self, _: &UnixStream) -> Option<PeerToken> {
            let n = self.asked.fetch_add(1, Ordering::SeqCst);
            Some(if n >= self.changes_after {
                [2; 32]
            } else {
                [1; 32]
            })
        }

        fn verify(&self, _: &PeerToken) -> bool {
            self.trusted
        }
    }

    pub(crate) const KEY: [u8; 32] = [7; 32];

    /// 호스트 쪽 질문-응답을 합니다. 앱이 닫았으면 `None`입니다.
    pub(crate) fn host_handshake(stream: &mut UnixStream, key: &[u8; 32]) -> Option<()> {
        let key = AuthKey::from_bytes(key).unwrap();
        let m1 = SOCKET_AUTH.read(stream).ok()??;
        let (host, m2) = HostAuth::respond(&key, &m1).ok()?;
        SOCKET_AUTH.write(stream, &m2).ok()?;
        let m3 = SOCKET_AUTH.read(stream).ok()??;
        host.confirm(&m3).ok().map(|_| ())
    }

    /// 요청 하나를 보내고 응답을 해석합니다.
    pub(crate) fn ask(stream: &mut UnixStream, request: &Request) -> Option<Response> {
        SOCKET_REQUEST
            .write(stream, &request.encode().unwrap())
            .ok()?;
        let reply = SOCKET_RESPONSE.read(stream).ok()??;
        decode_reply(&reply, request).ok()
    }

    fn locked(id: u32) -> Response {
        Response::ok(
            id,
            OkBody::Status(StatusOk {
                state: LinkState::Locked,
            }),
        )
    }

    fn timeouts() -> Timeouts {
        Timeouts {
            auth: Duration::from_millis(300),
            idle: Duration::from_secs(5),
            write: Duration::from_secs(2),
        }
    }

    /// 앱 쪽 `serve`를 다른 스레드에서 돌립니다.
    fn run_app(peer: FakePeer, key: [u8; 32]) -> (UnixStream, thread::JoinHandle<(End, usize)>) {
        let (mut app, host) = UnixStream::pair().unwrap();
        let handle = thread::spawn(move || {
            let key = AuthKey::from_bytes(&key).unwrap();
            let mut calls = 0;
            let end = serve(&mut app, &peer, key, timeouts(), |request| {
                calls += 1;
                locked(request.id)
            });
            (end, calls)
        });
        (host, handle)
    }

    /// 인증을 마치면 요청마다 답하고, 호스트가 닫으면 끝납니다. `id`가 커지지 않으면 `bad_request`입니다.
    #[test]
    fn answers_after_authentication() {
        let (mut host, app) = run_app(FakePeer::new(true), KEY);
        host_handshake(&mut host, &KEY).unwrap();
        let request = Request::new(1, Req::Status {});
        let reply = ask(&mut host, &request).unwrap();
        assert_eq!(reply, locked(1));
        let again = ask(&mut host, &request).unwrap();
        assert_eq!(
            again.outcome().unwrap_err().code(),
            passvault_host::protocol::ErrorCode::BadRequest
        );
        drop(host);
        assert_eq!(app.join().unwrap(), (End::Closed, 1));
    }

    /// 서명 확인을 통과하지 못한 상대에게는 아무것도 보내지 않고 닫습니다.
    #[test]
    fn untrusted_peer_gets_nothing() {
        let (mut host, app) = run_app(FakePeer::new(false), KEY);
        assert!(matches!(SOCKET_AUTH.read(&mut host), Ok(None)));
        assert_eq!(app.join().unwrap(), (End::Untrusted("peer_untrusted"), 0));
    }

    /// 토큰을 모르는 상대(MAC이 맞지 않음)는 M3를 받지 못하고 닫힙니다.
    #[test]
    fn wrong_token_is_rejected() {
        let (mut host, app) = run_app(FakePeer::new(true), KEY);
        assert_eq!(host_handshake(&mut host, &[9; 32]), None);
        assert_eq!(app.join().unwrap(), (End::Untrusted("auth"), 0));
    }

    /// 인증 직후나 요청 틀을 읽을 때 audit token이 바뀌었으면 그 틀을 쓰지 않고 닫습니다.
    #[test]
    fn changed_peer_is_closed() {
        // 질문 차례: 처음 확인(0), 인증 직후(1), 첫 요청 틀(2).
        for (changes_after, expected) in [(1, End::Untrusted("peer_changed")), (2, End::Closed)] {
            let mut peer = FakePeer::new(true);
            peer.changes_after = changes_after;
            let (mut host, app) = run_app(peer, KEY);
            let _ = host_handshake(&mut host, &KEY);
            assert_eq!(ask(&mut host, &Request::new(1, Req::Status {})), None);
            assert_eq!(app.join().unwrap(), (expected, 0));
        }
    }

    /// 인증 단계에서 답하지 않는 상대는 제한 시간 뒤 닫힙니다.
    #[test]
    fn silent_peer_times_out() {
        let started = Instant::now();
        let (host, app) = run_app(FakePeer::new(true), KEY);
        let (end, calls) = app.join().unwrap();
        assert!(matches!(end, End::Untrusted("auth_io" | "auth_timeout")));
        assert_eq!(calls, 0);
        assert!(started.elapsed() < Duration::from_secs(2));
        drop(host);
    }
}
