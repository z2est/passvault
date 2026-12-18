//! 확장(표준 입출력) ↔ 앱(소켓) 중계.
//!
//! OS에 닿는 일(소켓 연결, 상대 audit token, 서명 확인, 토큰 파일, 앱 열기)은 [`Os`]로 받습니다. 그래서
//! 순서와 판단은 이 모듈 하나에 있고, 테스트는 가짜 앱(`fake_app`)으로 같은 코드를 돌립니다.
//!
//! # 순서
//!
//! 1. 확장 틀을 하나 읽어 [`RequestGate`]로 해석합니다. 받을 수 없으면 오류 응답을 쓰고 다음 틀을 읽습니다.
//! 2. `open_app`은 앱에 묻지 않고 [`Os::open_app`]으로 처리합니다.
//! 3. 그 밖은 앱 연결이 없으면 연결합니다: 처음 확인(`T0`, 서명) → 토큰 → 질문-응답(2초) → 인증 직후
//!    확인. 실패하면 `app_offline`·`app_untrusted`로 답하고 다음 요청에서 다시 연결합니다(팝업이 "앱 열기"
//!    뒤 `status`를 다시 묻는 경우, 1.2).
//! 4. 해석한 요청을 다시 직렬화해 보내고, 응답 틀을 읽을 때마다 상대 token을 `T0`와 비교한 뒤 해석합니다.
//!    연결된 뒤 실패하면 그 요청에 오류로 답하고 끝납니다.
//! 5. 표준 입력이 틀 경계에서 끝나면(Chrome이 포트를 닫음) 끝납니다. 확장 틀이 상한을 넘거나 잘리면
//!    응답 없이 끝납니다.

use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use passvault_host::auth::{AuthKey, HostAuth};
use passvault_host::frame::{
    Frame, FrameError, NM_INBOUND, NM_OUTBOUND, SOCKET_AUTH, SOCKET_REQUEST, SOCKET_RESPONSE,
};
use passvault_host::identity::extension_origin;
use passvault_host::protocol::{
    ErrorBody, ErrorCode, OkBody, OpenAppOk, Req, Request, RequestGate, Response, True,
    decode_reply,
};

/// 상대 프로세스의 audit token(`audit_token_t`, 32바이트). 처음 값과 바이트로 비교합니다.
pub(crate) type PeerToken = [u8; 32];

/// 인증 단계(처음 확인부터 질문-응답까지) 전체의 제한 시간.
pub(crate) const AUTH_TIMEOUT: Duration = Duration::from_secs(2);

/// 인증 뒤 앱의 응답 하나를 기다리는 시간. 넘으면 `app_offline`으로 답하고 끝냅니다. 답하지 않는 앱에 묶여
/// Chrome이 포트를 닫은 뒤에도 남지 않게 합니다. 앱은 확인이 필요한 복사도 곧바로 답하므로
/// 정상이면 닿지 않는 값입니다.
pub(crate) const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);

/// 중계가 OS에 맡기는 일.
pub(crate) trait Os {
    /// 앱과의 연결.
    type Stream: Read + Write;

    /// 앱 소켓에 연결합니다. 실패하면 `app_offline`입니다.
    fn connect(&self) -> io::Result<Self::Stream>;

    /// 지금 상대의 audit token을 묻습니다. 물을 수 없으면 `None`입니다.
    fn peer_token(&self, stream: &Self::Stream) -> Option<PeerToken>;

    /// 처음 확인: 상대의 유효 사용자 ID와 코드 서명.
    fn verify_app(&self, token: &PeerToken) -> bool;

    /// 토큰 파일을 읽습니다. 확인을 통과한 뒤에만 부릅니다.
    fn read_token(&self) -> Option<AuthKey>;

    /// 다음 읽기·쓰기의 제한 시간. `None`이면 제한이 없습니다.
    fn set_timeout(&self, stream: &Self::Stream, timeout: Option<Duration>) -> io::Result<()>;

    /// 자기 번들의 서명을 확인하고 앱을 엽니다.
    fn open_app(&self) -> bool;

    /// 실패 종류 하나를 진단으로 남깁니다(표준 오류). 값을 담지 않습니다.
    fn diagnose(&self, kind: &'static str);
}

/// 첫 인자(Chrome이 넘기는 호출자 출처)가 고정한 확장인지 봅니다. 보안 경계가 아니라 잘못된 등록을
/// 일찍 잡는 장치입니다.
pub(crate) fn caller_allowed(first: Option<std::ffi::OsString>) -> bool {
    first.is_some_and(|first| first == *extension_origin())
}

/// 인증을 마친 앱 연결과 처음 확인의 audit token `T0`.
struct AppConn<S> {
    stream: S,
    first: PeerToken,
}

/// 요청 하나를 처리한 뒤 계속할지.
enum Next {
    Continue,
    Exit,
}

/// 확장 포트 하나의 중계(1.3: 포트 하나, 호스트 프로세스 하나, 앱 연결 하나).
pub(crate) struct Relay<O: Os> {
    os: O,
    gate: RequestGate,
    app: Option<AppConn<O::Stream>>,
    auth_timeout: Duration,
}

impl<O: Os> Relay<O> {
    pub(crate) fn new(os: O) -> Self {
        Self::with_auth_timeout(os, AUTH_TIMEOUT)
    }

    /// 인증 제한 시간을 정해 만듭니다. 시험에서 짧게 줄 때만 씁니다.
    pub(crate) fn with_auth_timeout(os: O, auth_timeout: Duration) -> Self {
        Self {
            os,
            gate: RequestGate::new(),
            app: None,
            auth_timeout,
        }
    }

    /// 표준 입력이 끝나거나 앱 연결이 끊길 때까지 중계합니다.
    pub(crate) fn run<R: Read, W: Write>(&mut self, input: &mut R, output: &mut W) {
        loop {
            let frame = match NM_INBOUND.read(input) {
                Ok(Some(frame)) => frame,
                Ok(None) => return,
                Err(_) => return self.os.diagnose("extension_frame"),
            };
            let (response, next) = match self.gate.accept(&frame) {
                Ok(request) => self.handle(&request),
                Err(rejected) => (rejected, Next::Continue),
            };
            drop(frame);
            if NM_OUTBOUND.write(output, &response.encode()).is_err() {
                return self.os.diagnose("extension_write");
            }
            if let Next::Exit = next {
                return;
            }
        }
    }

    fn handle(&mut self, request: &Request) -> (Response, Next) {
        let fail = |code| Response::error(request.id, ErrorBody::new(code));
        if let Req::OpenApp {} = request.req {
            let response = if self.os.open_app() {
                Response::ok(request.id, OkBody::OpenApp(OpenAppOk { opened: True }))
            } else {
                self.os.diagnose("app_launch_failed");
                fail(ErrorCode::AppLaunchFailed)
            };
            return (response, Next::Continue);
        }
        let conn = match self.app.take() {
            Some(conn) => conn,
            None => match self.connect() {
                Ok(conn) => conn,
                Err(code) => return (fail(code), Next::Continue),
            },
        };
        let conn = self.app.insert(conn);
        match Self::forward(&self.os, conn, request) {
            Ok(response) => (response, Next::Continue),
            Err(code) => {
                self.app = None;
                (fail(code), Next::Exit)
            }
        }
    }

    /// 앱에 연결하고 확인합니다(3.2의 1~4번). 실패한 연결은 버려 닫힙니다.
    fn connect(&self) -> Result<AppConn<O::Stream>, ErrorCode> {
        let started = Instant::now();
        let mut stream = self.os.connect().map_err(|_| {
            self.os.diagnose("app_offline");
            ErrorCode::AppOffline
        })?;
        let untrusted = |kind| {
            self.os.diagnose(kind);
            ErrorCode::AppUntrusted
        };
        // 처음 확인: 상대가 아무것도 보내기 전에 서명을 봅니다. 통과하기 전에는 읽지도 쓰지도 않습니다.
        let first = self
            .os
            .peer_token(&stream)
            .ok_or_else(|| untrusted("peer_token"))?;
        if !self.os.verify_app(&first) {
            return Err(untrusted("app_signature"));
        }
        let key = self
            .os
            .read_token()
            .ok_or_else(|| untrusted("token_file"))?;
        self.arm(&stream, started)
            .ok_or_else(|| untrusted("auth_timeout"))?;
        let m1 = read_frame(&mut stream).ok_or_else(|| untrusted("auth_read"))?;
        let (auth, m2) = HostAuth::respond(&key, &m1).map_err(|_| untrusted("auth"))?;
        drop(key);
        self.arm(&stream, started)
            .ok_or_else(|| untrusted("auth_timeout"))?;
        SOCKET_AUTH
            .write(&mut stream, &m2)
            .map_err(|_| untrusted("auth_write"))?;
        self.arm(&stream, started)
            .ok_or_else(|| untrusted("auth_timeout"))?;
        let m3 = read_frame(&mut stream).ok_or_else(|| untrusted("auth_read"))?;
        auth.confirm(&m3).map_err(|_| untrusted("auth"))?;
        // 인증 직후 확인: 질문-응답 동안 소켓을 쓴 것이 처음 확인한 프로세스인지 봅니다.
        if self.os.peer_token(&stream) != Some(first) {
            return Err(untrusted("peer_changed"));
        }
        // 인증 뒤에는 응답 기다림 제한으로 바꿉니다. 바꾸지 못하는 것은 상대 탓이 아닌 이 기기의 실패입니다.
        self.os
            .set_timeout(&stream, Some(RESPONSE_TIMEOUT))
            .map_err(|_| {
                self.os.diagnose("socket_timeout");
                ErrorCode::Internal
            })?;
        Ok(AppConn { stream, first })
    }

    /// 다음 인증 틀 하나의 제한 시간을 인증 단계에 남은 시간으로 겁니다. 다 썼으면 `None`입니다.
    fn arm(&self, stream: &O::Stream, started: Instant) -> Option<()> {
        let left = self
            .auth_timeout
            .checked_sub(started.elapsed())
            .filter(|left| !left.is_zero())?;
        self.os.set_timeout(stream, Some(left)).ok()
    }

    /// 요청 하나를 앱에 보내고 답을 받습니다. 실패하면 호출한 쪽이 연결을 버립니다.
    fn forward(
        os: &O,
        conn: &mut AppConn<O::Stream>,
        request: &Request,
    ) -> Result<Response, ErrorCode> {
        let fail = |kind, code| {
            os.diagnose(kind);
            code
        };
        // 받은 바이트가 아니라 해석한 값을 다시 직렬화해 보냅니다.
        let bytes = request
            .encode()
            .map_err(|_| fail("request_encode", ErrorCode::Internal))?;
        SOCKET_REQUEST
            .write(&mut conn.stream, &bytes)
            .map_err(|_| fail("app_write", ErrorCode::AppOffline))?;
        drop(bytes);
        let frame = match SOCKET_RESPONSE.read(&mut conn.stream) {
            Ok(Some(frame)) => frame,
            Ok(None) | Err(FrameError::Truncated | FrameError::Io(_)) => {
                return Err(fail("app_closed", ErrorCode::AppOffline));
            }
            Err(_) => return Err(fail("app_frame", ErrorCode::AppUntrusted)),
        };
        // 틀마다 확인: 이 틀을 쓴 것이 처음 확인한 프로세스인지 봅니다. 다르면 틀을 쓰지 않습니다.
        if os.peer_token(&conn.stream) != Some(conn.first) {
            return Err(fail("peer_changed", ErrorCode::AppUntrusted));
        }
        // 인증을 마친 앱이 규칙에 맞지 않는 답을 보낸 것은 앱의 버그로 봅니다.
        decode_reply(&frame, request).map_err(|_| fail("app_reply", ErrorCode::Internal))
    }
}

/// 질문-응답 틀 하나. 틀 경계의 끝도 실패입니다.
fn read_frame<S: Read>(stream: &mut S) -> Option<Frame> {
    SOCKET_AUTH.read(stream).ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_fixed_extension_may_call() {
        let allowed = |first: &str| caller_allowed(Some(first.into()));
        assert!(allowed(&extension_origin()));
        assert!(!allowed(
            "chrome-extension://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/"
        ));
        assert!(!allowed(extension_origin().trim_end_matches('/')));
        assert!(!allowed(""));
        assert!(!caller_allowed(None));
    }
}
