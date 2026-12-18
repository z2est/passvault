//! passvault-host: 크롬 Native Messaging 호스트.
//!
//! 확장 팝업이 연 포트 하나마다 Chrome이 이 프로세스 하나를 띄웁니다. 표준 입출력의 확장 메시지를
//! 해석·검증해 앱 소켓으로 중계하고, 앱의 서명과 토큰 질문-응답을 확인합니다. 볼트를 열지 않고
//! 비밀값을 다루지 않습니다.
//!
//! macOS만 구현합니다. Windows 판은 아직 만들지 않았습니다. 다른 대상에서는 아무것도 하지 않고 끝납니다.

#[cfg(all(test, unix))]
mod fake_app;
#[cfg(target_os = "macos")]
mod macos;
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod relay;

fn main() {
    #[cfg(target_os = "macos")]
    run_macos();
}

#[cfg(target_os = "macos")]
fn run_macos() {
    // 토큰을 잠깐 들고 있으므로 다른 일보다 먼저 프로세스를 보호합니다.
    if macos::protect().is_err() {
        macos::diagnose("process_guard");
        macos::terminate(macos::EXIT_FAILED);
    }
    if !relay::caller_allowed(std::env::args_os().nth(1)) {
        macos::diagnose("caller");
        return;
    }
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut relay = relay::Relay::new(macos::MacOs::new());
    relay.run(&mut stdin.lock(), &mut stdout.lock());
}
