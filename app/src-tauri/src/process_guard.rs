//! 프로세스 보호.
//!
//! 앱 시작 직후, 비밀값이 메모리에 올라가기 전에 [`protect`]로 겁니다. 하나라도 걸지 못하면 앱을
//! 시작하지 않습니다.
//!
//! - **macOS**: `ptrace(PT_DENY_ATTACH)`. 디버거가 붙지 못하고, 디버거 아래에서 시작했으면 커널이
//!   프로세스를 끝냅니다. 개발 빌드(`pnpm tauri dev`)에도 겁니다. 출시 빌드와 같은 조건에서
//!   개발하려는 의도이고, 그래서 개발 중에도 lldb를 붙일 수 없습니다.
//! - **unix**: `RLIMIT_CORE`를 소프트·하드 모두 0으로 낮춰 코어 덤프를 끕니다. 하드 한도를 0으로
//!   두므로 이 프로세스는 다시 올리지 못합니다.
//! - **Windows**: `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`로 DLL을 System32에서만
//!   찾게 하고, 현재 사용자에게 종료·대기·제한된 조회만 남긴 보호된 프로세스 DACL을 걸어 메모리
//!   읽기·쓰기·덤프용 핸들을 열지 못하게 합니다. Windows 오류 보고(WER)는
//!   `SetErrorMode(SEM_NOGPFAULTERRORBOX)`로 이 프로세스에서 부르지 않게 하고,
//!   `WerAddExcludedApplication`으로 이 실행 파일 이름을 현재 사용자의 WER 대상에서 뺍니다.
//! - **모든 플랫폼**: panic 훅이 `abort` 대신 [`terminate`]로 곧바로 끝냅니다. 릴리스 빌드는
//!   `panic = "abort"`이고, abort는 macOS에서 SIGABRT로 ReportCrash를, Windows에서 `__fastfail`로
//!   WER을 부르기 때문입니다. 앱 코드에서 창 설정을 걸지 못했을 때도 abort 대신 [`terminate`]를
//!   씁니다.
//!
//! 이 앱 크레이트에서 `unsafe`가 있는 두 번째 파일입니다(첫째는 `webview2.rs`).
//!
//! # Security
//!
//! - **남는 한계**
//!   - Windows의 프로세스 소유자는 DACL을 다시 쓸 수 있으므로 같은 사용자 권한의 악성코드에는
//!     난이도만 높입니다. 관리자 권한(`SeDebugPrivilege`)은 막지 못합니다.
//!   - macOS의 `PT_DENY_ATTACH`는 `task_for_pid`를 막지 않습니다. 관리자 권한 없는 메모리 접근은
//!     서명과 Hardened Runtime(`get-task-allow` 없음, 6단계)이 막습니다.
//!   - Rust가 panic 밖에서 abort하는 경로(메모리 할당 실패, 스택 넘침)와 네이티브 코드의 크래시
//!     (SIGSEGV 등)는 panic 훅을 거치지 않습니다. macOS ReportCrash는 이때 스택과 레지스터를 담은
//!     보고서를 기기 안에 남깁니다(메모리 내용은 담지 않고, 보내는 것은 사용자가 분석 공유를 켰을
//!     때뿐). Windows는 위 두 WER 설정이 덮습니다.
//!   - WebView2 렌더러 프로세스(`msedgewebview2.exe`)는 이 설정 밖입니다.
//!   - macOS WKWebView의 WebContent·Networking 프로세스도 이 보호 밖입니다. launchd(XPC)가 띄우므로
//!     `RLIMIT_CORE`를 이어받지 않고 `PT_DENY_ATTACH`도 걸리지 않습니다. 화면에 보인 비밀값과 입력
//!     칸의 마스터 비밀번호는 그 프로세스 메모리에 있습니다. 잠글 때 WebView 창을 버리는 것이
//!     이 위험을 줄이고, 7단계 덤프 테스트 대상에 넣습니다.
//! - Windows 경로는 이 Mac에서 `cargo check --target x86_64-pc-windows-msvc`까지만 확인했습니다.
//!   실기기 확인은 나중에 합니다.
#![allow(unsafe_code)]

use std::io;

/// 보호를 걸지 못했거나 panic으로 끝낼 때의 종료 코드. Rust panic의 기본 종료 코드와 같습니다.
pub(crate) const EXIT_FAILED: i32 = 101;

/// 프로세스 보호를 모두 겁니다. 다른 일보다 먼저, 한 번 부릅니다.
///
/// # Errors
///
/// 하나라도 걸지 못하면 OS 오류를 돌려줍니다. 오류에는 경로를 넣지 않습니다.
pub(crate) fn protect() -> io::Result<()> {
    install_panic_hook();
    #[cfg(target_os = "macos")]
    deny_debugger_attach()?;
    #[cfg(unix)]
    disable_core_dumps()?;
    #[cfg(windows)]
    {
        win::restrict_dll_search()?;
        win::restrict_process_access()?;
        win::disable_error_reporting()?;
    }
    Ok(())
}

/// panic이 나면 abort하지 않고 곧바로 끝냅니다. 디버그 빌드에서만 기본 훅으로 panic 내용을
/// 표준 오류에 적습니다(릴리스는 아무것도 적지 않음). 끝내기 전의 정리(클립보드 비우기)는 앱을
/// 만든 뒤 이 훅을 감싸 겁니다(`lib.rs`).
fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if cfg!(debug_assertions) {
            default_hook(info);
        }
        terminate(EXIT_FAILED);
    }));
}

/// 정리 없이 곧바로 프로세스를 끝냅니다. abort와 달리 OS 크래시 보고를 부르지 않고,
/// `std::process::exit`와 달리 종료 처리기(atexit)를 돌리지 않습니다.
pub(crate) fn terminate(code: i32) -> ! {
    #[cfg(unix)]
    {
        // SAFETY: `_exit`는 인자 하나만 받고 돌아오지 않습니다. 어느 스레드에서 불러도 됩니다.
        unsafe { libc::_exit(code) }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, TerminateProcess};
        // SAFETY: `GetCurrentProcess`는 닫지 않아도 되는 가짜 핸들이고, 자기 프로세스에는 늘 종료
        // 권한이 있습니다. 성공하면 돌아오지 않습니다. 종료 코드는 비트를 그대로 넘깁니다.
        unsafe {
            TerminateProcess(GetCurrentProcess(), code.cast_unsigned());
        }
        // TerminateProcess가 실패했을 때만 닿습니다.
        std::process::abort()
    }
}

/// 디버거가 붙지 못하게 합니다(macOS `PT_DENY_ATTACH`).
#[cfg(target_os = "macos")]
fn deny_debugger_attach() -> io::Result<()> {
    // SAFETY: PT_DENY_ATTACH는 pid, addr, data를 쓰지 않습니다(ptrace(2)). 포인터는 null이고
    // 커널은 읽지 않습니다.
    let rc = unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// 코어 덤프 한도를 소프트·하드 모두 0으로 낮춥니다.
#[cfg(unix)]
fn disable_core_dumps() -> io::Result<()> {
    let zero = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `zero`는 호출 동안 살아 있는 `rlimit` 값이고 setrlimit는 읽기만 합니다.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
mod win {
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE};
    use windows_sys::Win32::Security::Authorization::{SE_KERNEL_OBJECT, SetSecurityInfo};
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAce, DACL_SECURITY_INFORMATION,
        GetLengthSid, GetTokenInformation, InitializeAcl, PROTECTED_DACL_SECURITY_INFORMATION,
        TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::System::Diagnostics::Debug::{
        GetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode,
    };
    use windows_sys::Win32::System::ErrorReporting::WerAddExcludedApplication;
    use windows_sys::Win32::System::LibraryLoader::{
        LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };

    /// 현재 사용자에게 남기는 프로세스 권한: 종료(작업 관리자), 끝나기를 기다림, 이름·경로 같은
    /// 제한된 조회. 메모리 읽기·쓰기(`PROCESS_VM_*`), 스레드 만들기, 핸들 복제, DACL 바꾸기는 주지
    /// 않습니다. DACL 바꾸기는 소유자에게 따로 남습니다(모듈 문서의 한계).
    const USER_PROCESS_ACCESS: u32 =
        PROCESS_TERMINATE | PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION;

    /// DLL을 System32에서만 찾습니다. 실행 파일 폴더와 현재 폴더에 놓인 같은 이름의 DLL을 읽지
    /// 않습니다.
    pub(super) fn restrict_dll_search() -> io::Result<()> {
        // SAFETY: 플래그 하나만 받습니다.
        if unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// 이 프로세스에 오류 보고(WER)를 부르지 않게 하고, 이 실행 파일을 현재 사용자의 WER
    /// 대상에서 뺍니다.
    pub(super) fn disable_error_reporting() -> io::Result<()> {
        // SAFETY: 두 함수 모두 플래그 값만 다룹니다. SetErrorMode는 이전 값을 돌려줄 뿐 실패하지
        // 않습니다.
        unsafe {
            SetErrorMode(GetErrorMode() | SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        }
        // WER은 제외 목록을 실행 파일 이름(확장자 포함)으로 비교하므로 전체 경로가 아닌 이름만
        // 넘깁니다. 레지스트리 값과 실제 제외는 실기기에서 확인합니다.
        let exe = std::env::current_exe()?;
        let name = exe.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        let mut wide: Vec<u16> = name.encode_wide().collect();
        if wide.contains(&0) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        wide.push(0);
        // SAFETY: `wide`는 이 함수가 가진, 끝에 0이 있는 UTF-16 버퍼이고 호출 동안 살아 있습니다.
        // 두 번째 인자 0(FALSE)은 현재 사용자 범위입니다.
        let hr = unsafe { WerAddExcludedApplication(wide.as_ptr(), 0) };
        if hr < 0 {
            return Err(io::Error::from_raw_os_error(hr));
        }
        Ok(())
    }

    /// 현재 사용자에게 [`USER_PROCESS_ACCESS`]만 주는 보호된(이어받지 않는) DACL을 이 프로세스에
    /// 겁니다. 이미 열린 핸들과 자기 프로세스의 가짜 핸들에는 영향이 없습니다.
    pub(super) fn restrict_process_access() -> io::Result<()> {
        let user = TokenUserBuf::current()?;
        let sid = user.sid();
        // SAFETY: `sid`는 `user` 버퍼 안의 올바른 SID이고 `user`가 이 함수 끝까지 살아 있습니다.
        let sid_len = unsafe { GetLengthSid(sid) } as usize;
        // ACL 머리 + ACE 하나(SidStart 4바이트 자리에 SID가 들어감). 마이크로소프트 문서의 계산식입니다.
        let acl_len =
            size_of::<ACL>() + size_of::<ACCESS_ALLOWED_ACE>() - size_of::<u32>() + sid_len;
        let mut acl_buf = vec![0u32; acl_len.div_ceil(size_of::<u32>())];
        let acl_cap = u32::try_from(acl_buf.len() * size_of::<u32>())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        let acl = acl_buf.as_mut_ptr().cast::<ACL>();
        // SAFETY: `acl`은 `acl_cap`바이트의 4바이트 정렬된 쓸 수 있는 버퍼(`acl_buf`)를 가리킵니다.
        if unsafe { InitializeAcl(acl, acl_cap, ACL_REVISION) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `acl`은 위에서 초기화했고 ACE 하나를 넣을 자리를 계산해 잡았습니다. `sid`는 올바른
        // SID이고 OS가 ACL 안으로 복사합니다.
        if unsafe { AddAccessAllowedAce(acl, ACL_REVISION, USER_PROCESS_ACCESS, sid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `GetCurrentProcess`는 자기 프로세스의 가짜 핸들(모든 권한)이고, `acl`은 위에서
        // 만든 올바른 ACL이며 호출 동안 살아 있습니다. 소유자·그룹·SACL은 바꾸지 않아 null입니다.
        let rc = unsafe {
            SetSecurityInfo(
                GetCurrentProcess(),
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                acl,
                ptr::null(),
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(rc.cast_signed()));
        }
        Ok(())
    }

    /// 프로세스 토큰 핸들. `Drop`에서 닫습니다.
    struct Token(HANDLE);

    impl Drop for Token {
        fn drop(&mut self) {
            // SAFETY: `OpenProcessToken`이 연 핸들이고 이 값만 가지므로 한 번만 닫습니다.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    /// 현재 프로세스 사용자의 `TOKEN_USER`를 담은 버퍼. `u64`로 잡아 구조체 정렬(8바이트)을
    /// 맞춥니다. `passvault-core`의 `storage/windows.rs`와 같은 방법입니다.
    struct TokenUserBuf(Vec<u64>);

    impl TokenUserBuf {
        /// 현재 프로세스 토큰에서 `TokenUser`를 읽습니다.
        fn current() -> io::Result<Self> {
            let mut handle: HANDLE = ptr::null_mut();
            // SAFETY: `GetCurrentProcess`는 닫지 않아도 되는 가짜 핸들을 돌려줍니다. `handle`은 쓸 수
            // 있는 지역 변수입니다.
            if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let token = Token(handle);
            let mut len = 0u32;
            // SAFETY: 길이를 묻는 호출입니다. 버퍼 포인터가 null이고 길이 0이라 아무것도 쓰지 않고
            // 필요한 길이만 `len`에 씁니다(이때 실패를 돌려주는 것이 정상입니다).
            unsafe {
                GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut len);
            }
            let words = (len as usize).div_ceil(size_of::<u64>());
            if words == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut buf = vec![0u64; words];
            let cap = u32::try_from(words * size_of::<u64>())
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
            // SAFETY: `buf`는 `cap`바이트의 쓸 수 있는 버퍼이고 8바이트 정렬이라 `TOKEN_USER`를 둘 수
            // 있습니다. OS는 `cap`바이트 안에만 씁니다.
            let ok = unsafe {
                GetTokenInformation(token.0, TokenUser, buf.as_mut_ptr().cast(), cap, &mut len)
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            if (len as usize) < size_of::<TOKEN_USER>() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            Ok(Self(buf))
        }

        /// 사용자 SID. 이 버퍼 안을 가리키므로 버퍼가 살아 있는 동안만 씁니다.
        fn sid(&self) -> *mut core::ffi::c_void {
            // SAFETY: `current`가 버퍼 앞에 `TOKEN_USER`가 있음을 확인했고(길이), 버퍼는 8바이트
            // 정렬입니다. 구조체를 복사해 읽기만 합니다.
            let user = unsafe { self.0.as_ptr().cast::<TOKEN_USER>().read() };
            user.User.Sid
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn core_dump_limit_is_zero_after_disable() {
        super::disable_core_dumps().unwrap();
        let mut limit = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        // SAFETY: `limit`은 쓸 수 있는 지역 변수이고 getrlimit는 거기에만 씁니다.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) }, 0);
        assert_eq!((limit.rlim_cur, limit.rlim_max), (0, 0));
        // 하드 한도가 0이라 다시 올리지 못합니다.
        let raise = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        // SAFETY: `raise`는 호출 동안 살아 있는 값이고 setrlimit는 읽기만 합니다.
        assert_ne!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raise) }, 0);
    }
}
