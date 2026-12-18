//! macOS OS 호출. OS 호출 모듈이라 `unsafe`를 둡니다.
//!
//! - 프로세스 보호: `PT_DENY_ATTACH`, `RLIMIT_CORE=0`, panic이면 abort 대신 곧바로 끝냄(앱
//!   `process_guard.rs`와 같은 일, 7.2).
//! - 홈 폴더: 환경변수 `HOME`이 아니라 `getpwuid_r(getuid())`. 끝에서 끝까지 테스트 빌드(`e2e-home` 기능)만
//!   테스트용 HOME을 받습니다([`home`]).
//! - 상대 확인: `getsockopt(LOCAL_PEERTOKEN)`으로 audit token, `audit_token_to_euid`(libbsm), 그 token으로
//!   `SecCodeCopyGuestWithAttributes` → `SecCodeCheckValidity`.
//! - 요구 조건: 자기 서명에 팀 ID가 있으면 배포판(팀 ID·식별자), 없으면 같은 폴더 앱 실행 파일의
//!   cdhash. 요구 조건을 바꾸는 설정·환경변수·인자는 없습니다.
//! - 토큰: `ext/token`을 링크를 따르지 않고(`O_NOFOLLOW`) 막히지 않게(`O_NONBLOCK`, FIFO 대비) 열어 일반
//!   파일이고 32바이트이며 소유자가 현재 사용자이고 0600일 때만 받습니다. 그 위 `PassVault/`와 `ext/`도 링크가 아닌
//!   폴더이고 소유자가 현재 사용자여야 합니다.
//! - 앱 열기: 자기 실행 파일이 든 `.app` 번들의 서명을 3.4 요구 조건으로 확인하고
//!   `NSWorkspace openApplicationAtURL:configuration:completionHandler:`(`activates = YES`)로 엽니다.
//!   외부 프로그램을 실행하지 않습니다.
//!
//! # Security
//!
//! - audit token은 물은 순간 상대 소켓을 마지막으로 쓴 프로세스의 것입니다. 그래서 처음, 인증 직후,
//!   틀마다 묻고 처음 값과 32바이트를 비교합니다(`relay`). 남는 틈은 3.5입니다.
//! - 진단은 표준 오류에 종류만 씁니다. 경로, 토큰, OS 오류 문구를 쓰지 않습니다.
#![allow(unsafe_code)]

use std::ffi::{CStr, OsStr};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::ptr::{self, NonNull};
use std::time::Duration;

use objc2_app_kit::{NSWorkspace, NSWorkspaceOpenConfiguration};
use objc2_core_foundation::{CFData, CFDictionary, CFRetained, CFString, CFType, CFURL};
use objc2_foundation::NSURL;
use objc2_security::{
    SecCSFlags, SecCode, SecRequirement, SecStaticCode, kSecCSSigningInformation,
    kSecCodeInfoTeamIdentifier, kSecCodeInfoUnique, kSecGuestAttributeAudit,
};
use passvault_host::auth::{AuthKey, TOKEN_LEN};
use passvault_host::identity::{
    APP_EXECUTABLE, APP_IDENTIFIER, EXT_DIR, SOCKET_FILE, TOKEN_FILE, VAULT_FOLDER, requirement,
};
use zeroize::Zeroizing;

use crate::relay::{Os, PeerToken};

/// 보호를 걸지 못했거나 panic으로 끝낼 때의 종료 코드(앱 `process_guard`와 같음).
pub(crate) const EXIT_FAILED: i32 = 101;

/// 홈 폴더 아래 앱 데이터 폴더(`~/Library/Application Support`). 볼트 폴더는 그 안의
/// [`VAULT_FOLDER`]입니다.
const APP_SUPPORT: &str = "Library/Application Support";

// ---------------------------------------------------------------------------------------------
// 프로세스 보호

/// 프로세스 보호를 겁니다. 다른 일보다 먼저 부르고, 실패하면 아무것도 하지 않고 끝납니다.
pub(crate) fn protect() -> io::Result<()> {
    std::panic::set_hook(Box::new(|_| terminate(EXIT_FAILED)));
    // SAFETY: PT_DENY_ATTACH는 pid, addr, data를 쓰지 않습니다(ptrace(2)). 포인터는 null입니다.
    if unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, ptr::null_mut(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let zero = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `zero`는 호출 동안 살아 있는 값이고 setrlimit는 읽기만 합니다.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// 정리 없이 곧바로 끝냅니다. abort와 달리 크래시 보고(ReportCrash)를 부르지 않습니다.
pub(crate) fn terminate(code: i32) -> ! {
    // SAFETY: `_exit`는 인자 하나만 받고 돌아오지 않습니다.
    unsafe { libc::_exit(code) }
}

/// 진단 한 줄(종류만)을 표준 오류에 씁니다. 표준 오류는 Chrome이 받습니다.
pub(crate) fn diagnose(kind: &str) {
    let _ = writeln!(io::stderr(), "passvault-host: {kind}");
}

// ---------------------------------------------------------------------------------------------
// 경로

/// 앱 소켓과 토큰을 찾는 홈 폴더. 사용자 데이터베이스의 홈입니다(환경변수 `HOME`을 보지 않음).
#[cfg(not(feature = "e2e-home"))]
fn home() -> Option<PathBuf> {
    home_dir()
}

/// 끝에서 끝까지 테스트 빌드(`e2e-home` 기능)만: 환경변수 `PASSVAULT_E2E_HOME`의 절대 경로입니다. 없으면 홈이 없는
/// 것으로 보고(늘 `app_offline`) 사용자 홈으로 돌아가지 않습니다. 배포 빌드에는 이 함수가 없습니다(Cargo.toml).
#[cfg(feature = "e2e-home")]
fn home() -> Option<PathBuf> {
    std::env::var_os("PASSVAULT_E2E_HOME")
        .map(PathBuf::from)
        .filter(|home| home.is_absolute())
}

/// 현재 사용자의 홈 폴더(`getpwuid_r(getuid())`, 3.1).
#[cfg_attr(feature = "e2e-home", allow(dead_code))]
fn home_dir() -> Option<PathBuf> {
    let mut len = 1024usize;
    loop {
        let mut buf = vec![0u8; len];
        // SAFETY: passwd는 0으로 채운 C 구조체이고 getpwuid_r가 채웁니다.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut out: *mut libc::passwd = ptr::null_mut();
        // SAFETY: 모든 포인터는 이 함수의 지역 값을 가리키고 호출 동안 살아 있습니다. buf의 길이를 함께
        // 넘깁니다.
        let rc = unsafe {
            libc::getpwuid_r(
                libc::getuid(),
                &mut pwd,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut out,
            )
        };
        if rc == libc::ERANGE && len < 1 << 20 {
            len *= 4;
            continue;
        }
        if rc != 0 || out.is_null() || pwd.pw_dir.is_null() {
            return None;
        }
        // SAFETY: 성공하면 pw_dir은 buf 안의 NUL로 끝나는 문자열을 가리킵니다. buf가 살아 있는 동안
        // 복사합니다.
        let dir = unsafe { CStr::from_ptr(pwd.pw_dir) };
        let dir = PathBuf::from(OsStr::from_bytes(dir.to_bytes()));
        return dir.is_absolute().then_some(dir);
    }
}

/// 호스트 실행 파일이 든 폴더. 번들이면 `PassVault.app/Contents/MacOS`, 개발 빌드면 `target/<프로필>`.
fn exe_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()?
        .parent()
        .map(Path::to_path_buf)
}

/// 호스트가 든 `.app` 번들(`<번들>/Contents/MacOS/passvault-host`). 번들 밖(개발 빌드)이면 `None`.
fn own_bundle() -> Option<PathBuf> {
    let macos = exe_dir()?;
    let contents = macos.parent()?;
    let bundle = contents.parent()?;
    let is_bundle = macos.file_name() == Some(OsStr::new("MacOS"))
        && contents.file_name() == Some(OsStr::new("Contents"))
        && bundle.extension() == Some(OsStr::new("app"));
    is_bundle.then(|| bundle.to_path_buf())
}

// ---------------------------------------------------------------------------------------------
// 코드 서명

/// OSStatus 0(`errSecSuccess`).
const SUCCESS: i32 = 0;

/// `SecCodeCopySigningInformation`의 결과에서 값 하나를 꺼냅니다.
fn signing_value(code: &SecStaticCode, flags: u32, key: &CFString) -> Option<CFRetained<CFType>> {
    let mut info: *const CFDictionary = ptr::null();
    // SAFETY: code는 살아 있는 SecStaticCode이고 info는 결과를 받을 지역 포인터입니다. 성공하면 +1 참조가
    // 들어옵니다(Copy 규칙).
    let status = unsafe {
        SecCode::copy_signing_information(code, SecCSFlags(flags), NonNull::from(&mut info))
    };
    if status != SUCCESS {
        return None;
    }
    let info = NonNull::new(info.cast_mut())?;
    // SAFETY: 위 호출이 넘긴 +1 참조를 한 번만 넘겨받습니다. 서명 정보 사전의 키는 CFString입니다
    // (SecCode.h kSecCodeInfo*).
    let info: CFRetained<CFDictionary<CFString, CFType>> =
        unsafe { CFRetained::cast_unchecked(CFRetained::from_raw(info)) };
    info.get(key)
}

/// 자기 서명의 팀 ID. 배포판(Developer ID)만 있습니다(빌드 종류 판단).
fn own_team_id() -> Option<String> {
    let mut code: *mut SecCode = ptr::null_mut();
    // SAFETY: code는 결과를 받을 지역 포인터입니다. 성공하면 +1 참조가 들어옵니다.
    let status = unsafe { SecCode::copy_self(SecCSFlags(0), NonNull::from(&mut code)) };
    if status != SUCCESS {
        return None;
    }
    // SAFETY: 위 호출이 넘긴 +1 참조를 한 번만 넘겨받습니다.
    let code = unsafe { CFRetained::from_raw(NonNull::new(code)?) };
    // SAFETY: SecCodeRef는 SecStaticCodeRef를 받는 함수에 그대로 넘길 수 있는 같은 CF 타입입니다
    // (SecCode.h `SecCodeCopySigningInformation`: "a SecCode or SecStaticCode").
    let as_static: &SecStaticCode = unsafe { &*ptr::from_ref::<SecCode>(&code).cast() };
    // SAFETY: Security 프레임워크가 내보내는 상수 CFString입니다.
    let key = unsafe { kSecCodeInfoTeamIdentifier };
    let team = signing_value(as_static, kSecCSSigningInformation, key)?;
    Some(team.downcast::<CFString>().ok()?.to_string())
}

/// 경로의 정적 코드 객체.
fn static_code(path: &Path) -> Option<CFRetained<SecStaticCode>> {
    let url = CFURL::from_file_path(path)?;
    let mut code: *const SecStaticCode = ptr::null();
    // SAFETY: url은 살아 있는 CFURL이고 code는 결과를 받을 지역 포인터입니다.
    let status =
        unsafe { SecStaticCode::create_with_path(&url, SecCSFlags(0), NonNull::from(&mut code)) };
    if status != SUCCESS {
        return None;
    }
    // SAFETY: 위 호출이 넘긴 +1 참조를 한 번만 넘겨받습니다.
    Some(unsafe { CFRetained::from_raw(NonNull::new(code.cast_mut())?) })
}

/// 실행 파일의 cdhash(`kSecCodeInfoUnique`, ad-hoc·개발 빌드).
fn cdhash(path: &Path) -> Option<Vec<u8>> {
    let code = static_code(path)?;
    // SAFETY: Security 프레임워크가 내보내는 상수 CFString입니다.
    let key = unsafe { kSecCodeInfoUnique };
    let hash = signing_value(&code, 0, key)?
        .downcast::<CFData>()
        .ok()?
        .to_vec();
    (!hash.is_empty()).then_some(hash)
}

/// 앱에 요구하는 조건. 배포판은 팀 ID·식별자, 그 밖은 같은 폴더 앱 실행 파일의 cdhash.
fn app_requirement() -> Option<CFRetained<SecRequirement>> {
    let text = if own_team_id().is_some() {
        requirement(APP_IDENTIFIER, None)
    } else {
        requirement(
            APP_IDENTIFIER,
            Some(&cdhash(&exe_dir()?.join(APP_EXECUTABLE))?),
        )
    };
    compile_requirement(&text)
}

/// 요구 조건 글을 `SecRequirement`로 만듭니다.
fn compile_requirement(text: &str) -> Option<CFRetained<SecRequirement>> {
    let text = CFString::from_str(text);
    let mut req: *mut SecRequirement = ptr::null_mut();
    // SAFETY: text는 살아 있는 CFString이고 req는 결과를 받을 지역 포인터입니다.
    let status = unsafe {
        SecRequirement::create_with_string(&text, SecCSFlags(0), NonNull::from(&mut req))
    };
    if status != SUCCESS {
        return None;
    }
    // SAFETY: 위 호출이 넘긴 +1 참조를 한 번만 넘겨받습니다.
    Some(unsafe { CFRetained::from_raw(NonNull::new(req)?) })
}

#[link(name = "bsm", kind = "dylib")]
unsafe extern "C" {
    /// `bsm/libbsm.h`. audit token의 유효 사용자 ID.
    fn audit_token_to_euid(token: AuditToken) -> libc::uid_t;
}

/// `audit_token_t`(`unsigned int val[8]`).
#[repr(C)]
#[derive(Clone, Copy)]
struct AuditToken([u32; 8]);

impl AuditToken {
    fn from_bytes(bytes: &PeerToken) -> Self {
        let mut val = [0u32; 8];
        for (word, chunk) in val.iter_mut().zip(bytes.as_chunks::<4>().0) {
            *word = u32::from_ne_bytes(*chunk);
        }
        Self(val)
    }
}

/// 상대의 audit token.
fn peer_token(stream: &UnixStream) -> Option<PeerToken> {
    let mut token: PeerToken = [0; 32];
    let mut len = token.len() as libc::socklen_t;
    // SAFETY: token은 audit_token_t(32바이트) 크기의 지역 버퍼이고 len이 그 크기입니다. 커널은 바이트로
    // 복사하므로 정렬이 필요 없습니다. fd는 stream이 가진 열린 소켓입니다.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERTOKEN,
            token.as_mut_ptr().cast(),
            &mut len,
        )
    };
    (rc == 0 && len as usize == token.len()).then_some(token)
}

/// 처음 확인: euid가 현재 사용자이고 코드 서명이 서명 요구 조건을 만족하는지.
fn verify_app(token: &PeerToken) -> bool {
    app_requirement().is_some_and(|requirement| verify_peer(token, &requirement))
}

/// audit token의 euid가 현재 사용자이고, 그 프로세스의 동적 코드가 `requirement`를 만족하는지.
fn verify_peer(token: &PeerToken, requirement: &SecRequirement) -> bool {
    let audit = AuditToken::from_bytes(token);
    // SAFETY: 값으로 넘기는 audit_token_t이고 함수는 읽기만 합니다. getuid는 실패하지 않습니다.
    if unsafe { audit_token_to_euid(audit) != libc::getuid() } {
        return false;
    }
    let data = CFData::from_bytes(token);
    // SAFETY: Security 프레임워크가 내보내는 상수 CFString입니다.
    let key: &CFString = unsafe { kSecGuestAttributeAudit };
    let value: &CFType = &data;
    let attributes = CFDictionary::from_slices(&[key], &[value]);
    let mut code: *mut SecCode = ptr::null_mut();
    // SAFETY: attributes는 살아 있는 사전이고 code는 결과를 받을 지역 포인터입니다. host가 None이면
    // 시스템 커널이 호스트입니다.
    let status = unsafe {
        SecCode::copy_guest_with_attributes(
            None,
            Some(attributes.as_ref()),
            SecCSFlags(0),
            NonNull::from(&mut code),
        )
    };
    if status != SUCCESS {
        return false;
    }
    let Some(code) = NonNull::new(code) else {
        return false;
    };
    // SAFETY: 위 호출이 넘긴 +1 참조를 한 번만 넘겨받습니다.
    let code = unsafe { CFRetained::from_raw(code) };
    // SAFETY: code와 requirement는 살아 있는 CF 객체입니다. 동적 검사라 실행 중 메모리도 봅니다.
    unsafe { code.check_validity(SecCSFlags(0), Some(requirement)) == SUCCESS }
}

// ---------------------------------------------------------------------------------------------
// 토큰

/// 링크가 아닌 폴더이고 소유자가 `uid`인지(`lstat`).
fn own_dir(path: &Path, uid: libc::uid_t) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir() && meta.uid() == uid)
}

/// `ext/token`: 링크가 아닌 일반 파일이고 정확히 32바이트이며 소유자가 현재 사용자이고 0600일 때만 받습니다. 그 위
/// 볼트 폴더와 `ext/`도 링크가 아닌 현재 사용자의 폴더여야 합니다. 읽은 버퍼는 지웁니다.
fn read_token(path: &Path) -> Option<AuthKey> {
    // SAFETY: getuid는 인자가 없고 실패하지 않습니다.
    let uid = unsafe { libc::getuid() };
    let ext = path.parent()?;
    if !own_dir(ext.parent()?, uid) || !own_dir(ext, uid) {
        return None;
    }
    // O_NONBLOCK: FIFO여도 열 때 막히지 않습니다. 일반 파일이 아니면 아래에서 거부합니다.
    let mut file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file()
        || meta.size() != TOKEN_LEN as u64
        || meta.uid() != uid
        || meta.mode() & 0o777 != 0o600
    {
        return None;
    }
    let mut buf = Zeroizing::new([0u8; TOKEN_LEN]);
    file.read_exact(&mut *buf).ok()?;
    AuthKey::from_bytes(&*buf).ok()
}

// ---------------------------------------------------------------------------------------------
// 앱 열기

/// 자기 번들의 서명을 앱 요구 조건으로 확인하고 엽니다. 번들 밖(개발 빌드)이면 `false`.
fn open_app() -> bool {
    let Some(bundle) = own_bundle() else {
        return false;
    };
    let (Some(code), Some(requirement)) = (static_code(&bundle), app_requirement()) else {
        return false;
    };
    // SAFETY: code와 requirement는 살아 있는 CF 객체입니다. 번들 전체(봉인된 자원 포함)를 봅니다.
    if unsafe { code.check_validity(SecCSFlags(0), Some(&requirement)) } != SUCCESS {
        return false;
    }
    let Some(url) = NSURL::from_directory_path(&bundle) else {
        return false;
    };
    let workspace = NSWorkspace::sharedWorkspace();
    let config = NSWorkspaceOpenConfiguration::configuration();
    config.setActivates(true);
    // 이미 실행 중이면 앞으로 가져옵니다. 열기는 비동기이고, 완료 알림을 기다리지 않습니다(팝업이
    // `status`를 다시 물어 결과를 봄, 1.2).
    workspace.openApplicationAtURL_configuration_completionHandler(&url, &config, None);
    true
}

// ---------------------------------------------------------------------------------------------
// Os 구현

/// 실제 macOS.
pub(crate) struct MacOs {
    /// `~/Library/Application Support/PassVault/ext`. 홈 폴더를 찾지 못하면 `None`(늘 `app_offline`).
    ext_dir: Option<PathBuf>,
}

impl MacOs {
    pub(crate) fn new() -> Self {
        Self {
            ext_dir: home().map(|home| home.join(APP_SUPPORT).join(VAULT_FOLDER).join(EXT_DIR)),
        }
    }
}

impl Os for MacOs {
    type Stream = UnixStream;

    fn connect(&self) -> io::Result<UnixStream> {
        let dir = self.ext_dir.as_ref().ok_or(io::ErrorKind::NotFound)?;
        // 경로가 sun_path 상한을 넘으면 표준 라이브러리가 InvalidInput으로 거부합니다.
        UnixStream::connect(dir.join(SOCKET_FILE))
    }

    fn peer_token(&self, stream: &UnixStream) -> Option<PeerToken> {
        peer_token(stream)
    }

    fn verify_app(&self, token: &PeerToken) -> bool {
        verify_app(token)
    }

    fn read_token(&self) -> Option<AuthKey> {
        read_token(&self.ext_dir.as_ref()?.join(TOKEN_FILE))
    }

    fn set_timeout(&self, stream: &UnixStream, timeout: Option<Duration>) -> io::Result<()> {
        stream.set_read_timeout(timeout)?;
        stream.set_write_timeout(timeout)
    }

    fn open_app(&self) -> bool {
        open_app()
    }

    fn diagnose(&self, kind: &'static str) {
        diagnose(kind);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn home_dir_comes_from_the_user_database() {
        let home = home_dir().expect("home");
        assert!(home.is_absolute());
    }

    /// 토큰은 링크가 아닌 일반 파일, 32바이트, 현재 사용자 소유, 0600이어야 하고, 그 위 볼트 폴더와 `ext/`도 링크가
    /// 아닌 현재 사용자의 폴더여야 합니다.
    #[test]
    fn token_file_must_be_a_private_regular_32_byte_file() {
        use std::os::unix::fs::PermissionsExt;

        let root =
            std::env::temp_dir().join(format!("passvault-host-token-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let ext = root.join("PassVault/ext");
        std::fs::create_dir_all(&ext).unwrap();
        let token = ext.join("token");
        let write = |bytes: &[u8], mode: u32| {
            let _ = std::fs::remove_file(&token);
            std::fs::write(&token, bytes).unwrap();
            std::fs::set_permissions(&token, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        write(&[7u8; 32], 0o600);
        assert!(read_token(&token).is_some());

        for len in [0, 31, 33] {
            write(&vec![7u8; len], 0o600);
            assert!(read_token(&token).is_none(), "{len}");
        }
        for mode in [0o644, 0o640, 0o400] {
            write(&[7u8; 32], mode);
            assert!(read_token(&token).is_none(), "{mode:o}");
        }

        write(&[7u8; 32], 0o600);
        let link = ext.join("link");
        std::os::unix::fs::symlink(&token, &link).unwrap();
        assert!(read_token(&link).is_none());

        let sub = ext.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        assert!(read_token(&sub).is_none());
        assert!(read_token(&ext.join("missing")).is_none());

        // 중간 경로가 링크면 받지 않습니다: 링크인 ext/, 링크인 볼트 폴더.
        let linked_ext = root.join("PassVault/linked-ext");
        std::os::unix::fs::symlink(&ext, &linked_ext).unwrap();
        assert!(read_token(&linked_ext.join("token")).is_none());
        let linked_vault = root.join("LinkedVault");
        std::os::unix::fs::symlink(root.join("PassVault"), &linked_vault).unwrap();
        assert!(read_token(&linked_vault.join("ext/token")).is_none());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn peer_token_of_a_socket_pair_is_this_process() {
        let (a, _b) = UnixStream::pair().unwrap();
        let token = peer_token(&a).expect("token");
        // 같은 프로세스이므로 euid는 현재 사용자이고, 다시 물어도 같습니다.
        // SAFETY: 위와 같은 libbsm 호출입니다.
        let euid = unsafe { audit_token_to_euid(AuditToken::from_bytes(&token)) };
        // SAFETY: getuid는 실패하지 않습니다.
        assert_eq!(euid, unsafe { libc::getuid() });
        assert_eq!(peer_token(&a), Some(token));
    }

    #[test]
    fn test_binary_is_not_trusted_as_the_app() {
        // 테스트 실행 파일은 같은 폴더의 앱 실행 파일 cdhash와 다르므로(또는 앱이 없으므로) 앱으로
        // 받지 않습니다.
        let (a, _b) = UnixStream::pair().unwrap();
        let token = peer_token(&a).unwrap();
        assert!(!verify_app(&token));
    }

    #[test]
    fn peer_matching_the_cdhash_requirement_is_accepted() {
        // 링커가 arm64에서 붙인 ad-hoc 서명의 cdhash로, 소켓 쌍의 상대(이 프로세스)를 확인합니다. 실제
        // 앱 대신 자기 자신으로 3.3의 동적 확인 경로 전체(audit token → SecCode → 요구 조건)를 봅니다.
        let exe = std::env::current_exe().unwrap();
        let hash = cdhash(&exe).expect("테스트 실행 파일의 cdhash");
        let own = compile_requirement(&requirement(APP_IDENTIFIER, Some(&hash))).unwrap();
        let (a, _b) = UnixStream::pair().unwrap();
        let token = peer_token(&a).unwrap();
        assert!(verify_peer(&token, &own));

        // cdhash 한 바이트가 다르면 거부합니다.
        let mut other = hash.clone();
        other[0] ^= 1;
        let other = compile_requirement(&requirement(APP_IDENTIFIER, Some(&other))).unwrap();
        assert!(!verify_peer(&token, &other));
        // 배포판 요구 조건(팀 ID·식별자)도 ad-hoc 테스트 실행 파일은 만족하지 않습니다.
        let release = compile_requirement(&requirement(APP_IDENTIFIER, None)).unwrap();
        assert!(!verify_peer(&token, &release));
    }

    #[test]
    fn unknown_audit_token_is_rejected() {
        // 어느 프로세스의 것도 아닌 token(PID 0의 세대 0 등)은 코드 객체를 얻지 못하거나 euid가 다릅니다.
        let own = compile_requirement(&requirement(APP_IDENTIFIER, Some(&[0; 20]))).unwrap();
        assert!(!verify_peer(&[0xff; 32], &own));
    }

    /// 경로의 코드가 요구 조건 글을 만족하는지(정적 확인).
    fn satisfies(path: &Path, text: &str) -> bool {
        let code = static_code(path).expect("정적 코드");
        let requirement = compile_requirement(text).expect("요구 조건");
        // SAFETY: code와 requirement는 살아 있는 CF 객체입니다.
        unsafe { code.check_validity(SecCSFlags(0), Some(&requirement)) == SUCCESS }
    }

    #[test]
    fn release_requirement_needs_developer_id_certificates() {
        use passvault_host::identity::DEVELOPER_ID;

        // Apple이 발급했지만 Developer ID가 아닌 인증서(운영체제 실행 파일)는 Developer ID 조건(OID)을 만족하지
        // 않습니다. Apple Development 인증서도 같은 까닭으로 거부됩니다(identity::DEVELOPER_ID).
        let apple = Path::new("/usr/bin/true");
        assert!(satisfies(apple, "anchor apple generic"));
        assert!(!satisfies(apple, DEVELOPER_ID));
        // 배포판 요구 조건은 글로 만들 수 있고(문법), ad-hoc 테스트 실행 파일은 만족하지 않습니다.
        let exe = std::env::current_exe().unwrap();
        assert!(!satisfies(&exe, &requirement(APP_IDENTIFIER, None)));
    }

    #[test]
    fn open_app_refuses_outside_a_bundle() {
        assert!(own_bundle().is_none());
        assert!(!open_app());
    }
}
