//! macOS OS 호출. OS 호출 모듈이라 `unsafe`를 둡니다.
//!
//! - 현재 사용자: `getuid`, 홈 폴더는 환경변수 `HOME`이 아니라 `getpwuid_r(getuid())`.
//! - 상대 확인: `getsockopt(LOCAL_PEERTOKEN)`으로 audit token, `audit_token_to_euid`(libbsm), 그 token으로
//!   `SecCodeCopyGuestWithAttributes` → `SecCodeCheckValidity`. 호스트(`passvault-host`의 `macos.rs`)가 앱을
//!   확인하는 것과 같은 방법이고 방향만 반대입니다.
//! - 요구 조건: 자기 서명에 팀 ID가 있으면 배포판(팀 ID와 호스트 식별자), 없으면 앱 실행 파일 옆
//!   `passvault-host`의 cdhash. 앱을 시작할 때 한 번 정합니다. 바꾸는 설정·환경변수·인자는 없습니다.
//! - 매니페스트의 호스트 확인: `SecStaticCodeCheckValidity`.
//! - 확장 복사 알림: `UNUserNotificationCenter`의 권한 묻기·확인과 알림 보내기, 알림 문장 언어(`NSLocale`).
//!   번들이 아닌 개발 실행은 알림 센터를 부르지 않습니다(번들 식별자가 없으면 쓸 수 없음).
//!
//! # Security
//!
//! audit token은 물은 순간 상대 소켓을 마지막으로 쓴 프로세스의 것입니다. 처음, 인증 직후, 틀마다 묻고 처음 값과
//! 비교하는 일은 `ext::conn`이 합니다. 남는 틈은 3.5입니다.
#![allow(unsafe_code)]

use std::ffi::{CStr, OsStr};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::ptr::{self, NonNull};

use std::sync::mpsc;
use std::time::Duration;

use block2::RcBlock;
use objc2::rc::Retained;
use objc2::runtime::Bool;
use objc2_app_kit::NSWorkspace;
use objc2_core_foundation::{CFData, CFDictionary, CFRetained, CFString, CFType, CFURL};
use objc2_foundation::{NSError, NSLocale, NSString, NSURL};
use objc2_security::{
    SecCSFlags, SecCode, SecRequirement, SecStaticCode, kSecCSSigningInformation,
    kSecCodeInfoTeamIdentifier, kSecCodeInfoUnique, kSecGuestAttributeAudit,
};
use objc2_user_notifications::{
    UNAlertStyle, UNAuthorizationOptions, UNAuthorizationStatus, UNMutableNotificationContent,
    UNNotificationRequest, UNNotificationSetting, UNNotificationSettings, UNUserNotificationCenter,
};
use passvault_host::identity::{HOST_EXECUTABLE, HOST_IDENTIFIER, requirement};

use super::conn::{Peer, PeerToken};
use super::register::Signature;

/// OSStatus 0(`errSecSuccess`).
const SUCCESS: i32 = 0;

/// 현재 사용자 ID.
pub(crate) fn uid() -> u32 {
    // SAFETY: getuid는 인자가 없고 실패하지 않습니다.
    unsafe { libc::getuid() }
}

/// 현재 사용자의 홈 폴더(`getpwuid_r(getuid())`, 3.1).
fn home_dir() -> Option<PathBuf> {
    let mut len = 1024usize;
    loop {
        let mut buf = vec![0u8; len];
        // SAFETY: passwd는 0으로 채운 C 구조체이고 getpwuid_r가 채웁니다.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut out: *mut libc::passwd = ptr::null_mut();
        // SAFETY: 모든 포인터는 이 함수의 지역 값을 가리키고 호출 동안 살아 있습니다. buf의 길이를 함께 넘깁니다.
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
        // SAFETY: 성공하면 pw_dir은 buf 안의 NUL로 끝나는 문자열을 가리킵니다. buf가 살아 있는 동안 복사합니다.
        let dir = unsafe { CStr::from_ptr(pwd.pw_dir) };
        let dir = PathBuf::from(OsStr::from_bytes(dir.to_bytes()));
        return dir.is_absolute().then_some(dir);
    }
}

/// 앱 실행 파일 옆의 호스트 경로와 번들에서 실행 중인지(`<번들>.app/Contents/MacOS/`).
fn own_host() -> Option<(PathBuf, bool)> {
    let exe = std::env::current_exe().ok()?;
    let macos = exe.parent()?;
    let contents = macos.parent();
    let bundled = macos.file_name() == Some(OsStr::new("MacOS"))
        && contents.and_then(Path::file_name) == Some(OsStr::new("Contents"))
        && contents.and_then(Path::parent).and_then(Path::extension) == Some(OsStr::new("app"));
    Some((macos.join(HOST_EXECUTABLE), bundled))
}

/// `SecCodeCopySigningInformation`의 결과에서 값 하나를 꺼냅니다.
fn signing_value(code: &SecStaticCode, flags: u32, key: &CFString) -> Option<CFRetained<CFType>> {
    let mut info: *const CFDictionary = ptr::null();
    // SAFETY: code는 살아 있는 SecStaticCode이고 info는 결과를 받을 지역 포인터입니다. 성공하면 +1 참조가 들어옵니다.
    let status = unsafe {
        SecCode::copy_signing_information(code, SecCSFlags(flags), NonNull::from(&mut info))
    };
    if status != SUCCESS {
        return None;
    }
    let info = NonNull::new(info.cast_mut())?;
    // SAFETY: 위 호출이 넘긴 +1 참조를 한 번만 넘겨받습니다. 서명 정보 사전의 키는 CFString입니다.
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
    // SAFETY: SecCodeRef는 SecStaticCodeRef를 받는 함수에 그대로 넘길 수 있는 같은 CF 타입입니다(SecCode.h
    // `SecCodeCopySigningInformation`: "a SecCode or SecStaticCode").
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

/// 요구 조건 글을 `SecRequirement`로 만듭니다.
fn compile(text: &str) -> Option<CFRetained<SecRequirement>> {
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

/// 호스트에 요구하는 조건 글. 배포판은 팀 ID·식별자, 그 밖은 앱 옆 호스트의 cdhash. 호스트가 없거나 읽지
/// 못하면 `None`이고, 그러면 어떤 연결도 받지 않습니다.
fn host_requirement(host: &Path) -> Option<String> {
    if own_team_id().is_some() {
        Some(requirement(HOST_IDENTIFIER, None))
    } else {
        Some(requirement(HOST_IDENTIFIER, Some(&cdhash(host)?)))
    }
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

/// 호스트에 요구하는 조건의 글. 상대 확인과 매니페스트가 가리키는 파일의 확인이 함께 씁니다. 없으면
/// (호스트가 없거나 읽지 못함) 모두 거부합니다.
pub(crate) struct HostRequirement(Option<String>);

/// 앱을 시작할 때 한 번 정하는 것들: 홈 폴더, 앱 옆 호스트와 번들 여부, 호스트 요구 조건.
pub(crate) struct Context {
    pub(crate) home: Option<PathBuf>,
    pub(crate) host: Option<(PathBuf, bool)>,
    pub(crate) requirement: HostRequirement,
}

/// [`Context`]. 실행 중에 바뀌지 않으므로 처음 한 번만 구합니다(서명 정보 읽기와 cdhash 계산).
pub(crate) fn context() -> &'static Context {
    static CONTEXT: std::sync::OnceLock<Context> = std::sync::OnceLock::new();
    CONTEXT.get_or_init(|| {
        let host = own_host();
        let requirement =
            HostRequirement(host.as_ref().and_then(|(path, _)| host_requirement(path)));
        Context {
            home: home_dir(),
            host,
            requirement,
        }
    })
}

#[cfg(test)]
impl HostRequirement {
    /// 테스트: 그 경로 호스트의 서명을 요구합니다(이 테스트 실행 파일에 팀 ID가 없으므로 개발 빌드처럼 cdhash 하나).
    pub(crate) fn for_host(host: &Path) -> Self {
        Self(host_requirement(host))
    }
}

impl Peer for HostRequirement {
    fn token(&self, stream: &UnixStream) -> Option<PeerToken> {
        let mut token: PeerToken = [0; 32];
        let mut len = token.len() as libc::socklen_t;
        // SAFETY: token은 audit_token_t(32바이트) 크기의 지역 버퍼이고 len이 그 크기입니다. 커널은 바이트로 복사하므로
        // 정렬이 필요 없습니다. fd는 stream이 가진 열린 소켓입니다.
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

    fn verify(&self, token: &PeerToken) -> bool {
        let Some(requirement) = self.0.as_deref().and_then(compile) else {
            return false;
        };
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
        // SAFETY: attributes는 살아 있는 사전이고 code는 결과를 받을 지역 포인터입니다. host가 None이면 시스템 커널이
        // 호스트입니다.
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
        unsafe { code.check_validity(SecCSFlags(0), Some(&requirement)) == SUCCESS }
    }
}

/// `path`의 파일이 `text` 요구 조건을 만족하는지.
fn static_valid(path: &Path, text: &str) -> bool {
    let (Some(code), Some(requirement)) = (static_code(path), compile(text)) else {
        return false;
    };
    // SAFETY: code와 requirement는 살아 있는 CF 객체입니다.
    unsafe { code.check_validity(SecCSFlags(0), Some(&requirement)) == SUCCESS }
}

impl Signature for HostRequirement {
    fn ours(&self, path: &Path) -> bool {
        self.0
            .as_deref()
            .is_some_and(|text| static_valid(path, text))
    }

    fn distribution(&self, path: &Path) -> bool {
        static_valid(path, &requirement(HOST_IDENTIFIER, None))
    }
}

/// 시스템 설정의 알림 화면 주소(설정의 "시스템 설정 열기"). 네트워크 주소가 아니라
/// 시스템 설정 앱을 여는 주소입니다.
const NOTIFICATION_SETTINGS: &str =
    "x-apple.systempreferences:com.apple.Notifications-Settings.extension";

/// 시스템 설정의 알림 화면을 엽니다. 열지 못하면 거짓입니다.
pub(crate) fn open_notification_settings() -> bool {
    let Some(url) = NSURL::URLWithString(&NSString::from_str(NOTIFICATION_SETTINGS)) else {
        return false;
    };
    NSWorkspace::sharedWorkspace().openURL(&url)
}

/// 알림 권한을 묻는 답을 기다리는 시간. 알림 센터가 답하지 않으면 알릴 수 없는 것으로 봅니다.
const PERMISSION_WAIT: Duration = Duration::from_secs(2);

/// 알림 센터. 번들에서 실행할 때만 있습니다.
fn notification_center() -> Option<Retained<UNUserNotificationCenter>> {
    let bundled = context().host.as_ref().is_some_and(|(_, bundled)| *bundled);
    bundled.then(UNUserNotificationCenter::currentNotificationCenter)
}

/// 알림이 사용자에게 보이는지. 권한을 허용(`Authorized`)했고 배너·알림 표시가 켜져 있으며
/// 알림 스타일이 "없음"이 아닐 때만 참입니다. 임시 권한(`Provisional`)은 알림 센터에만 조용히 쌓이므로 거짓입니다.
fn alerts_visible(
    status: UNAuthorizationStatus,
    alert: UNNotificationSetting,
    style: UNAlertStyle,
) -> bool {
    status == UNAuthorizationStatus::Authorized
        && alert == UNNotificationSetting::Enabled
        && style != UNAlertStyle::None
}

/// 알림을 보낼 수 있는지([`alerts_visible`]). 답을 [`PERMISSION_WAIT`]까지 기다리고, 답이 없으면 거짓입니다.
/// main 스레드에서 부르지 않습니다.
pub(crate) fn notifications_allowed() -> bool {
    let Some(center) = notification_center() else {
        return false;
    };
    let (tx, rx) = mpsc::channel();
    let block = RcBlock::new(move |settings: NonNull<UNNotificationSettings>| {
        // SAFETY: 알림 센터가 이 블록이 도는 동안 살아 있는 설정 객체를 넘깁니다(UNUserNotificationCenter.h).
        let settings = unsafe { settings.as_ref() };
        let _ = tx.send(alerts_visible(
            settings.authorizationStatus(),
            settings.alertSetting(),
            settings.alertStyle(),
        ));
    });
    center.getNotificationSettingsWithCompletionHandler(&block);
    rx.recv_timeout(PERMISSION_WAIT).unwrap_or(false)
}

/// 알림 권한을 묻습니다("브라우저 확장 연결"을 켠 직후). 답을 기다리지 않습니다. 이미 답했으면 OS가 다시 묻지
/// 않습니다.
pub(crate) fn request_notification_permission() {
    let Some(center) = notification_center() else {
        return;
    };
    let block = RcBlock::new(|_granted: Bool, _error: *mut NSError| {});
    center.requestAuthorizationWithOptions_completionHandler(UNAuthorizationOptions::Alert, &block);
}

/// OS 알림 하나를 보냅니다(제목, 본문 한 줄). 알림 센터가 없으면 거짓입니다. 보낸 결과는 기다리지 않습니다.
pub(crate) fn post_notification(title: &str, body: &str) -> bool {
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);
    let Some(center) = notification_center() else {
        return false;
    };
    let content = UNMutableNotificationContent::new();
    content.setTitle(&NSString::from_str(title));
    content.setBody(&NSString::from_str(body));
    let id = format!(
        "passvault-ext-copy-{}",
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let request = UNNotificationRequest::requestWithIdentifier_content_trigger(
        &NSString::from_str(&id),
        &content,
        None,
    );
    center.addNotificationRequest_withCompletionHandler(&request, None);
    true
}

/// OS의 언어 목록(`NSLocale.preferredLanguages`). 화면은 같은 목록(`navigator.languages`)으로 언어를 고릅니다.
pub(crate) fn preferred_languages() -> Vec<String> {
    NSLocale::preferredLanguages()
        .iter()
        .map(|tag| tag.to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 권한을 허용했어도 배너·알림 표시가 꺼졌거나 스타일이 "없음"이면 알릴 수 없는 것으로 봐 복사를 앱 확인으로
    /// 돌립니다. 임시 권한·거부·묻지 않음도 같습니다.
    #[test]
    fn only_visible_alerts_count_as_notifiable() {
        use UNAuthorizationStatus as S;
        use UNNotificationSetting as A;

        for style in [UNAlertStyle::Banner, UNAlertStyle::Alert] {
            assert!(alerts_visible(S::Authorized, A::Enabled, style));
        }
        assert!(!alerts_visible(
            S::Authorized,
            A::Enabled,
            UNAlertStyle::None
        ));
        for alert in [A::Disabled, A::NotSupported] {
            assert!(!alerts_visible(S::Authorized, alert, UNAlertStyle::Banner));
        }
        for status in [S::NotDetermined, S::Denied, S::Provisional, S::Ephemeral] {
            assert!(!alerts_visible(status, A::Enabled, UNAlertStyle::Banner));
        }
    }
}
