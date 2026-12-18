//! 볼트 폴더 저장의 Windows OS 호출: 소유자 전용 DACL과 쓰기 보장 이름 바꾸기.
//!
//! 이 크레이트에서 `unsafe`가 있는 두 번째 파일입니다(첫째는 `src/protected.rs`).
//! `std`로 할 수 없는 두 가지만 둡니다.
//!
//! - [`restrict_to_owner`]: 현재 사용자 SID 하나에 모든 권한을 주고 하위 폴더·파일이 이어받는(`OI`,
//!   `CI`) 보호된(부모에서 이어받지 않는) DACL을 설정합니다. 0700에 해당합니다. 폴더를 재분석
//!   지점을 따라가지 않고 열어 그 핸들이 폴더인지 확인한 뒤 핸들로 설정하므로, 확인과 설정 사이에
//!   정션으로 바뀐 폴더를 따라가 다른 곳의 권한을 바꾸지 않습니다.
//! - [`rename_write_through`]: `MoveFileExW(MOVEFILE_WRITE_THROUGH)`. 이름 바꾸기가 디스크에 쓰인
//!   뒤 돌아옵니다. unix의 이름 바꾸기 뒤 폴더 fsync에 해당합니다.
//!
//! # Security
//!
//! - 오류에는 [`std::io::ErrorKind`]만 담고 경로와 OS 오류 번호를 담지 않습니다.
//! - `MoveFileExW`에 넘기는 경로에 `\\?\` 접두를 붙이지 않으므로 `MAX_PATH`를 넘는 경로에서는
//!   이름 바꾸기가 `Io` 오류입니다(파일은 깨지지 않음).
//! - 이 파일은 이 Mac에서 `cargo check`·`cargo clippy --target x86_64-pc-windows-msvc`까지만
//!   확인했습니다. Windows에서 실행한 적이 없습니다.

#![allow(unsafe_code)]

use std::fs::OpenOptions;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE};
use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetSecurityInfo};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAceEx, CONTAINER_INHERIT_ACE,
    DACL_SECURITY_INFORMATION, GetLengthSid, GetTokenInformation, InitializeAcl,
    OBJECT_INHERIT_ACE, PROTECTED_DACL_SECURITY_INFORMATION, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    READ_CONTROL, WRITE_DAC,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::fs::{check_dir, io_err};
use crate::CoreError;

/// 마지막 OS 오류를 종류만 남긴 오류로 바꿉니다.
fn last_error() -> CoreError {
    io_err(io::Error::last_os_error())
}

/// 경로를 끝에 0이 붙은 UTF-16으로 바꿉니다. 경로 안에 0이 있으면 `Io(InvalidInput)`입니다.
fn wide(path: &Path) -> Result<Vec<u16>, CoreError> {
    let mut out: Vec<u16> = path.as_os_str().encode_wide().collect();
    if out.contains(&0) {
        return Err(CoreError::Io(io::ErrorKind::InvalidInput));
    }
    out.push(0);
    Ok(out)
}

/// `from`을 `to`로 이름 바꿉니다. 있는 `to`는 바꾸고(`MOVEFILE_REPLACE_EXISTING`),
/// `MOVEFILE_WRITE_THROUGH`로 디스크에 쓰인 뒤 돌아옵니다.
pub(super) fn rename_write_through(from: &Path, to: &Path) -> Result<(), CoreError> {
    let from = wide(from)?;
    let to = wide(to)?;
    let flags = MOVEFILE_WRITE_THROUGH | MOVEFILE_REPLACE_EXISTING;
    // SAFETY: `from`과 `to`는 이 함수가 가진, 끝에 0이 있는 UTF-16 버퍼이고 호출 동안 살아 있습니다.
    // `MoveFileExW`는 두 문자열을 읽기만 합니다.
    let ok = unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), flags) };
    if ok == 0 {
        return Err(last_error());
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

/// 현재 프로세스 사용자의 `TOKEN_USER`를 담은 버퍼. `u64`로 잡아 구조체 정렬(8바이트)을 맞춥니다.
struct TokenUserBuf(Vec<u64>);

impl TokenUserBuf {
    /// 현재 프로세스 토큰에서 `TokenUser`를 읽습니다.
    fn current() -> Result<Self, CoreError> {
        let mut handle: HANDLE = ptr::null_mut();
        // SAFETY: `GetCurrentProcess`는 닫지 않아도 되는 가짜 핸들을 돌려줍니다. `handle`은 쓸 수
        // 있는 지역 변수입니다.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) };
        if ok == 0 {
            return Err(last_error());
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
            return Err(last_error());
        }
        let mut buf = vec![0u64; words];
        let cap = u32::try_from(words * size_of::<u64>())
            .map_err(|_| CoreError::Io(io::ErrorKind::InvalidData))?;
        // SAFETY: `buf`는 `cap`바이트의 쓸 수 있는 버퍼이고 8바이트 정렬이라 `TOKEN_USER`를 둘 수
        // 있습니다. OS는 `cap`바이트 안에만 씁니다.
        let ok = unsafe {
            GetTokenInformation(token.0, TokenUser, buf.as_mut_ptr().cast(), cap, &mut len)
        };
        if ok == 0 {
            return Err(last_error());
        }
        if (len as usize) < size_of::<TOKEN_USER>() {
            return Err(CoreError::Io(io::ErrorKind::InvalidData));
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

/// `path`(폴더)에 현재 사용자만 모든 권한을 갖는 보호된 DACL을 설정합니다. 하위 폴더와 파일이
/// 이어받습니다(`OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE`). 부모의 ACE는 이어받지 않습니다
/// (`PROTECTED_DACL_SECURITY_INFORMATION`). 이미 있는 하위 항목에도 OS가 이어받는 ACE를 퍼뜨립니다.
///
/// 폴더를 `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS`로 열어 그 핸들이 재분석 지점이
/// 아닌 폴더인지 확인하고(아니면 `UnsafePath`), 같은 핸들로 `SetSecurityInfo`를 부릅니다.
pub(super) fn restrict_to_owner(path: &Path) -> Result<(), CoreError> {
    let dir = OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(io_err)?;
    check_dir(&dir.metadata().map_err(io_err)?)?;
    let user = TokenUserBuf::current()?;
    let sid = user.sid();
    // SAFETY: `sid`는 `user` 버퍼 안의 올바른 SID이고 `user`가 이 함수 끝까지 살아 있습니다.
    let sid_len = unsafe { GetLengthSid(sid) } as usize;
    // ACL 머리 + ACE 하나(SidStart 4바이트 자리에 SID가 들어감). 마이크로소프트 문서의 계산식입니다.
    let acl_len = size_of::<ACL>() + size_of::<ACCESS_ALLOWED_ACE>() - size_of::<u32>() + sid_len;
    let mut acl_buf = vec![0u32; acl_len.div_ceil(size_of::<u32>())];
    let acl_cap = u32::try_from(acl_buf.len() * size_of::<u32>())
        .map_err(|_| CoreError::Io(io::ErrorKind::InvalidData))?;
    let acl = acl_buf.as_mut_ptr().cast::<ACL>();
    // SAFETY: `acl`은 `acl_cap`바이트의 4바이트 정렬된 쓸 수 있는 버퍼(`acl_buf`)를 가리킵니다.
    if unsafe { InitializeAcl(acl, acl_cap, ACL_REVISION) } == 0 {
        return Err(last_error());
    }
    // SAFETY: `acl`은 위에서 초기화했고 ACE 하나를 넣을 자리를 계산해 잡았습니다. `sid`는 올바른
    // SID이고 OS가 ACL 안으로 복사합니다.
    let ok = unsafe {
        AddAccessAllowedAceEx(
            acl,
            ACL_REVISION,
            OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
            FILE_ALL_ACCESS,
            sid,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    // SAFETY: `dir`은 이 함수가 연 폴더 핸들(`WRITE_DAC` 권한)이고 호출 동안 살아 있으며, `acl`은
    // 위에서 만든 올바른 ACL입니다. 소유자·그룹·SACL은 바꾸지 않아 null입니다.
    let rc = unsafe {
        SetSecurityInfo(
            dir.as_raw_handle().cast(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            acl,
            ptr::null(),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(io_err(io::Error::from_raw_os_error(rc as i32)));
    }
    Ok(())
}
