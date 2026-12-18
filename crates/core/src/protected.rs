//! 키 보호 메모리.
//!
//! 볼트 키와 파생 키 32바이트를 [`ProtectedKey`]에 봉인해 둡니다. 이 크레이트에서 `unsafe`는 이
//! 파일과 Windows 볼트 폴더 저장(`src/storage/windows.rs`)에만 있습니다.
//!
//! # 배치
//!
//! 키는 프로세스 전체가 함께 쓰는 슬롯 풀에 둡니다. 풀은 덩어리(chunk) 여러 개이고, 덩어리 하나는
//! `보호 페이지 | 데이터 페이지 1장 | 보호 페이지`인 독립 매핑입니다.
//!
//! - 데이터 페이지는 고정(`mlock`/`VirtualLock`)하고, 앞뒤 페이지는 접근 금지(`PROT_NONE`/
//!   `PAGE_NOACCESS`)로 둡니다. 데이터 페이지 밖으로 이어 읽거나 쓰면 프로세스가 죽습니다.
//! - 슬롯 하나는 봉인한 키 하나(`SEALED_LEN`바이트)입니다. 페이지 크기는 실행할 때 OS에서 읽고
//!   (`region::page::size`), 덩어리 크기와 슬롯 수가 따라 바뀝니다. 4KiB면 덩어리 하나에 슬롯
//!   56개(Windows는 128개), 16KiB(Apple Silicon macOS, iOS, 16KiB Android)면 227개입니다.
//! - 키마다 페이지를 따로 두지 않는 까닭은 고정 상한입니다. Android 기본 `RLIMIT_MEMLOCK`은
//!   64KiB이고, 열린 볼트(키 9개), 키 교체 변환기(두 키 세대 사본, 18개), 옛 키 보관을 연 묶음(최대
//!   4세대, 36개)이 함께 있을 수 있습니다. 키마다 페이지를 두면 16KiB 페이지에서 묶음 하나(9장,
//!   144KiB)도 상한을 넘습니다. 풀에서는 같은 경우가 고정 페이지 2~3장(임시 키 페이지 포함)입니다.
//! - 덩어리의 마지막 키가 사라지면 덩어리를 지우고 매핑을 해제합니다. 볼트를 잠가 키를 모두 버리면
//!   데이터 페이지가 남지 않습니다.
//!
//! # 이중 보호
//!
//! 슬롯에는 평문 키가 아니라 프로세스마다 새로 정하는 임시 키로 봉인한 값이 있습니다.
//!
//! - Windows 밖: 임시 키는 처음 키를 봉인할 때 OS 난수 32바이트로 한 번 만들고, 같은 배치(보호
//!   페이지 사이, 고정)의 자기 페이지에 프로세스가 끝날 때까지 둡니다. 봉인은 XChaCha20-Poly1305
//!   (`chacha20poly1305`)이고, 슬롯은 `nonce 24 ‖ 암호문 32 ‖ 태그 16`입니다. nonce는 봉인마다 OS
//!   난수 24바이트입니다. 사본([`ProtectedKey::duplicate`])은 봉인한 바이트를 그대로 새 슬롯에
//!   복사하므로 같은 nonce로 다른 평문을 봉인하는 일이 없습니다.
//! - Windows: `CryptProtectMemory(CRYPTPROTECTMEMORY_SAME_PROCESS)`로 슬롯(32바이트, 블록 16바이트의
//!   배수) 안에서 제자리 암호화합니다. 임시 키는 OS가 프로세스마다 정하고 관리합니다.
//!
//! # 고정·보호 실패
//!
//! - 데이터 페이지 고정에 실패하면(고정 상한, 권한) 키를 그대로 봉인해 두고 계속합니다. 실패는
//!   [`key_memory_lock_failed`]로 알립니다. 모바일은 디스크 스왑이 없고, 고정은 스왑 파일로 내려가는
//!   것을 막는 추가 방어라 잠금 해제를 막지 않습니다.
//! - 매핑, 보호 페이지 설정, 임시 키 만들기, 봉인에 실패하면 키를 만들지 않고 오류를 냅니다(난수는
//!   `Rng`, 나머지는 `OutOfMemory`). 잠금 해제가 실패합니다. 만들던 슬롯과 매핑은 지우고 해제합니다.
//! - 오류에는 주소, 크기, OS 오류 번호, 키 정보를 담지 않습니다.
//!
//! # Security
//!
//! - 평문 키는 [`ProtectedKey::expose`] 동안 그 함수의 스택 버퍼(`Zeroizing`)에만 있고, 봉인하는
//!   동안 고정한 슬롯 안에 잠깐 있습니다(슬롯에 복사한 뒤 제자리에서 암호화). 클로저가 끝나면(패닉으로
//!   풀릴 때도) 스택 버퍼를 지웁니다. 슬롯의 봉인 값은 풀지 않으므로 다시 보호할 것이 없습니다.
//!   `panic = "abort"`인 릴리스 빌드에서는 패닉하면 프로세스가 끝납니다.
//! - 봉인 값을 열지 못하면(메모리가 깨짐) 프로세스를 끝냅니다(`abort`). 키를 잘못 쓰는 것보다 낫고,
//!   `expose`의 서명이 오류를 돌려주지 않습니다.
//! - 막는 것은 메모리 덤프의 단순 문자열·키 검색과 스왑 파일입니다. 같은
//!   프로세스 안의 코드, 임시 키와 봉인 값을 함께 읽는 덤프 분석은 막지 못합니다.
//!   [`ProtectedKey::new`]와 `expose`가 부르는 XChaCha20이 스택에 남기는 사본(HChaCha20 부분 키,
//!   aarch64 NEON의 ChaCha 상태와 키스트림 `par`)이 덮이지 않았으면 봉인 값과 함께 그 키(대개
//!   마지막으로 봉인하거나 빌려 쓴 키)를 되살릴 수 있습니다(크레이트 문서의 목록). 볼트를 잠그면
//!   슬롯이 지워지므로 남은 키스트림·부분 키만으로는 되살릴 수 없습니다.
//! - [`ProtectedKey`]는 `Send`, `Sync`입니다. 슬롯은 만들 때와 `Drop`에서만 쓰고, 여러 스레드가 같은
//!   키를 함께 `expose`해도 각자 자기 스택 버퍼에 풉니다. 그래서 `VaultKeys`와 `Unlocked`도 전처럼
//!   `Send`, `Sync`입니다.
//! - 임시 키는 프로세스가 끝날 때까지 지우지 않습니다. 볼트를 잠그면 봉인 값이 모두 지워지므로
//!   임시 키만으로는 되살릴 것이 없습니다.

#![allow(unsafe_code)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use region::Protection;
use zeroize::{Zeroize, Zeroizing};

use crate::CoreError;
use crate::limits::KEY_LEN;

use seal::SEALED_LEN;

/// 데이터 페이지 고정에 한 번이라도 실패했는지(프로세스 전체).
static LOCK_FAILED: AtomicBool = AtomicBool::new(false);

/// 이 프로세스에서 키 보호 메모리의 고정(`mlock`/`VirtualLock`)에 한 번이라도 실패했으면 `true`.
///
/// 실패해도 키는 보호 페이지 사이에 임시 키로 봉인해 두고 잠금 해제를 계속합니다. 앱은 이 값으로
/// "키가 스왑 파일로 내려갈 수 있음"을 알릴 수 있습니다. 한 번 `true`가 되면 프로세스가 끝날 때까지
/// `true`입니다.
///
/// # Security
///
/// 고정은 스왑·페이지 파일로 내려가는 것만 막습니다. 최대 절전 파일(`hiberfil.sys`)과 크래시 덤프는
/// 앱의 몫입니다.
pub fn key_memory_lock_failed() -> bool {
    LOCK_FAILED.load(Ordering::Relaxed)
}

/// 테스트에서 OS 호출 실패를 흉내 냅니다. 이 스레드에서 잡는 슬롯과 만드는 매핑에만 적용합니다. 테스트
/// 밖에서는 [`fault::is`]가 늘 `false`입니다.
mod fault {
    #[cfg(test)]
    use std::cell::Cell;

    #[derive(Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(not(test), allow(dead_code, reason = "테스트에서만 만듦"))]
    pub(super) enum Fault {
        /// 데이터 페이지 고정이 실패합니다.
        Lock,
        /// 보호 페이지 설정이 실패합니다.
        Protect,
        /// 새 슬롯을 잡지 못합니다(빈 슬롯이 있어도 실패시킴. 새 덩어리를 만들다 실패한 경우를 흉내 냄).
        Slot,
    }

    #[cfg(test)]
    thread_local! {
        static FAULT: Cell<Option<Fault>> = const { Cell::new(None) };
    }

    /// `f` 안에서 `fault`를 흉내 냅니다.
    #[cfg(test)]
    pub(super) fn with<R>(fault: Fault, f: impl FnOnce() -> R) -> R {
        struct Restore;
        impl Drop for Restore {
            fn drop(&mut self) {
                FAULT.set(None);
            }
        }
        FAULT.set(Some(fault));
        let _restore = Restore;
        f()
    }

    #[cfg(test)]
    pub(super) fn is(fault: Fault) -> bool {
        FAULT.get() == Some(fault)
    }

    #[cfg(not(test))]
    pub(super) fn is(_: Fault) -> bool {
        false
    }
}

/// `보호 페이지 | 데이터 페이지 | 보호 페이지` 매핑 하나. 데이터 페이지는 고정합니다.
///
/// `Drop`에서 데이터 페이지를 지우고, 고정을 풀고, 매핑을 해제합니다(필드 순서).
struct GuardedPage {
    /// 데이터 페이지 첫 바이트.
    data: *mut u8,
    /// 데이터 페이지 길이(OS 페이지 크기).
    len: usize,
    /// 고정. 실패했으면 `None`. 버리면 고정을 풉니다.
    _lock: Option<region::LockGuard>,
    /// 매핑 전체. 버리면 해제합니다.
    _alloc: region::Allocation,
}

// SAFETY: `GuardedPage`는 자기 매핑을 혼자 가집니다. 매핑은 어느 스레드에서 해제해도 되고, 데이터
// 페이지의 바이트는 이 모듈이 슬롯 단위로만 읽고 씁니다(슬롯 하나는 한 `ProtectedKey`가 가지며, 만들
// 때와 `Drop`에서만 씁니다). 임시 키 페이지는 만들 때 한 번 쓰고 공유한 뒤로 읽기만 합니다. 그래서
// 스레드 사이에 옮기거나 `&`로 나눠도 데이터 경쟁이 없습니다.
unsafe impl Send for GuardedPage {}
// SAFETY: 위와 같습니다.
unsafe impl Sync for GuardedPage {}

impl GuardedPage {
    fn new() -> Result<Self, CoreError> {
        let len = region::page::size();
        let total = len.checked_mul(3).ok_or(CoreError::OutOfMemory)?;
        let mut alloc =
            region::alloc(total, Protection::READ_WRITE).map_err(|_| CoreError::OutOfMemory)?;
        let base = alloc.as_mut_ptr::<u8>();
        // SAFETY: `alloc`은 `total = 3 × len`바이트이고 `base`가 그 첫 바이트입니다. `len`과 `2 × len`
        // 오프셋은 매핑 안이고 페이지 경계입니다.
        let (data, tail) = unsafe { (base.add(len), base.add(2 * len)) };
        for guard in [base, tail] {
            if fault::is(fault::Fault::Protect) {
                return Err(CoreError::OutOfMemory);
            }
            // SAFETY: `guard`는 이 매핑의 첫 페이지나 마지막 페이지이고, 그 페이지를 가리키는 참조가
            // 없습니다. 접근 금지로 바꿔도 다른 Rust 값에 영향이 없습니다.
            unsafe { region::protect(guard, len, Protection::NONE) }
                .map_err(|_| CoreError::OutOfMemory)?;
        }
        let lock = if fault::is(fault::Fault::Lock) {
            None
        } else {
            region::lock(data, len).ok()
        };
        if lock.is_none() {
            LOCK_FAILED.store(true, Ordering::Relaxed);
        }
        Ok(Self {
            data,
            len,
            _lock: lock,
            _alloc: alloc,
        })
    }

    /// 데이터 페이지의 `at..at + N` 바이트.
    ///
    /// # Safety
    ///
    /// `at + N <= self.len`이어야 하고, 그 바이트를 다른 곳에서 동시에 쓰지 않아야 합니다.
    unsafe fn bytes<const N: usize>(&self, at: usize) -> &[u8; N] {
        // SAFETY: 호출한 쪽이 범위와 쓰기 없음을 보장합니다. 데이터 페이지는 읽고 쓸 수 있는
        // 초기화된 메모리(OS가 0으로 채움)이고 `&self`가 살아 있는 동안 해제되지 않습니다.
        unsafe { &*self.data.add(at).cast::<[u8; N]>() }
    }

    /// 데이터 페이지의 `at..at + N` 바이트(쓰기).
    ///
    /// # Safety
    ///
    /// `at + N <= self.len`이어야 하고, 그 바이트를 돌려준 참조가 살아 있는 동안 다른 곳에서 읽거나
    /// 쓰지 않아야 합니다.
    #[allow(clippy::mut_from_ref)]
    unsafe fn bytes_mut<const N: usize>(&self, at: usize) -> &mut [u8; N] {
        // SAFETY: 호출한 쪽이 범위와 독점을 보장합니다. 나머지는 `bytes`와 같습니다.
        unsafe { &mut *self.data.add(at).cast::<[u8; N]>() }
    }
}

impl Drop for GuardedPage {
    fn drop(&mut self) {
        // SAFETY: 데이터 페이지 전체(`len`바이트)이고, `&mut self`라 다른 참조가 없습니다.
        let page = unsafe { std::slice::from_raw_parts_mut(self.data, self.len) };
        page.zeroize();
        // 이어서 필드 순서대로 `_lock`(고정 해제), `_alloc`(매핑 해제)이 버려집니다.
    }
}

/// 임시 키 봉인. Windows 밖은 XChaCha20-Poly1305와 프로세스 임시 키입니다.
#[cfg(not(windows))]
mod seal {
    use std::sync::OnceLock;

    use chacha20poly1305::{AeadInOut, KeyInit, Tag, XChaCha20Poly1305, XNonce};
    use passvault_types::limits::{NONCE_LEN, TAG_LEN};

    use super::GuardedPage;
    use crate::CoreError;
    use crate::crypto::random_bytes;
    use crate::limits::KEY_LEN;

    /// 슬롯 하나: `nonce ‖ 암호문 ‖ 태그`.
    pub(super) const SEALED_LEN: usize = NONCE_LEN + KEY_LEN + TAG_LEN;

    /// 프로세스 임시 키. 데이터 페이지 첫 32바이트입니다.
    struct Ephemeral(GuardedPage);

    impl Ephemeral {
        fn new() -> Result<Self, CoreError> {
            let page = GuardedPage::new()?;
            // SAFETY: `KEY_LEN`은 페이지 크기보다 작고, 이 페이지는 아직 이 함수만 가집니다.
            let key = unsafe { page.bytes_mut::<KEY_LEN>(0) };
            getrandom::fill(key).map_err(|_| CoreError::Rng)?;
            Ok(Self(page))
        }

        fn cipher(&self) -> XChaCha20Poly1305 {
            // SAFETY: `new`가 쓴 뒤로 이 바이트는 읽기만 합니다.
            XChaCha20Poly1305::new(unsafe { self.0.bytes::<KEY_LEN>(0) }.into())
        }
    }

    static EPHEMERAL: OnceLock<Ephemeral> = OnceLock::new();

    /// 임시 키. 처음 부를 때 만듭니다. 두 스레드가 함께 만들면 한쪽 것을 버립니다(지우고 해제).
    fn ephemeral() -> Result<&'static Ephemeral, CoreError> {
        if let Some(e) = EPHEMERAL.get() {
            return Ok(e);
        }
        let _ = EPHEMERAL.set(Ephemeral::new()?);
        EPHEMERAL.get().ok_or(CoreError::OutOfMemory)
    }

    /// `plain`을 봉인해 `out`에 씁니다. 실패하면 `out`에 평문이 남을 수 있으므로 호출한 쪽이
    /// 지웁니다(`ProtectedKey`의 `Drop`).
    pub(super) fn seal(plain: &[u8; KEY_LEN], out: &mut [u8; SEALED_LEN]) -> Result<(), CoreError> {
        let cipher = ephemeral()?.cipher();
        let nonce = random_bytes::<NONCE_LEN>()?;
        let (n, rest) = out.split_at_mut(NONCE_LEN);
        let (body, tag) = rest.split_at_mut(KEY_LEN);
        n.copy_from_slice(&nonce);
        body.copy_from_slice(plain);
        let t = cipher
            .encrypt_inout_detached(<&XNonce>::from(&nonce), &[], body.into())
            .map_err(|_| CoreError::OutOfMemory)?;
        tag.copy_from_slice(&t);
        Ok(())
    }

    /// 봉인 값을 `out`에 풉니다. 열지 못하면 `false`입니다(`out`은 호출한 쪽이 지움).
    pub(super) fn open(sealed: &[u8; SEALED_LEN], out: &mut [u8; KEY_LEN]) -> bool {
        let Some(e) = EPHEMERAL.get() else {
            return false;
        };
        let (nonce, rest) = sealed.split_at(NONCE_LEN);
        let (body, tag) = rest.split_at(KEY_LEN);
        let (Ok(nonce), Ok(tag)) = (<&XNonce>::try_from(nonce), <&Tag>::try_from(tag)) else {
            return false;
        };
        out.copy_from_slice(body);
        e.cipher()
            .decrypt_inout_detached(nonce, &[], out.as_mut_slice().into(), tag)
            .is_ok()
    }
}

/// 임시 키 봉인. Windows는 `CryptProtectMemory`(같은 프로세스)입니다.
#[cfg(windows)]
mod seal {
    use crate::CoreError;
    use crate::limits::KEY_LEN;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPTPROTECTMEMORY_BLOCK_SIZE, CRYPTPROTECTMEMORY_SAME_PROCESS, CryptProtectMemory,
        CryptUnprotectMemory,
    };

    /// 슬롯 하나: 제자리 암호화한 키.
    pub(super) const SEALED_LEN: usize = KEY_LEN;

    const _: () = assert!(SEALED_LEN.is_multiple_of(CRYPTPROTECTMEMORY_BLOCK_SIZE as usize));

    /// `plain`을 `out`에 복사해 제자리 암호화합니다. 실패하면 `out`에 평문이 남으므로 호출한 쪽이
    /// 지웁니다(`ProtectedKey`의 `Drop`).
    pub(super) fn seal(plain: &[u8; KEY_LEN], out: &mut [u8; SEALED_LEN]) -> Result<(), CoreError> {
        out.copy_from_slice(plain);
        // SAFETY: `out`은 쓸 수 있는 `SEALED_LEN`바이트이고 길이는 블록 크기의 배수입니다.
        let ok = unsafe {
            CryptProtectMemory(
                out.as_mut_ptr().cast(),
                SEALED_LEN as u32,
                CRYPTPROTECTMEMORY_SAME_PROCESS,
            )
        };
        if ok == 0 {
            return Err(CoreError::OutOfMemory);
        }
        Ok(())
    }

    /// 봉인 값을 `out`에 복사해 제자리 복호화합니다. 실패하면 `false`입니다(`out`은 호출한 쪽이 지움).
    pub(super) fn open(sealed: &[u8; SEALED_LEN], out: &mut [u8; KEY_LEN]) -> bool {
        out.copy_from_slice(sealed);
        // SAFETY: `out`은 쓸 수 있는 `KEY_LEN`바이트이고 길이는 블록 크기의 배수입니다.
        let ok = unsafe {
            CryptUnprotectMemory(
                out.as_mut_ptr().cast(),
                SEALED_LEN as u32,
                CRYPTPROTECTMEMORY_SAME_PROCESS,
            )
        };
        ok != 0
    }
}

/// 뮤텍스를 잡습니다. 잡은 동안 패닉하는 코드가 없어 독이 든 상태도 그대로 씁니다.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// 슬롯 풀의 덩어리: 데이터 페이지 하나와 빈 슬롯 번호.
struct Chunk {
    page: GuardedPage,
    free: Mutex<Vec<usize>>,
}

impl Chunk {
    fn new() -> Result<Arc<Self>, CoreError> {
        let page = GuardedPage::new()?;
        let slots = page.len / SEALED_LEN;
        let mut free = Vec::new();
        free.try_reserve_exact(slots)
            .map_err(|_| CoreError::OutOfMemory)?;
        free.extend((0..slots).rev());
        Ok(Arc::new(Self {
            page,
            free: Mutex::new(free),
        }))
    }

    fn take(&self) -> Option<usize> {
        lock(&self.free).pop()
    }

    fn give(&self, slot: usize) {
        // `take`가 꺼낸 번호만 돌려받으므로 자리가 모자라지 않습니다.
        lock(&self.free).push(slot);
    }
}

/// 살아 있는 덩어리들. 덩어리는 그 슬롯을 가진 [`ProtectedKey`]들이 `Arc`로 붙들고, 마지막 키가
/// 사라지면 해제됩니다.
static POOL: Mutex<Vec<Weak<Chunk>>> = Mutex::new(Vec::new());

/// 빈 슬롯 하나를 잡습니다. 빈 슬롯이 없으면 덩어리를 새로 만듭니다.
fn take_slot() -> Result<(Arc<Chunk>, usize), CoreError> {
    if fault::is(fault::Fault::Slot) {
        return Err(CoreError::OutOfMemory);
    }
    let mut pool = lock(&POOL);
    pool.retain(|c| c.strong_count() > 0);
    for chunk in pool.iter().filter_map(Weak::upgrade) {
        if let Some(slot) = chunk.take() {
            return Ok((chunk, slot));
        }
    }
    let chunk = Chunk::new()?;
    let slot = chunk.take().ok_or(CoreError::OutOfMemory)?;
    pool.try_reserve(1).map_err(|_| CoreError::OutOfMemory)?;
    pool.push(Arc::downgrade(&chunk));
    Ok((chunk, slot))
}

/// 보호 메모리에 봉인해 둔 키 32바이트 하나. 모듈 문서의 배치와 이중 보호를 따릅니다.
///
/// `Clone`, `Debug`가 없습니다. `Drop`에서 슬롯을 지우고 돌려줍니다.
///
/// # Security
///
/// 평문은 [`ProtectedKey::expose`]의 클로저 안에서만 빌려 씁니다. 클로저 안에서 키를 복사해 두지
/// 않습니다.
pub(crate) struct ProtectedKey {
    chunk: Arc<Chunk>,
    /// `chunk` 안의 슬롯 번호. 이 값이 혼자 가집니다.
    slot: usize,
}

impl ProtectedKey {
    /// `plain`을 새 슬롯에 봉인합니다.
    pub(crate) fn new(plain: &[u8; KEY_LEN]) -> Result<Self, CoreError> {
        let (chunk, slot) = take_slot()?;
        Self::new_in(chunk, slot, plain)
    }

    /// `chunk`의 `slot`에 봉인합니다. 실패하면 `Drop`이 슬롯을 지우고 돌려줍니다.
    fn new_in(chunk: Arc<Chunk>, slot: usize, plain: &[u8; KEY_LEN]) -> Result<Self, CoreError> {
        let mut key = Self { chunk, slot };
        seal::seal(plain, key.sealed_mut())?;
        Ok(key)
    }

    /// 같은 키를 담은 새 슬롯. 봉인한 바이트를 그대로 복사하고 평문으로 풀지 않습니다.
    pub(crate) fn duplicate(&self) -> Result<Self, CoreError> {
        let (chunk, slot) = take_slot()?;
        let mut key = Self { chunk, slot };
        key.sealed_mut().copy_from_slice(self.sealed());
        Ok(key)
    }

    /// 키를 스택의 임시 버퍼에 풀어 클로저에 빌려 줍니다. 클로저가 끝나면(패닉 포함) 지웁니다.
    ///
    /// 봉인 값을 열지 못하면(메모리가 깨짐) 프로세스를 끝냅니다.
    pub(crate) fn expose<R>(&self, f: impl FnOnce(&[u8; KEY_LEN]) -> R) -> R {
        let mut plain = Zeroizing::new([0u8; KEY_LEN]);
        if !seal::open(self.sealed(), &mut plain) {
            std::process::abort();
        }
        f(&plain)
    }

    fn sealed(&self) -> &[u8; SEALED_LEN] {
        // SAFETY: 슬롯 번호는 `page.len / SEALED_LEN`보다 작아 범위 안이고, 이 슬롯은 `self`만
        // 가집니다. 쓰기는 `&mut self`인 `sealed_mut`에서만 합니다.
        unsafe { self.chunk.page.bytes(self.slot * SEALED_LEN) }
    }

    fn sealed_mut(&mut self) -> &mut [u8; SEALED_LEN] {
        // SAFETY: 위와 같고, `&mut self`라 이 슬롯의 다른 참조가 없습니다.
        unsafe { self.chunk.page.bytes_mut(self.slot * SEALED_LEN) }
    }
}

impl Drop for ProtectedKey {
    fn drop(&mut self) {
        self.sealed_mut().zeroize();
        self.chunk.give(self.slot);
    }
}

/// 테스트 전용: `f` 안에서 이 스레드가 새 슬롯을 잡으면 `OutOfMemory`입니다.
#[cfg(test)]
pub(crate) fn fail_new_slots<R>(f: impl FnOnce() -> R) -> R {
    fault::with(fault::Fault::Slot, f)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "테스트 코드"
    )]

    use std::process::Command;

    use super::fault::{self, Fault};
    use super::*;

    /// 누가 봐도 가짜인 키. 바이트마다 달라 부분 일치를 찾기 쉽습니다.
    fn test_key() -> [u8; KEY_LEN] {
        std::array::from_fn(|i| 0xa0 ^ i as u8)
    }

    fn plain_of(key: &ProtectedKey) -> [u8; KEY_LEN] {
        key.expose(|k| *k)
    }

    /// 봉인 값에 평문 키나 그 8바이트 조각이 그대로 들어 있지 않습니다(이중 보호, 위협 33).
    #[test]
    fn sealed_slot_does_not_hold_plain_key() {
        let k = test_key();
        let key = ProtectedKey::new(&k).unwrap();
        let sealed = key.sealed();
        assert_ne!(sealed[..], [0u8; SEALED_LEN][..]);
        for piece in k.windows(8) {
            assert!(
                !sealed.windows(8).any(|w| w == piece),
                "봉인 값에 평문 조각이 있습니다"
            );
        }
        assert_eq!(plain_of(&key), k);
    }

    /// 같은 키를 두 번 봉인해도 봉인 값이 다릅니다(nonce가 봉인마다 새로움). Windows의
    /// `CryptProtectMemory`는 같은 입력에 같은 값을 내므로 Windows 밖에서만 봅니다.
    #[cfg(not(windows))]
    #[test]
    fn each_seal_uses_fresh_nonce() {
        let k = test_key();
        let a = ProtectedKey::new(&k).unwrap();
        let b = ProtectedKey::new(&k).unwrap();
        assert_ne!(a.sealed(), b.sealed());
    }

    /// `duplicate`는 다른 슬롯에 독립된 사본을 만들고, 원본을 버려도 사본은 그대로입니다.
    #[test]
    fn duplicate_makes_independent_slot() {
        let k = test_key();
        let a = ProtectedKey::new(&k).unwrap();
        let b = a.duplicate().unwrap();
        assert_ne!(a.sealed().as_ptr(), b.sealed().as_ptr());
        assert_eq!(a.sealed(), b.sealed());
        drop(a);
        assert_eq!(plain_of(&b), k);
    }

    /// `Drop`이 슬롯을 지우고 빈 슬롯으로 돌려줍니다.
    #[test]
    fn drop_zeroes_and_returns_slot() {
        let chunk = Chunk::new().unwrap();
        let slot = chunk.take().unwrap();
        let key = ProtectedKey::new_in(Arc::clone(&chunk), slot, &test_key()).unwrap();
        drop(key);
        // SAFETY: 슬롯 범위 안이고, 이 슬롯을 가진 키를 버려 다른 참조가 없습니다.
        let bytes = unsafe { chunk.page.bytes::<SEALED_LEN>(slot * SEALED_LEN) };
        assert_eq!(bytes[..], [0u8; SEALED_LEN][..]);
        assert_eq!(chunk.take(), Some(slot));
    }

    /// 덩어리의 마지막 키를 버리면 매핑이 해제됩니다. 테스트가 함께 돌아 다른 스레드가 같은 주소에
    /// 새 매핑을 만들 수 있으므로 몇 번 다시 해 봅니다.
    #[test]
    fn last_key_unmaps_chunk() {
        for _ in 0..16 {
            let chunk = Chunk::new().unwrap();
            let slot = chunk.take().unwrap();
            let data = chunk.page.data.cast_const();
            let key = ProtectedKey::new_in(chunk, slot, &test_key()).unwrap();
            assert!(region::query(data).is_ok());
            drop(key);
            if matches!(region::query(data), Err(region::Error::UnmappedRegion)) {
                return;
            }
        }
        panic!("마지막 키를 버린 뒤에도 매핑이 남았습니다");
    }

    /// 데이터 페이지 앞뒤가 접근 금지 페이지이고, 데이터 페이지는 읽고 쓸 수 있습니다.
    #[test]
    fn data_page_sits_between_guard_pages() {
        let page = GuardedPage::new().unwrap();
        let data = page.data.cast_const();
        let before = data.wrapping_sub(page.len);
        let after = data.wrapping_add(page.len);
        assert_eq!(
            region::query(data).unwrap().protection(),
            Protection::READ_WRITE
        );
        for guard in [before, after] {
            assert_eq!(region::query(guard).unwrap().protection(), Protection::NONE);
        }
    }

    /// 키가 여러 덩어리에 걸쳐도 각자 제 키를 돌려줍니다.
    #[test]
    fn pool_grows_past_one_chunk() {
        let per_chunk = region::page::size() / SEALED_LEN;
        let keys: Vec<_> = (0..=per_chunk)
            .map(|i| {
                let mut k = test_key();
                k[..8].copy_from_slice(&(i as u64).to_le_bytes());
                (k, ProtectedKey::new(&k).unwrap())
            })
            .collect();
        let chunks: std::collections::HashSet<_> =
            keys.iter().map(|(_, p)| Arc::as_ptr(&p.chunk)).collect();
        assert!(chunks.len() >= 2);
        for (k, p) in &keys {
            assert_eq!(plain_of(p), *k);
        }
    }

    /// 클로저가 패닉해도 키를 계속 쓸 수 있습니다(임시 버퍼는 풀리면서 지워짐).
    #[test]
    fn expose_survives_panicking_closure() {
        let k = test_key();
        let key = ProtectedKey::new(&k).unwrap();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            key.expose(|_| std::panic::resume_unwind(Box::new(())))
        }));
        assert!(r.is_err());
        assert_eq!(plain_of(&key), k);
    }

    /// 고정에 실패하면 키를 그대로 봉인해 계속 쓰고, 실패를 알립니다.
    #[test]
    fn lock_failure_keeps_working_and_is_reported() {
        let chunk = fault::with(Fault::Lock, Chunk::new).unwrap();
        assert!(chunk.page._lock.is_none());
        assert!(key_memory_lock_failed());
        let slot = chunk.take().unwrap();
        let key = ProtectedKey::new_in(chunk, slot, &test_key()).unwrap();
        assert_eq!(plain_of(&key), test_key());
    }

    /// 새 슬롯을 잡지 못하면 새 키와 사본 모두 `OutOfMemory`이고, 원래 키는 그대로입니다.
    #[test]
    fn slot_failure_is_an_error() {
        let key = ProtectedKey::new(&test_key()).unwrap();
        assert_eq!(
            fail_new_slots(|| ProtectedKey::new(&test_key())).err(),
            Some(CoreError::OutOfMemory)
        );
        assert_eq!(
            fail_new_slots(|| key.duplicate()).err(),
            Some(CoreError::OutOfMemory)
        );
        assert_eq!(plain_of(&key), test_key());
    }

    /// 보호 페이지를 만들지 못하면 키 자리를 만들지 않고 `OutOfMemory`입니다.
    #[test]
    fn guard_failure_is_an_error() {
        assert_eq!(
            fault::with(Fault::Protect, Chunk::new).err(),
            Some(CoreError::OutOfMemory)
        );
        assert_eq!(
            fault::with(Fault::Protect, GuardedPage::new).err(),
            Some(CoreError::OutOfMemory)
        );
    }

    /// 보호 메모리로 바꾼 뒤에도 키 묶음을 스레드 사이에 옮기고 나눠 쓸 수 있습니다.
    #[test]
    fn key_types_stay_send_and_sync() {
        fn send_sync<T: Send + Sync>() {}
        send_sync::<ProtectedKey>();
        send_sync::<crate::VaultKeys>();
        send_sync::<crate::Unlocked>();
        send_sync::<crate::Rekeyer>();
    }

    /// 자식 프로세스에서 [`guard_page_child`]를 돌릴 때 켜는 환경 변수.
    const GUARD_CHILD_ENV: &str = "PASSVAULT_GUARD_PAGE_CHILD";

    /// 보호 페이지를 읽으면 프로세스가 죽습니다. 이 테스트 바이너리를 자식으로 다시 띄워
    /// [`guard_page_child`]만 돌립니다.
    #[test]
    #[allow(
        clippy::disallowed_methods,
        reason = "외부 프로그램이 아니라 이 테스트 바이너리 자신(current_exe)을 띄웁니다"
    )]
    fn guard_page_access_kills_process() {
        let out = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "protected::tests::guard_page_child",
                "--test-threads=1",
                "--nocapture",
            ])
            .env(GUARD_CHILD_ENV, "1")
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("running 1 test"),
            "자식이 테스트를 찾지 못했습니다"
        );
        assert!(
            !out.status.success(),
            "보호 페이지를 읽었는데 살아 있습니다"
        );
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            assert!(out.status.signal().is_some(), "신호로 끝나지 않았습니다");
        }
    }

    /// [`guard_page_access_kills_process`]의 자식. 환경 변수가 없으면 아무것도 하지 않습니다.
    #[test]
    fn guard_page_child() {
        if std::env::var_os(GUARD_CHILD_ENV).is_none() {
            return;
        }
        let page = GuardedPage::new().unwrap();
        // SAFETY: 일부러 데이터 페이지 바로 앞(보호 페이지)의 한 바이트를 읽습니다. 매핑 안의
        // 주소이고, 접근 금지라 OS가 프로세스를 끝내는 것을 확인하는 테스트입니다.
        let byte = unsafe { std::ptr::read_volatile(page.data.sub(1)) };
        std::hint::black_box(byte);
    }
}
