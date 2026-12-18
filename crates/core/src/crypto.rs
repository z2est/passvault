//! 표준 암호 함수를 감싼 크레이트 내부 도우미.
//!
//! `HKDF(salt, ikm, info, L)`, `HMAC(k, m)`, `AEAD(k, n, aad, p)`(XChaCha20-Poly1305)를
//! RustCrypto 크레이트로 계산합니다. 알고리즘을 새로 만들지 않고, 입력 순서만 이 문서의 표기에
//! 고정합니다.

use chacha20poly1305::{AeadInOut, Tag, XChaCha20Poly1305, XNonce};
// chacha20poly1305 안의 스트림 래퍼 키스트림 버퍼에 zeroize 기능을 켜려고 의존합니다. 직접 부르지
// 않습니다.
use cipher as _;
use hkdf::Hkdf;
#[cfg(test)]
use hmac::Mac;
use hmac::{Hmac, KeyInit};
use passvault_types::canon::Value;
use passvault_types::limits::{NONCE_LEN, TAG_LEN};
use passvault_types::{KeyRef, TypesError, VaultId};
// chacha20poly1305 안의 Poly1305 상태에 zeroize 기능을 켜려고 의존합니다. 직접 부르지 않습니다.
use poly1305 as _;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::limits::KEY_LEN;
use crate::{CoreError, SecretBytes};

/// SHA-256 블록 길이(HMAC 키 블록).
const HMAC_BLOCK_LEN: usize = 64;

/// AAD의 첫 원소.
const AAD_LABEL: &str = "passvault/v1/aad";

/// `canon` LIST 머리(태그 `0x04` ‖ `u32be(개수)`).
///
/// 평문이 든 `canon` 값을 `Vec`에 만들지 않고 HMAC이나 비밀 버퍼에 조각으로 이어 쓸 때만 씁니다.
/// 결과가 `Value::encode`와 같은지는 테스트(`src/kat_seal.rs`)가 확인합니다.
pub(crate) const fn canon_list_header(count: u32) -> [u8; 5] {
    let n = count.to_be_bytes();
    [0x04, n[0], n[1], n[2], n[3]]
}

/// HKDF-SHA256(RFC 5869) Extract 후 Expand, 출력 `len`바이트.
///
/// # Security
///
/// 출력은 비밀 버퍼에 바로 씁니다. Extract가 돌려주는 PRK 사본은 곧바로 지우고, 확장에 쓰는
/// HMAC 상태는 `hmac`의 `zeroize` 기능으로 `Drop`에서 지워집니다.
///
/// `hkdf` 0.13.0의 Expand(`expand_multi_info`)는 출력 블록(32바이트)마다 HMAC 결과를 지역 변수
/// `prev`(지우지 않는 `Output<H>`)에 두고 그대로 버립니다. `len`이 32이면 마지막 블록이 곧 파생
/// 키·복구 KEK 전체이므로 그 사본이 스택에 남습니다. 지우려면 HKDF를 직접 조합해야 해서(알고리즘
/// 직접 구현 금지) 받아들입니다.
pub(crate) fn hkdf_sha256(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    len: usize,
) -> Result<SecretBytes, CoreError> {
    let (mut prk, hk) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    prk.as_mut_slice().zeroize();
    let mut okm = SecretBytes::zeroed(len);
    okm.expose_mut(|out| hk.expand(info, out))
        .map_err(|_| CoreError::Malformed("hkdf.length"))?;
    Ok(okm)
}

/// HMAC-SHA256, 출력 32바이트, 자르지 않음.
///
/// # Security
///
/// 결과는 MAC 값이라 비밀이 아닙니다. 검증할 때는 이 값을 `==`로 비교하지 말고
/// `subtle`로 상수 시간에 비교합니다.
#[cfg(test)]
pub(crate) fn hmac_sha256(key: &[u8], msg: &[u8]) -> Result<[u8; 32], CoreError> {
    // HMAC은 어떤 길이의 키든 받으므로 실제로는 실패하지 않습니다.
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key)
        .map_err(|_| CoreError::Malformed("hmac.key"))?;
    mac.update(msg);
    Ok(mac.finalize().into_bytes().into())
}

/// 32바이트 키로 입력을 조각으로 넣을 HMAC-SHA256 상태를 만듭니다.
///
/// HMAC은 블록(64바이트)보다 짧은 키를 끝에 0을 채워 씁니다(RFC 2104 2장). 키를 블록 길이로
/// 채워 넘겨 실패하는 경로가 없는 `KeyInit::new`를 씁니다. 결과는 [`hmac_sha256`]과 같습니다
/// (`src/kat_seal.rs`가 확인).
///
/// # Security
///
/// 채운 키 블록은 `Zeroizing`이라 이 함수가 끝나면 지워집니다. 상태 안의 키 패드는 `hmac`의
/// `zeroize` 기능으로 `Drop`에서 지워집니다. `hmac` 0.13.0 `HmacCore::new_from_slice`가 키 ⊕
/// ipad·opad를 만드는 지역 버퍼(`buf`, 끝에 키 ⊕ opad)는 지우지 않습니다(크레이트 문서의 목록).
pub(crate) fn hmac_key32(key: &[u8; KEY_LEN]) -> Hmac<Sha256> {
    let mut block = Zeroizing::new([0u8; HMAC_BLOCK_LEN]);
    block[..KEY_LEN].copy_from_slice(key);
    let block: &hmac::digest::Key<Hmac<Sha256>> = (&*block).into();
    <Hmac<Sha256> as KeyInit>::new(block)
}

/// 버릴 때 0으로 덮는 `canon` 인코딩.
///
/// 내용 해시 입력의 공개 값(제목, 아이디, URL, 파일 이름, 태그)과 칸 자리, 비밀 칸 AAD의 칸 경로처럼
/// 공개 문자열이 든 인코딩을 담습니다. HKDF `info`와 다른 AAD도 같은 도우미([`labeled_list`])를 거치므로
/// 함께 덮습니다.
///
/// # Security
///
/// [`Value::encode`]는 결과 길이만큼 한 번만 할당하므로 덮을 버퍼는 이 하나입니다. `Drop`에서
/// `zeroize`로 용량 끝까지 0으로 씁니다. 공개 문자열이 드는 LIST·TEXT·BYTES 인코딩은 길이
/// 상한에서만 실패하며 그때는 할당 전에 멈춰 덮을 버퍼가 없습니다. MAP은 키가 중복되면 할당 뒤에
/// 실패해 반쯤 쓴 버퍼를 덮지 않고 버리지만, 이 타입에 드는 MAP은 `wrap-password` AAD의 `MAP kdf`
/// (고정 키 다섯, 공개 문자열 없음)뿐입니다. 정렬용 임시 버퍼를 쓰는 SET은 이 크레이트의 공개
/// 문자열 인코딩에 없습니다.
///
/// `Zeroizing<Vec<u8>>` 대신 따로 둔 것은 테스트가 덮은 바이트 수를 `Drop`에서 세기 위해서입니다.
#[derive(Default)]
pub(crate) struct CanonBytes(Vec<u8>);

impl CanonBytes {
    /// `canon(value)`를 만듭니다.
    pub(crate) fn encode(value: &Value<'_>) -> Result<Self, TypesError> {
        value.encode().map(Self)
    }
}

impl std::ops::Deref for CanonBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for CanonBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for CanonBytes {
    fn drop(&mut self) {
        #[cfg(test)]
        probe::add(self.0.len());
        self.0.zeroize();
    }
}

/// `canon(LIST[TEXT domain, TEXT label, …rest])`. HKDF `info`와 AAD의
/// 공통 모양입니다. 버릴 때 덮습니다([`CanonBytes`]).
pub(crate) fn labeled_list(
    domain: &str,
    label: &str,
    rest: &[Value<'_>],
) -> Result<CanonBytes, CoreError> {
    let mut items = Vec::with_capacity(2 + rest.len());
    items.extend([Value::Text(domain), Value::Text(label)]);
    items.extend_from_slice(rest);
    Ok(CanonBytes::encode(&Value::List(items))?)
}

/// `canon(LIST[TEXT "passvault/v1/aad", TEXT label, BYTES vault_id, UINT epoch, BYTES key_id,
/// …rest])`. 모든 AAD가 볼트 ID와 키 세대를 이 순서로 셋째부터 담습니다.
pub(crate) fn aad(
    label: &str,
    vault_id: &VaultId,
    key: KeyRef,
    rest: &[Value<'_>],
) -> Result<CanonBytes, CoreError> {
    let mut items = Vec::with_capacity(3 + rest.len());
    items.extend([
        Value::Bytes(vault_id.as_bytes()),
        Value::Uint(key.epoch.get()),
        Value::Bytes(key.key_id.as_bytes()),
    ]);
    items.extend_from_slice(rest);
    labeled_list(AAD_LABEL, label, &items)
}

/// 봉인 nonce 24바이트를 OS 난수(`getrandom`)로 새로 만듭니다.
///
/// `test-params` 기능과 단위 테스트에서만 [`crate::testing::with_nonce`]가 정한 값을 돌려줍니다.
pub(crate) fn random_nonce() -> Result<[u8; NONCE_LEN], CoreError> {
    #[cfg(any(test, feature = "test-params"))]
    if let Some(n) = crate::testing::fixed_nonce() {
        return Ok(n);
    }
    random_bytes()
}

/// OS 난수(`getrandom`)로 `N`바이트를 만듭니다(nonce, salt).
pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N], CoreError> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|_| CoreError::Rng)?;
    Ok(out)
}

/// `AEAD(key, nonce, aad, plain)`: 새 버퍼에 `prefix ‖ 암호문 ‖ 태그 16바이트`를 만듭니다.
/// `prefix`는 블롭 파일 머리 같은 공개 바이트이고, 대부분 비어 있습니다.
///
/// # Security
///
/// 결과 버퍼는 한 번만 잡고, 평문을 복사한 자리에서 바로 암호화합니다(재할당 없음). 암호화에
/// 실패하면 평문이 든 버퍼를 지우고 돌려줍니다. 키는 `new_from_slice`가 참조로 받아
/// `XChaCha20Poly1305` 안에 한 번 복사하고, `zeroize` 기능으로 `Drop`에서 지웁니다.
pub(crate) fn aead_seal(
    prefix: &[u8],
    key: &[u8],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plain: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let mut out = Vec::new();
    out.try_reserve_exact(prefix.len() + plain.len() + TAG_LEN)
        .map_err(|_| CoreError::OutOfMemory)?;
    out.extend_from_slice(prefix);
    out.extend_from_slice(plain);
    let body = out.get_mut(prefix.len()..).unwrap_or_default();
    match encrypt_in_place(key, nonce, aad, body) {
        Ok(tag) => {
            out.extend_from_slice(&tag);
            Ok(out)
        }
        Err(e) => {
            out.zeroize();
            Err(e)
        }
    }
}

/// 버퍼의 평문을 제자리에서 암호화하고 태그를 돌려줍니다.
fn encrypt_in_place(
    key: &[u8],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; TAG_LEN], CoreError> {
    let cipher =
        XChaCha20Poly1305::new_from_slice(key).map_err(|_| CoreError::Malformed("aead.key"))?;
    let nonce = <&XNonce>::from(nonce);
    // 평문이 2^38바이트 가까이 되어야 실패합니다(크기 상한보다 훨씬 큼).
    let tag = cipher
        .encrypt_inout_detached(nonce, aad, buf.into())
        .map_err(|_| CoreError::Malformed("aead.length"))?;
    Ok(tag.into())
}

/// 암호문 ‖ 태그를 열어 미리 크기를 정한 비밀 버퍼(암호문 길이 − 16)에 평문을 둡니다.
/// 열지 못하면 `None`이고, 호출한 쪽이 자리에 맞는 오류(`SealAuth`, `UnlockFailed`
/// 등)로 바꿉니다.
///
/// # Security
///
/// 평문은 `Vec`을 거치지 않고 비밀 버퍼 안에서 제자리 복호화합니다(`decrypt_inout_detached`는 태그를
/// 먼저 확인하고 맞을 때만 복호화합니다). 실패하면 버퍼는 `Drop`에서 지워집니다.
pub(crate) fn aead_open(
    key: &[u8],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    sealed: &[u8],
) -> Option<SecretBytes> {
    let body_len = sealed.len().checked_sub(TAG_LEN)?;
    let (body, tag) = sealed.split_at(body_len);
    let cipher = XChaCha20Poly1305::new_from_slice(key).ok()?;
    let tag = <&Tag>::try_from(tag).ok()?;
    let mut plain = SecretBytes::zeroed(body_len);
    plain.expose_mut(|buf| {
        buf.copy_from_slice(body);
        cipher
            .decrypt_inout_detached(<&XNonce>::from(nonce), aad, buf.into(), tag)
            .ok()
    })?;
    Some(plain)
}

/// 이 크레이트 테스트가 [`CanonBytes`]로 덮은 바이트 수(덮기 전 길이)를 셉니다. 스레드마다 따로 셉니다.
#[cfg(test)]
pub(crate) mod probe {
    use std::cell::Cell;

    thread_local!(static WIPED: Cell<usize> = const { Cell::new(0) });

    pub(super) fn add(n: usize) {
        WIPED.with(|c| c.set(c.get() + n));
    }

    /// `f`가 도는 동안 덮은 바이트 수와 `f`의 결과.
    pub(crate) fn during<R>(f: impl FnOnce() -> R) -> (usize, R) {
        let before = WIPED.with(Cell::get);
        let out = f();
        (WIPED.with(Cell::get) - before, out)
    }
}
