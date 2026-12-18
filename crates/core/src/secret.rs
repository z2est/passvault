//! 비밀 타입.
//!
//! 세 타입 모두 `Debug`, `Display`, `Clone`, `Serialize`를 구현하지 않고, `Drop`에서 버퍼를
//! 지웁니다. 값은 클로저로만 꺼냅니다. 이 성질은 타입 정의로 보입니다. 어느
//! 타입에도 그 트레이트의 `derive`나 `impl`이 없습니다.

use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::CoreError;
use crate::limits::{Limit, MAX_MASTER_PASSWORD_INPUT, NFKC_BUFFER_FACTOR};

/// 키와 평문 비밀값을 담는 고정 크기 버퍼.
///
/// 만든 뒤 크기가 바뀌지 않으므로 재할당으로 옛 버퍼가 남지 않습니다.
///
/// # Security
///
/// - `Debug`, `Display`, `Clone`, `Serialize`가 없습니다. 로그, 오류, 복사본으로 새지 않게
///   하기 위해서입니다. 값은 [`SecretBytes::expose`]의 클로저 안에서만 봅니다.
/// - `Drop`에서 버퍼 전체를 `zeroize`로 지웁니다.
/// - 클로저 밖으로 바이트를 옮겨 담지 않습니다(`to_vec` 등). 옮겨야 하면 다른 비밀 타입으로
///   옮깁니다.
pub struct SecretBytes {
    // 만들 때 길이와 용량이 같고, 길이를 바꾸는 API가 없습니다.
    buf: Vec<u8>,
}

impl SecretBytes {
    /// 0으로 채운 `len`바이트 버퍼를 만듭니다. 크기를 먼저 정하고 안에 씁니다.
    pub fn zeroed(len: usize) -> Self {
        Self { buf: vec![0; len] }
    }

    /// `src`를 정확한 크기로 복사한 뒤 `src`를 용량 전체까지 지우고 비웁니다.
    ///
    /// # Security
    ///
    /// `src`가 그전에 재할당된 적이 있으면 그 옛 버퍼는 지울 수 없습니다. 비밀값을 담을 `Vec`은
    /// 처음부터 필요한 용량으로 만듭니다.
    pub fn copy_from(src: &mut Vec<u8>) -> Self {
        let out = Self::copy_from_slice(src);
        src.zeroize();
        out
    }

    /// OS 난수(`getrandom`)로 채운 `len`바이트 버퍼를 만듭니다.
    pub fn random(len: usize) -> Result<Self, CoreError> {
        let mut out = Self::zeroed(len);
        getrandom::fill(&mut out.buf).map_err(|_| CoreError::Rng)?;
        Ok(out)
    }

    /// 바이트 길이.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// 길이가 0인지.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// 바이트를 클로저에 빌려 줍니다.
    ///
    /// # Security
    ///
    /// 클로저 안에서 바이트를 `Vec`, `String`으로 복사하거나 로그에 쓰지 않습니다.
    pub fn expose<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        f(&self.buf)
    }

    /// 바이트를 고칠 수 있게 클로저에 빌려 줍니다. 길이는 바뀌지 않습니다.
    ///
    /// # Security
    ///
    /// [`SecretBytes::expose`]와 같습니다.
    pub fn expose_mut<R>(&mut self, f: impl FnOnce(&mut [u8]) -> R) -> R {
        f(&mut self.buf)
    }

    /// 슬라이스를 정확한 크기로 복사합니다. 원본을 지우는 것은 호출한 쪽의 일입니다.
    pub(crate) fn copy_from_slice(src: &[u8]) -> Self {
        let mut out = Self::zeroed(src.len());
        out.buf.copy_from_slice(src);
        out
    }

    /// `cap`바이트로 미리 잡은 비밀 버퍼에 `write`로 앞에서부터 쓰고, 쓴 만큼을 정확한 크기로 옮깁니다.
    /// 미리 잡은 버퍼는 지워집니다. 자리가 모자라면(`write`가 `None`)
    /// `None`이고 버퍼를 키우지 않습니다.
    pub(crate) fn write_exact(
        cap: usize,
        write: impl FnOnce(&mut Writer<'_>) -> Option<()>,
    ) -> Option<Self> {
        let mut staging = Self::zeroed(cap);
        let n = staging.expose_mut(|buf| {
            let mut w = Writer::new(buf);
            write(&mut w).map(|()| w.len())
        })?;
        staging.expose(|b| b.get(..n).map(Self::copy_from_slice))
    }

    /// 슬라이스를 정확한 크기로 복사한 뒤 원본을 지웁니다.
    pub(crate) fn take_from(src: &mut [u8]) -> Self {
        let out = Self::copy_from_slice(src);
        src.zeroize();
        out
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

impl ZeroizeOnDrop for SecretBytes {}

/// UTF-8 평문 비밀값.
///
/// # Security
///
/// [`SecretBytes`]와 같습니다. `Debug`, `Display`, `Clone`, `Serialize`가 없고 `Drop`에서
/// 지웁니다.
pub struct SecretString {
    // 언제나 올바른 UTF-8입니다. 만드는 길은 `String`·`&str`에서 복사하는 것, 빈 문자열, 이 크레이트
    // 안의 `from_utf8`뿐입니다.
    bytes: SecretBytes,
}

impl SecretString {
    /// `src`를 정확한 크기로 복사한 뒤 `src` 버퍼를 용량 전체까지 지우고 비웁니다.
    ///
    /// # Security
    ///
    /// [`SecretBytes::copy_from`]과 같습니다. `src`가 그전에 재할당된 적이 있으면 옛 버퍼는
    /// 지울 수 없습니다.
    pub fn copy_from(src: &mut String) -> Self {
        let bytes = SecretBytes::copy_from_slice(src.as_bytes());
        src.zeroize();
        Self { bytes }
    }

    /// UTF-8 바이트 길이.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// 길이가 0인지.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// 문자열을 클로저에 빌려 줍니다.
    ///
    /// # Security
    ///
    /// 클로저 안에서 문자열을 `String`으로 복사하거나 로그에 쓰지 않습니다.
    pub fn expose<R>(&self, f: impl FnOnce(&str) -> R) -> R {
        // 만드는 길이 UTF-8만 받으므로 실패하지 않습니다. 실패한다면 빈 문자열을 넘겨 값이
        // 새지 않게 합니다.
        self.bytes
            .expose(|b| f(std::str::from_utf8(b).unwrap_or_default()))
    }

    /// 문자열 조각을 정확한 크기로 복사합니다. 원본을 지우는 것은 호출한 쪽의 일입니다.
    pub(crate) fn copy_from_str(src: &str) -> Self {
        Self {
            bytes: SecretBytes::copy_from_slice(src.as_bytes()),
        }
    }

    /// 빈 문자열.
    pub(crate) fn empty() -> Self {
        Self {
            bytes: SecretBytes::zeroed(0),
        }
    }

    /// 올바른 UTF-8이면 감쌉니다. 아니면 `bytes`를 지우고 `None`입니다.
    pub(crate) fn from_utf8(bytes: SecretBytes) -> Option<Self> {
        bytes
            .expose(|b| std::str::from_utf8(b).is_ok())
            .then_some(Self { bytes })
    }
}

impl ZeroizeOnDrop for SecretString {}

/// NFKC 정규화를 끝낸 마스터 비밀번호.
///
/// # Security
///
/// - [`SecretBytes`]와 같이 `Debug`, `Display`, `Clone`, `Serialize`가 없고 `Drop`에서 지웁니다.
/// - 정규화 전 입력은 [`MasterPassword::new`]가 받아 바로 지웁니다. 정규화 결과는 입력 × 18바이트로
///   미리 잡은 비밀 버퍼에 문자 단위로 쓰고, 정확한 크기로 옮긴 뒤 그 버퍼를 지웁니다.
/// - 정규화 라이브러리(`unicode-normalization` 0.1.26)의 분해·재조합 버퍼는 지울 수 없습니다.
///   `Decompositions`는 `TinyVec<[(u8, char); 4]>`, `Recompositions`는 `TinyVec<[char; 4]>`라 대기
///   글자가 네 개까지는 반복자 안(스택)에, 다섯 개 이상이면 힙으로 넘어가 지우지 않고 해제됩니다.
///   한 글자가 여러 글자로 분해되는 입력(U+FDFA는 18글자)이나 결합 부호가 다섯 개 이상 이어진
///   입력이 힙으로 넘어갑니다.
pub struct MasterPassword {
    nfkc: SecretBytes,
}

impl MasterPassword {
    /// 입력을 NFKC로 정규화합니다.
    ///
    /// 정규화 전 길이가 [`MAX_MASTER_PASSWORD_INPUT`]을 넘으면
    /// `LimitExceeded(MasterPasswordInput)`, 결과가 빈 문자열이면 `Malformed("master_password")`입니다.
    /// `input`은 어느 경우든 이 함수 안에서 지워집니다.
    pub fn new(input: SecretString) -> Result<Self, CoreError> {
        input.expose(|s| {
            if s.len() > MAX_MASTER_PASSWORD_INPUT {
                return Err(CoreError::LimitExceeded(Limit::MasterPasswordInput));
            }
            // 정규화는 입력보다 18배를 넘게 늘지 않으므로 버퍼가 모자라지 않습니다. 모자라면
            // 입력이 상한을 넘은 것과 같게 거부합니다.
            let nfkc = SecretBytes::write_exact(s.len().saturating_mul(NFKC_BUFFER_FACTOR), |w| {
                s.nfkc().try_for_each(|c| w.push_char(c))
            })
            .ok_or(CoreError::LimitExceeded(Limit::MasterPasswordInput))?;
            if nfkc.is_empty() {
                return Err(CoreError::Malformed("master_password"));
            }
            Ok(Self { nfkc })
        })
    }

    /// 정규화한 UTF-8 바이트를 클로저에 빌려 줍니다. KDF에 넣을 때만 씁니다.
    pub(crate) fn expose<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        self.nfkc.expose(f)
    }

    /// 새 비밀번호로 정할 수 있는지 봅니다. 볼트 생성, 비밀번호 변경, 복구 키로 재설정, 키 교체가
    /// wrap을 만들기 전에 부르고, 잠금 해제는 부르지 않습니다.
    ///
    /// NFKC 결과에 이 크레이트가 쓰는 `unicode-normalization`의 Unicode 판에서 아직 할당되지 않은
    /// 글자가 있으면 `Malformed("master_password.unassigned")`입니다. 사용자 정의 영역(U+E000 ~
    /// U+F8FF, 15·16번 평면)과 비문자(U+FDD0 ~ U+FDEF, 각 평면의 U+xFFFE·U+xFFFF)는 앞으로도
    /// 할당되지 않으므로 받습니다.
    ///
    /// # Security
    ///
    /// Unicode 정규화 안정성 정책은 할당된 글자만 든 문자열의 정규화가 다음 판에서도 같다고
    /// 보장합니다. 미할당 글자는 지금 판에서 그대로 남지만, 다음 판에서 호환 분해나 결합 등급을
    /// 받으면 NFKC 결과가 바뀌어 그 비밀번호로 볼트가 열리지 않습니다. 새 비밀번호에서 이런 글자를
    /// 막으면 `unicode-normalization` 판을 올려도 기존 비밀번호가 계속 열립니다(판을 내리면 이
    /// 보장이 없습니다).
    pub(crate) fn check_stable(&self) -> Result<(), CoreError> {
        let stable = self.nfkc.expose(|b| {
            std::str::from_utf8(b).is_ok_and(|s| s.chars().all(is_normalization_stable))
        });
        if stable {
            Ok(())
        } else {
            Err(CoreError::Malformed("master_password.unassigned"))
        }
    }
}

/// 이 판에서 할당된 글자, 사용자 정의 영역, 비문자는 다음 Unicode 판에서도 정규화가 같습니다.
fn is_normalization_stable(c: char) -> bool {
    let cp = u32::from(c);
    let private_use = matches!(cp, 0xE000..=0xF8FF | 0xF_0000..=0xF_FFFD | 0x10_0000..=0x10_FFFD);
    let noncharacter = matches!(cp, 0xFDD0..=0xFDEF) || cp & 0xFFFE == 0xFFFE;
    unicode_normalization::char::is_public_assigned(c) || private_use || noncharacter
}

impl ZeroizeOnDrop for MasterPassword {}

/// 미리 잡은 비밀 버퍼에 앞에서부터 씁니다. 자리가 모자라면 `None`이고 버퍼를 키우지 않습니다.
pub(crate) struct Writer<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> Writer<'a> {
    pub(crate) fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, len: 0 }
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn push(&mut self, bytes: &[u8]) -> Option<()> {
        let end = self.len.checked_add(bytes.len())?;
        self.buf.get_mut(self.len..end)?.copy_from_slice(bytes);
        self.len = end;
        Some(())
    }

    pub(crate) fn push_char(&mut self, c: char) -> Option<()> {
        let end = self.len.checked_add(c.len_utf8())?;
        c.encode_utf8(self.buf.get_mut(self.len..end)?);
        self.len = end;
        Some(())
    }
}
