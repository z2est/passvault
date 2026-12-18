//! 복구 키와 복구 KEK.

use bip39::{Language, Mnemonic};
use passvault_types::canon::Value;
use passvault_types::{KeyRef, VaultId};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::hkdf_sha256;
use crate::keys::hkdf_info;
use crate::limits::{
    KEY_LEN, Limit, MAX_RECOVERY_PHRASE_INPUT, RECOVERY_ENTROPY_LEN, RECOVERY_WORDS, SALT_LEN,
};
use crate::secret::Writer;
use crate::{CoreError, SecretBytes, SecretString};

/// BIP39 영어 24단어 복구 키. 256비트 엔트로피를 담습니다.
///
/// # Security
///
/// - [`SecretBytes`]와 같이 `Debug`, `Display`, `Clone`, `Serialize`가 없고 `Drop`에서 지웁니다.
/// - BIP39 시드(PBKDF2)를 쓰지 않고 엔트로피를 HKDF에 바로 넣습니다.
/// - `bip39`는 `zeroize` 기능으로 `Mnemonic`을 `Drop`에서 지웁니다. 엔트로피는
///   `to_entropy_array`로 받아 바로 옮기고 지웁니다(`Vec`을 돌려주는 `to_entropy`를 쓰지 않음).
/// - `bip39` 3.0.0 안에서 지울 수 없는 사본:
///   - [`RecoveryPhrase::parse`]: `parse_in_normalized`가 단어 비트 배열(`[bool; 264]`)과 엔트로피
///     32바이트 전체를 지역 배열(`[u8; 32]`)에 만들고, 체크섬을 `bitcoin_hashes`의 SHA-256 엔진
///     (지우기 기능 없음)으로 계산해 엔트로피가 그 블록 버퍼에도 남습니다.
///   - [`RecoveryPhrase::words`]: `from_entropy_in`이 같은 SHA-256 엔진에 엔트로피를 넣고, 엔트로피와
///     체크섬 비트 배열(`[bool; 264]`)을 스택에 둡니다.
///   - 두 함수 모두 단어 번호 배열(`[u16; 24]`, 엔트로피와 체크섬을 11비트씩 담음)을 지역 변수로
///     만든 뒤 `Mnemonic`에 옮깁니다. `Mnemonic`은 지워지지만 지역 사본은 남습니다.
pub struct RecoveryPhrase {
    // 언제나 정확히 32바이트입니다.
    entropy: SecretBytes,
}

impl RecoveryPhrase {
    /// OS 난수로 새 복구 키를 만듭니다. 볼트 생성과 키 교체만 부릅니다.
    pub(crate) fn generate() -> Result<Self, CoreError> {
        Ok(Self {
            entropy: SecretBytes::random(RECOVERY_ENTROPY_LEN)?,
        })
    }

    /// 사용자가 입력한 24단어를 해석합니다.
    ///
    /// 입력 길이가 [`MAX_RECOVERY_PHRASE_INPUT`]을 넘으면 `LimitExceeded(RecoveryPhraseInput)`입니다.
    /// 앞뒤 공백을 지우고 유니코드 공백(U+3000 전각 공백 포함)으로 나눈 뒤 ASCII 소문자로 바꿉니다.
    /// 정확히 24단어가 아니거나, BIP39 영어 단어 목록 밖 단어(축약, ASCII가 아닌 글자 포함)가
    /// 있거나, 체크섬이 틀리면 `InvalidRecoveryPhrase`입니다. `input`은 이 함수 안에서 지워집니다.
    ///
    /// # Security
    ///
    /// 정리한 단어는 입력 길이만큼 미리 잡은 비밀 버퍼에 쓰고, 단어 목록의 글자는 모두 ASCII라
    /// `bip39`가 NFKD 정규화용 `String`을 따로 만들지 않도록 `parse_in_normalized`에 넘깁니다.
    pub fn parse(input: SecretString) -> Result<Self, CoreError> {
        input.expose(|s| {
            if s.len() > MAX_RECOVERY_PHRASE_INPUT {
                return Err(CoreError::LimitExceeded(Limit::RecoveryPhraseInput));
            }
            // 단어 사이 공백 하나는 입력의 공백 글자 하나 이상을 대신하므로 입력보다 길어지지 않습니다.
            let mut words = SecretBytes::zeroed(s.len());
            let len = words
                .expose_mut(|buf| normalize_words(s, buf))
                .ok_or(CoreError::InvalidRecoveryPhrase)?;
            words.expose(|buf| {
                let phrase = buf
                    .get(..len)
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .ok_or(CoreError::InvalidRecoveryPhrase)?;
                let mnemonic = Mnemonic::parse_in_normalized(Language::English, phrase)
                    .map_err(|_| CoreError::InvalidRecoveryPhrase)?;
                Self::from_mnemonic(&mnemonic)
            })
        })
    }

    /// 화면 표시용 24단어. 소문자 단어를 공백 하나로 잇습니다. 호출한 쪽이 다 쓰면 버립니다.
    ///
    /// # Security
    ///
    /// 결과는 정확한 길이로 미리 잡은 비밀 버퍼에 씁니다.
    pub fn words(&self) -> SecretString {
        let mnemonic = self
            .entropy
            .expose(|e| Mnemonic::from_entropy_in(Language::English, e));
        // 엔트로피는 언제나 32바이트이고 버퍼는 정확한 길이라 실패하지 않습니다. 실패한다면 일부만
        // 쓴 단어 대신 빈 문자열을 돌려줍니다.
        let words = mnemonic.ok().and_then(|mnemonic| {
            let len = mnemonic
                .words()
                .map(str::len)
                .sum::<usize>()
                .saturating_add(mnemonic.word_count().saturating_sub(1));
            let mut out = SecretBytes::zeroed(len);
            out.expose_mut(|buf| write_joined(mnemonic.words(), &mut Writer::new(buf)))?;
            SecretString::from_utf8(out)
        });
        words.unwrap_or_else(SecretString::empty)
    }

    /// `KEK_rec = HKDF(salt = recovery_salt, ikm = entropy,
    /// info = canon(LIST[TEXT "passvault/v1/hkdf", TEXT "kek-recovery", BYTES vault_id, UINT epoch, BYTES key_id]), L = 32)`.
    pub(crate) fn kek(
        &self,
        recovery_salt: &[u8; SALT_LEN],
        vault_id: &VaultId,
        key: KeyRef,
    ) -> Result<SecretBytes, CoreError> {
        let info = hkdf_info(
            "kek-recovery",
            &[
                Value::Bytes(vault_id.as_bytes()),
                Value::Uint(key.epoch.get()),
                Value::Bytes(key.key_id.as_bytes()),
            ],
        )?;
        self.entropy
            .expose(|ikm| hkdf_sha256(recovery_salt, ikm, &info, KEY_LEN))
    }

    fn from_mnemonic(mnemonic: &Mnemonic) -> Result<Self, CoreError> {
        let (mut array, len) = mnemonic.to_entropy_array();
        let entropy = array
            .get_mut(..len)
            .filter(|e| e.len() == RECOVERY_ENTROPY_LEN)
            .map(SecretBytes::take_from);
        array.zeroize();
        entropy
            .map(|entropy| Self { entropy })
            .ok_or(CoreError::InvalidRecoveryPhrase)
    }

    /// 테스트 전용: 엔트로피를 직접 넣습니다.
    #[cfg(test)]
    pub(crate) fn from_entropy_for_tests(entropy: [u8; RECOVERY_ENTROPY_LEN]) -> Self {
        let mut entropy = entropy;
        Self {
            entropy: SecretBytes::take_from(&mut entropy),
        }
    }

    /// 테스트 전용: 엔트로피를 빌려 줍니다.
    #[cfg(test)]
    pub(crate) fn expose_entropy<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        self.entropy.expose(f)
    }
}

impl ZeroizeOnDrop for RecoveryPhrase {}

/// 유니코드 공백으로 나눈 단어를 공백 하나로 이어 `buf`에 쓰고 ASCII 소문자로 바꿉니다. 쓴 길이를
/// 돌려줍니다. 정확히 24단어가 아니거나 ASCII가 아닌 글자가 든 단어(목록에 없음)가 있으면 `None`이고,
/// 25번째 단어에서 더 보지 않습니다.
fn normalize_words(input: &str, buf: &mut [u8]) -> Option<usize> {
    let mut words = input.split_whitespace();
    let mut count = 0;
    let mut w = Writer::new(buf);
    write_joined(
        words.by_ref().take(RECOVERY_WORDS).inspect(|_| count += 1),
        &mut w,
    )?;
    let len = w.len();
    let joined = buf.get_mut(..len)?;
    if count != RECOVERY_WORDS || words.next().is_some() || !joined.is_ascii() {
        return None;
    }
    joined.make_ascii_lowercase();
    Some(len)
}

/// 단어를 공백 하나로 이어 씁니다. 자리가 모자라면 `None`입니다.
fn write_joined<'a>(words: impl Iterator<Item = &'a str>, w: &mut Writer<'_>) -> Option<()> {
    for (i, word) in words.enumerate() {
        if i > 0 {
            w.push(b" ")?;
        }
        w.push(word.as_bytes())?;
    }
    Some(())
}
