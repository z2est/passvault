//! 처음 설정: 새 마스터 비밀번호 → 24단어 표시 → 3단어 확인 → 볼트 저장.
//!
//! 화면은 비밀번호를 Svelte 상태에 담지 않고 명령 인자로 곧바로 넘깁니다. 강도, 두 칸이
//! 같은지, 어느 단어를 물을지, 단어가 맞는지는 모두 여기서 정합니다. 화면은 결과만 받습니다.
//!
//! # Security
//!
//! - 비밀번호는 받자마자 [`SecretString`]으로 옮기고 받은 `String`을 지웁니다(`copy_from`). 그 앞의
//!   IPC 버퍼(Tauri가 받은 요청 본문, `serde_json` 해석 중의 사본)와 WebView의 문자열은 지울 수 없습니다.
//! - 강도 계산은 `zxcvbn`에 맡깁니다. `zxcvbn`은 비밀번호 앞 100글자를 `String`으로 복사하고 일치 조각마다
//!   부분 문자열을 만들며 지우지 않습니다(zxcvbn 3.1.2 `lib.rs`).
//!   같은 이유로 화면은 입력을 잠깐 멈췄을 때만 강도를 묻습니다.
//! - 복구 키는 [`Pending`]에만 있고 파일에 쓰지 않습니다. 단어는 [`WordQuiz::take_words`]로 한 번만
//!   내주고, 볼트를 저장하거나 설정을 버리면 [`Pending`]과 함께 지워집니다(`RecoveryPhrase`의 Drop).
//! - 볼트는 3단어 확인이 끝난 뒤에야 디스크에 씁니다. 중간에 그만두면 볼트 폴더에 아무것도 남지 않습니다.

use passvault_core::limits::{Limit, MAX_MASTER_PASSWORD_INPUT};
use passvault_core::{
    CoreError, KdfCost, MasterPassword, RecoveryPhrase, SecretBytes, SecretString, Unlocked,
    VaultDir, VaultFile,
};
use passvault_crdt::VaultBody;
use serde::Serialize;
use serde::ser::{SerializeSeq, SerializeStruct, Serializer};
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;
use zxcvbn::Score;

use crate::APP_VERSION;
use crate::commands::CommandError;

/// 새 마스터 비밀번호의 최소 글자 수. KDF에 들어가는 NFKC 결과의 글자(`char`)
/// 수입니다. 정규화 전 입력의 글자 수도 이만큼이어야 합니다. 호환 분해로 한 글자가
/// 길게 늘어나는 글자(U+FDFA는 18글자)만으로 기준을 채우지 못하게 합니다.
pub(crate) const MIN_PASSWORD_CHARS: usize = 10;

/// 받아들이는 가장 낮은 zxcvbn 점수. 3은 "강함"(10^10번 추측 이상)입니다.
const MIN_SCORE: Score = Score::Three;

/// 복구 키 단어 수.
const RECOVERY_WORDS: u8 = 24;

/// 3단어 확인에서 묻는 단어 수.
const VERIFY_WORDS: usize = 3;

/// BIP39 영어 단어 목록에서 가장 긴 단어의 바이트 수입니다. 이보다 긴 입력은 목록에 없습니다.
const MAX_WORD_LEN: usize = 8;

/// `setup_password_strength`의 결과.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct Strength {
    /// 막대 네 칸 중 채울 칸 수입니다. 0은 빈 입력입니다(막대를 보이지 않음).
    pub(crate) level: u8,
    /// 10자 이상이고 zxcvbn 점수가 3 이상이면 true입니다. `setup_begin`이 같은 판단으로 거부합니다.
    pub(crate) acceptable: bool,
}

/// 비밀번호 강도를 잽니다. 길이와 zxcvbn 점수 모두 KDF에 들어가는 NFKC 결과로 잽니다. NFKC 결과나 정규화 전
/// 입력이 10자보다 짧으면 점수와 상관없이 1단계(약함)이고 받아들이지 않습니다.
///
/// # Errors
///
/// 입력이 [`MAX_MASTER_PASSWORD_INPUT`]바이트를 넘으면 `password_too_long`입니다.
pub(crate) fn strength(password: &SecretString) -> Result<Strength, CommandError> {
    let (normalized, raw_long_enough) = password.expose(|raw| {
        if raw.len() > MAX_MASTER_PASSWORD_INPUT {
            return Err(CommandError::PasswordTooLong);
        }
        Ok((nfkc(raw), raw.chars().count() >= MIN_PASSWORD_CHARS))
    })?;
    normalized.expose(|text| {
        if text.is_empty() {
            return Ok(Strength {
                level: 0,
                acceptable: false,
            });
        }
        let score = zxcvbn::zxcvbn(text, &[]).score();
        let long_enough = raw_long_enough && text.chars().count() >= MIN_PASSWORD_CHARS;
        let level = if long_enough {
            match score {
                Score::Zero | Score::One => 1,
                Score::Two => 2,
                Score::Three => 3,
                _ => 4,
            }
        } else {
            1
        };
        Ok(Strength {
            level,
            acceptable: long_enough && score >= MIN_SCORE,
        })
    })
}

/// NFKC로 정규화한 사본을 만듭니다. 결과는 [`SecretString`]으로 옮기고 만든 버퍼를 지웁니다.
///
/// # Security
///
/// 버퍼는 입력 × [`NFKC_GROWTH`]바이트로 미리 잡아 늘어나는 재할당이 없게 합니다(core와 같은
/// 상한). `unicode-normalization`의 분해·재조합 버퍼는 지우지 못합니다(core와 같은 한계).
fn nfkc(text: &str) -> SecretString {
    let mut out = String::with_capacity(text.len().saturating_mul(NFKC_GROWTH));
    out.extend(text.nfkc());
    SecretString::copy_from(&mut out)
}

/// NFKC 결과가 입력보다 커질 수 있는 최대 배수입니다(core `MasterPassword::new`와 같음).
const NFKC_GROWTH: usize = 18;

/// 한 단어를 확인한 결과.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WordCheck {
    /// 그 번호의 단어와 같습니다.
    Correct,
    /// 단어 목록에는 있지만 그 번호의 단어가 아닙니다.
    Wrong,
    /// 단어 목록에 없는 단어입니다(철자 오류).
    NotInList,
}

/// 새 복구 키의 24단어를 한 번 보여 주고 물은 세 단어를 확인하는 절차. 처음 설정([`Pending`])과 복구
/// 키 재발급·키 교체(`rotate::PendingRotation`)가 함께 씁니다.
///
/// `Debug`가 없습니다. 지워질 때 `RecoveryPhrase`(엔트로피)가 지워집니다.
pub(crate) struct WordQuiz {
    phrase: RecoveryPhrase,
    /// 3단어 확인에서 물을 번호(1~24, 오름차순, 서로 다름)와 그 번호를 맞게 입력했는지.
    asked: [(u8, bool); VERIFY_WORDS],
    /// 단어를 한 번 내주었는지.
    shown: bool,
    /// 순서가 맞지 않을 때의 오류(처음 설정 `setup_state`, 키 교체 `rotate_state`).
    order: CommandError,
}

impl WordQuiz {
    /// 물을 세 번호를 OS 난수로 고릅니다. 순서 오류는 `order`로 냅니다.
    ///
    /// # Errors
    ///
    /// 난수를 얻지 못하면 `failed`입니다.
    pub(crate) fn new(
        phrase: RecoveryPhrase,
        order: CommandError,
        failed: CommandError,
    ) -> Result<Self, CommandError> {
        Ok(Self {
            phrase,
            asked: verify_positions()
                .map_err(|_| failed)?
                .map(|position| (position, false)),
            shown: false,
            order,
        })
    }

    /// 24단어와 물을 번호를 한 번만 내줍니다.
    ///
    /// # Errors
    ///
    /// 이미 내주었으면 순서 오류입니다.
    pub(crate) fn take_words(&mut self) -> Result<RecoveryWords, CommandError> {
        if self.shown {
            return Err(self.order);
        }
        self.shown = true;
        Ok(RecoveryWords {
            words: self.phrase.words(),
            verify: self.asked.map(|(position, _)| position),
        })
    }

    /// `position`번 단어가 `word`인지 봅니다. 앞뒤 공백을 지우고 ASCII 소문자로 비교합니다.
    ///
    /// # Errors
    ///
    /// 단어를 아직 내주지 않았으면 순서 오류, `position`이 물은 번호가 아니면 `invalid_argument`입니다.
    pub(crate) fn check_word(
        &mut self,
        position: u8,
        word: &str,
    ) -> Result<WordCheck, CommandError> {
        if !self.shown {
            return Err(self.order);
        }
        if !self.asked.iter().any(|&(p, _)| p == position) {
            return Err(CommandError::InvalidArgument);
        }
        let result = self.compare(position, word);
        for (p, confirmed) in &mut self.asked {
            if *p == position {
                *confirmed = result == WordCheck::Correct;
            }
        }
        Ok(result)
    }

    /// 단어를 내주었고 물은 세 번호를 모두 맞게 입력했는지.
    pub(crate) fn confirmed(&self) -> bool {
        self.shown && self.asked.iter().all(|&(_, confirmed)| confirmed)
    }

    fn compare(&self, position: u8, word: &str) -> WordCheck {
        let word = word.trim();
        if word.len() > MAX_WORD_LEN || !word.is_ascii() {
            return WordCheck::NotInList;
        }
        // 입력한 복구 단어의 소문자 사본입니다. 함수가 끝나면 지웁니다.
        let mut buf = Zeroizing::new([0u8; MAX_WORD_LEN]);
        let Some(lower) = buf.get_mut(..word.len()) else {
            return WordCheck::NotInList;
        };
        lower.copy_from_slice(word.as_bytes());
        lower.make_ascii_lowercase();
        let found = std::str::from_utf8(lower)
            .ok()
            .and_then(|w| bip39::Language::English.find_word(w));
        if found.is_none() {
            return WordCheck::NotInList;
        }
        let index = usize::from(position.saturating_sub(1));
        let same = self.phrase.words().expose(|words| {
            words
                .split(' ')
                .nth(index)
                .is_some_and(|expected| bool::from(expected.as_bytes().ct_eq(lower)))
        });
        if same {
            WordCheck::Correct
        } else {
            WordCheck::Wrong
        }
    }

    /// 테스트 전용: 24단어를 받고 물은 세 번호를 모두 맞게 입력한 뒤 단어를 공백으로 이어 돌려줍니다.
    #[cfg(test)]
    pub(crate) fn confirm_all_for_tests(&mut self) -> String {
        let shown = self.take_words().unwrap_or_else(|_| unreachable!());
        let words = shown.words.expose(str::to_owned);
        for n in shown.verify {
            let word = words.split(' ').nth(usize::from(n) - 1).unwrap_or_default();
            let checked = self.check_word(n, word);
            assert_eq!(checked, Ok(WordCheck::Correct));
        }
        words
    }
}

/// 비밀번호를 받은 뒤 볼트를 저장하기 전까지의 설정. 키와 복구 키를 들고 있고 디스크에는 아무것도 없습니다.
///
/// `Debug`가 없습니다. 지워질 때 `Unlocked`(보호 메모리의 키)와 `RecoveryPhrase`(엔트로피)가 지워집니다.
pub(crate) struct Pending {
    unlocked: Unlocked,
    quiz: WordQuiz,
}

impl Pending {
    /// 비밀번호를 확인하고 볼트 키와 복구 키를 만듭니다(`VaultFile::create`). Argon2를 돌리므로
    /// 블로킹 스레드에서 부릅니다. `password`와 `confirm`은 이 함수 안에서 지워집니다.
    ///
    /// # Errors
    ///
    /// 두 입력이 다르면 `password_mismatch`, 너무 길면 `password_too_long`, 10자 미만이거나 점수가 낮거나
    /// 정규화 결과가 비면 `password_weak`, 정규화 결과에 미할당 글자가 있으면 `password_unassigned`,
    /// 키 메모리·난수를 얻지 못하면 `setup_failed`입니다.
    pub(crate) fn create(
        password: SecretString,
        confirm: SecretString,
        cost: KdfCost,
    ) -> Result<Self, CommandError> {
        let master = new_password(password, confirm)?;
        let (unlocked, phrase) = VaultFile::create(&master, cost).map_err(password_error)?;
        Ok(Self {
            unlocked,
            quiz: WordQuiz::new(phrase, CommandError::SetupState, CommandError::SetupFailed)?,
        })
    }

    /// 24단어를 확인하는 절차입니다(`setup_recovery_words`, `setup_check_word`).
    pub(crate) fn quiz(&mut self) -> &mut WordQuiz {
        &mut self.quiz
    }

    /// 세 단어를 모두 맞게 입력했으면 볼트를 `dir`에 저장합니다. 성공하면 호출한 쪽이 `self`를 버려
    /// 키와 복구 키를 지우고, 볼트는 잠긴 상태가 됩니다. 실패하면 `self`를 그대로 두어 다시 시도할 수 있습니다.
    ///
    /// 본문은 빈 `VaultBody`에 최소 앱 버전을 이 앱 버전으로 올린 것입니다.
    /// `device.json`은 쓰지 않습니다. 보안 설정 키가 아직 정해지지 않았고, 설정을 바꿀 때
    /// 본문 기록을 먼저 저장하는 순서를 따르면 처음에는 쓸 것이 없습니다. 파일이 없으면 잠금 해제 뒤
    /// 가장 안전한 기본값을 씁니다.
    ///
    /// # Errors
    ///
    /// 단어를 다 확인하지 않았으면 `setup_state`, 이미 볼트나 `vault.bak`이 있으면 `vault_exists`, 옛 볼트의
    /// 스냅샷이나 첨부가 남아 있으면 `vault_remnants`([`has_remnants`]), 볼트 폴더 오류는 `vault_folder_*`,
    /// 그 밖은 `setup_failed`입니다.
    pub(crate) fn finish(&self, dir: &VaultDir) -> Result<(), CommandError> {
        if !self.quiz.confirmed() {
            return Err(CommandError::SetupState);
        }
        save(&self.unlocked, dir)
    }

    /// 테스트 전용: [`WordQuiz::confirm_all_for_tests`].
    #[cfg(test)]
    pub(crate) fn confirm_all_for_tests(&mut self) -> String {
        self.quiz.confirm_all_for_tests()
    }
}

/// 새 마스터 비밀번호를 확인합니다. 처음 설정과 복구 키 재설정이 같은 규칙을 씁니다.
/// `password`와 `confirm`은 이 함수 안에서 지워집니다.
///
/// 순서: 두 입력이 같은지(상수 시간) → 강도([`strength`]) → `MasterPassword::new`. 미할당 글자는
/// 새 비밀번호를 쓰는 core 함수가 Argon2 전에 거부합니다.
///
/// # Errors
///
/// 두 입력이 다르면 `password_mismatch`, 너무 길면 `password_too_long`, 10자 미만이거나 점수가 낮거나 정규화
/// 결과가 비면 `password_weak`입니다.
pub(crate) fn new_password(
    password: SecretString,
    confirm: SecretString,
) -> Result<MasterPassword, CommandError> {
    let same =
        password.expose(|a| confirm.expose(|b| bool::from(a.as_bytes().ct_eq(b.as_bytes()))));
    drop(confirm);
    if !same {
        return Err(CommandError::PasswordMismatch);
    }
    if !strength(&password)?.acceptable {
        return Err(CommandError::PasswordWeak);
    }
    MasterPassword::new(password).map_err(password_error)
}

/// 볼트를 씁니다. 디스크의 볼트 파일이 이미 이 설정의 볼트면(앞의 시도가 이름 바꾸기 뒤 단계에서 실패한
/// 경우) 성공으로 다룹니다.
fn save(unlocked: &Unlocked, dir: &VaultDir) -> Result<(), CommandError> {
    if let Some(bytes) = dir.read_vault().map_err(save_error)? {
        return if written_by(unlocked, &bytes) {
            Ok(())
        } else {
            Err(CommandError::VaultExists)
        };
    }
    if dir.read_backup().map_err(save_error)?.is_some() {
        return Err(CommandError::VaultExists);
    }
    if has_remnants(dir).map_err(save_error)? {
        return Err(CommandError::VaultRemnants);
    }
    let mut json = VaultBody::new(APP_VERSION)
        .to_json()
        .map_err(|_| CommandError::SetupFailed)?;
    let body = SecretBytes::copy_from(&mut json);
    dir.save_vault(unlocked, &body, APP_VERSION, None)
        .map(|_| ())
        .or_else(|error| match dir.read_vault() {
            // 이름 바꾸기 뒤의 폴더 fsync·스냅샷 정리가 실패해도 볼트 파일은 이미 쓰였을 수 있습니다.
            Ok(Some(bytes)) if written_by(unlocked, &bytes) => Ok(()),
            _ => Err(save_error(error)),
        })
}

/// `bytes`가 이 설정이 만든 볼트인지 봅니다. 볼트 ID가 같고, 헤더가 이 키 세대이며 이 키로 MAC이 맞아야
/// 합니다(`VaultKeys::verify_header`). KDF 없이 확인합니다.
fn written_by(unlocked: &Unlocked, bytes: &[u8]) -> bool {
    crate::unlock::parse_file(bytes).is_ok_and(|file| {
        file.vault_id == *unlocked.keys.vault_id()
            && unlocked.keys.verify_header(&file.header).is_ok()
    })
}

/// 볼트 파일과 `vault.bak`이 없어도 옛 볼트의 흔적(`snapshots/`의 스냅샷, `blobs/`의 첨부)이 남았는지 봅니다.
///
/// 남은 스냅샷이 옛 볼트의 마지막 사본일 수 있습니다. 새 볼트를 저장하면 `save_vault`의 스냅샷 정리가 다른
/// 키 세대의 스냅샷을 모두 지우고, 옛 첨부는 블롭 정리 대상이 됩니다. 그래서 흔적이 있으면
/// 새 볼트를 쓰지 않습니다. 이 폴더를 어떻게 다룰지는 복원 흐름이 정합니다.
///
/// # Errors
///
/// 스냅샷·블롭 폴더를 읽지 못하면 `VaultDir`의 오류(`Io`, `UnsafePath`)입니다.
pub(crate) fn has_remnants(dir: &VaultDir) -> Result<bool, CoreError> {
    Ok(!dir.snapshots()?.is_empty() || !dir.blob_ids()?.is_empty())
}

/// 24단어와 물을 번호. 화면으로 한 번만 갑니다.
///
/// `Debug`가 없습니다. 직렬화할 때 단어를 [`SecretString`]에서 곧바로 씁니다(중간 `Vec<String>` 없음).
pub(crate) struct RecoveryWords {
    words: SecretString,
    verify: [u8; VERIFY_WORDS],
}

impl Serialize for RecoveryWords {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        struct Words<'a>(&'a SecretString);
        impl Serialize for Words<'_> {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                self.0.expose(|text| {
                    let mut seq = serializer.serialize_seq(Some(usize::from(RECOVERY_WORDS)))?;
                    for word in text.split(' ') {
                        seq.serialize_element(word)?;
                    }
                    seq.end()
                })
            }
        }
        let mut out = serializer.serialize_struct("RecoveryWords", 2)?;
        out.serialize_field("words", &Words(&self.words))?;
        out.serialize_field("verify", &self.verify)?;
        out.end()
    }
}

/// 1~24에서 서로 다른 세 번호를 OS 난수로 고르고 오름차순으로 둡니다.
fn verify_positions() -> Result<[u8; VERIFY_WORDS], CommandError> {
    let mut picked = [0u8; VERIFY_WORDS];
    let mut count = 0;
    while count < VERIFY_WORDS {
        let mut byte = [0u8; 1];
        getrandom::fill(&mut byte).map_err(|_| CommandError::SetupFailed)?;
        // 아래 5비트로 1~32를 만들고 1~24만 써서(나머지는 다시 뽑음) 고르게 뽑습니다.
        let candidate = (byte[0] & 0x1f) + 1;
        if candidate > RECOVERY_WORDS || picked.contains(&candidate) {
            continue;
        }
        if let Some(slot) = picked.get_mut(count) {
            *slot = candidate;
        }
        count += 1;
    }
    picked.sort_unstable();
    Ok(picked)
}

pub(crate) fn password_error(error: CoreError) -> CommandError {
    match error {
        CoreError::LimitExceeded(Limit::MasterPasswordInput) => CommandError::PasswordTooLong,
        CoreError::Malformed("master_password") => CommandError::PasswordWeak,
        CoreError::Malformed("master_password.unassigned") => CommandError::PasswordUnassigned,
        _ => CommandError::SetupFailed,
    }
}

fn save_error(error: CoreError) -> CommandError {
    match error {
        CoreError::VaultFileChanged => CommandError::VaultExists,
        CoreError::UnsafePath | CoreError::Io(_) | CoreError::TooLarge { .. } => {
            CommandError::from(error)
        }
        _ => CommandError::SetupFailed,
    }
}

#[cfg(test)]
mod tests {
    use passvault_core::{KdfGate, KdfParams};

    use super::*;

    const GOOD: &str = "correct-horse-battery-0001";

    fn secret(text: &str) -> SecretString {
        SecretString::copy_from(&mut text.to_owned())
    }

    fn pending(password: &str) -> Result<Pending, CommandError> {
        Pending::create(
            secret(password),
            secret(password),
            KdfParams::INSECURE_TEST_COST,
        )
    }

    fn words_of(p: &mut Pending) -> (Vec<String>, [u8; 3]) {
        let shown = p.quiz().take_words().unwrap();
        let json = serde_json::to_value(&shown).unwrap();
        let words = json["words"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w.as_str().unwrap().to_owned())
            .collect();
        (words, shown.verify)
    }

    fn word_at(words: &[String], position: u8) -> &str {
        &words[usize::from(position) - 1]
    }

    /// `right`가 아닌, 목록에 있는 단어입니다.
    fn different_word(right: &str) -> &'static str {
        if right == "abandon" { "zoo" } else { "abandon" }
    }

    #[test]
    fn strength_levels() {
        let level = |text: &str| strength(&secret(text)).unwrap();
        assert_eq!(
            level(""),
            Strength {
                level: 0,
                acceptable: false
            }
        );
        // 10자 미만은 점수와 상관없이 약함입니다.
        assert_eq!(
            level("Xk7#qP!2z"),
            Strength {
                level: 1,
                acceptable: false
            }
        );
        // 길이만 채운 반복은 약함입니다.
        assert_eq!(
            level("aaaaaaaaaa"),
            Strength {
                level: 1,
                acceptable: false
            }
        );
        assert_eq!(
            level(GOOD),
            Strength {
                level: 4,
                acceptable: true
            }
        );
        // 길이는 NFKC 결과로 잽니다. NFD 한글 다섯 글자(자모 10개)는 다섯 글자입니다.
        let nfd: String = "가나다라마".nfd().collect();
        assert_eq!(nfd.chars().count(), 10);
        assert_eq!(
            level(&nfd),
            Strength {
                level: 1,
                acceptable: false
            }
        );
        // 결합 부호 아홉 개를 붙인 e(코드 포인트 10개)는 NFKC 뒤 é와 부호 여덟 개, 9글자입니다.
        let marks = "e\u{0301}\u{0302}\u{0303}\u{0304}\u{0306}\u{0307}\u{0308}\u{030A}\u{030B}";
        assert_eq!(marks.chars().count(), 10);
        assert_eq!(
            level(marks),
            Strength {
                level: 1,
                acceptable: false
            }
        );
        // 호환 분해로 한 글자가 18글자가 되는 U+FDFA는 정규화 뒤 길이만으로 기준을 채우지 못합니다.
        assert_eq!(nfkc("\u{FDFA}").expose(|t| t.chars().count()), 18);
        assert_eq!(
            level("\u{FDFA}"),
            Strength {
                level: 1,
                acceptable: false
            }
        );
        assert_eq!(pending("\u{FDFA}").err(), Some(CommandError::PasswordWeak));
        // 정규화 전에도 10자면 그대로 점수를 봅니다.
        assert!(level(&format!("{GOOD}\u{FDFA}")).acceptable);
        // 호환 분해로 길어지는 글자는 정규화 뒤 길이로 셉니다(ﬃ → ffi).
        assert_eq!(nfkc("ﬃ").expose(str::to_owned), "ffi");
        let long = "a".repeat(MAX_MASTER_PASSWORD_INPUT + 1);
        assert_eq!(strength(&secret(&long)), Err(CommandError::PasswordTooLong));
    }

    #[test]
    fn create_rejects_mismatch_weak_and_unassigned() {
        let mismatch = Pending::create(
            secret(GOOD),
            secret("correct-horse-battery-0002"),
            KdfParams::INSECURE_TEST_COST,
        );
        assert_eq!(mismatch.err(), Some(CommandError::PasswordMismatch));
        assert_eq!(
            pending("aaaaaaaaaa").err(),
            Some(CommandError::PasswordWeak)
        );
        assert_eq!(pending("short").err(), Some(CommandError::PasswordWeak));
        let nfd: String = "가나다라마".nfd().collect();
        assert_eq!(pending(&nfd).err(), Some(CommandError::PasswordWeak));
        // U+0378은 미할당 글자입니다. 나머지가 강해도 거부합니다.
        let unassigned = format!("{GOOD}\u{0378}");
        assert_eq!(
            pending(&unassigned).err(),
            Some(CommandError::PasswordUnassigned)
        );
    }

    #[test]
    fn words_are_returned_once() {
        let mut p = pending(GOOD).unwrap();
        let (words, verify) = words_of(&mut p);
        assert_eq!(words.len(), 24);
        assert!(
            words
                .iter()
                .all(|w| bip39::Language::English.find_word(w).is_some())
        );
        assert!(verify.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(verify.iter().all(|&n| (1..=24).contains(&n)));
        assert!(matches!(
            p.quiz().take_words(),
            Err(CommandError::SetupState)
        ));
    }

    /// 화면의 WordSuggest 후보 목록(app/src/lib/bip39English.ts)이 이 크레이트의 단어 목록과 같습니다.
    #[test]
    fn ui_word_list_matches_bip39() {
        let source = include_str!("../../src/lib/bip39English.ts");
        let list = source
            .split_once("const LIST =\n  '")
            .and_then(|(_, rest)| rest.split_once('\''))
            .map(|(list, _)| list)
            .expect("bip39English.ts의 LIST를 읽지 못했습니다");
        let words: Vec<&str> = list.split(' ').collect();
        assert_eq!(words, bip39::Language::English.word_list().to_vec());
    }

    #[test]
    fn verify_positions_cover_range() {
        let mut seen = [false; 25];
        for _ in 0..200 {
            for n in verify_positions().unwrap() {
                seen[usize::from(n)] = true;
            }
        }
        assert!(!seen[0]);
        assert!(seen[1..].iter().all(|&s| s), "1~24가 모두 뽑혀야 합니다");
    }

    #[test]
    fn check_word_results() {
        let mut p = pending(GOOD).unwrap();
        assert_eq!(
            p.quiz().check_word(1, "abandon"),
            Err(CommandError::SetupState)
        );
        let (words, verify) = words_of(&mut p);
        let [a, ..] = verify;
        let right = word_at(&words, a).to_owned();
        assert_eq!(p.quiz().check_word(a, &right), Ok(WordCheck::Correct));
        assert_eq!(
            p.quiz()
                .check_word(a, &format!("  {}  ", right.to_uppercase())),
            Ok(WordCheck::Correct)
        );
        // 목록에 있는 다른 단어는 Wrong입니다.
        assert_eq!(
            p.quiz().check_word(a, different_word(&right)),
            Ok(WordCheck::Wrong)
        );
        assert_eq!(p.quiz().check_word(a, "acces"), Ok(WordCheck::NotInList));
        assert_eq!(
            p.quiz().check_word(a, "abandonabandon"),
            Ok(WordCheck::NotInList)
        );
        assert_eq!(p.quiz().check_word(a, "ábandon"), Ok(WordCheck::NotInList));
        assert_eq!(p.quiz().check_word(a, ""), Ok(WordCheck::NotInList));
        let unasked = (1..=24).find(|n| !verify.contains(n)).unwrap();
        assert_eq!(
            p.quiz().check_word(unasked, &right),
            Err(CommandError::InvalidArgument)
        );
        assert_eq!(
            p.quiz().check_word(0, &right),
            Err(CommandError::InvalidArgument)
        );
    }

    #[test]
    fn finish_saves_vault_that_opens_with_password() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = VaultDir::open(tmp.path().join("PassVault")).unwrap();
        let mut p = pending(GOOD).unwrap();
        let (words, verify) = words_of(&mut p);

        // 단어를 다 확인하기 전에는 저장하지 않습니다.
        assert_eq!(p.finish(&dir), Err(CommandError::SetupState));
        for n in verify {
            assert_eq!(
                p.quiz().check_word(n, word_at(&words, n)),
                Ok(WordCheck::Correct)
            );
        }
        // 맞던 단어를 틀리게 고치면 다시 막힙니다.
        let first = verify[0];
        let wrong = different_word(word_at(&words, first));
        assert_eq!(p.quiz().check_word(first, wrong), Ok(WordCheck::Wrong));
        assert_eq!(p.finish(&dir), Err(CommandError::SetupState));
        assert_eq!(
            p.quiz().check_word(first, word_at(&words, first)),
            Ok(WordCheck::Correct)
        );
        assert!(dir.read_vault().unwrap().is_none());

        assert!(p.finish(&dir).is_ok());
        let bytes = dir
            .read_vault()
            .unwrap()
            .expect("볼트 파일이 생겨야 합니다");
        // 저장 뒤 단계가 실패해 다시 눌러도, 디스크의 볼트가 이 설정의 것이면 성공입니다.
        assert_eq!(p.finish(&dir), Ok(()));
        assert_eq!(dir.read_vault().unwrap().as_deref(), Some(bytes.as_slice()));
        // 다른 설정의 볼트가 있으면 덮지 않습니다.
        let mut other = pending("correct-horse-battery-0002").unwrap();
        other.confirm_all_for_tests();
        assert_eq!(other.finish(&dir), Err(CommandError::VaultExists));
        assert!(dir.read_backup().unwrap().is_none());
        let file = crate::unlock::parse_file(&bytes).unwrap();
        let master = MasterPassword::new(secret(GOOD)).unwrap();
        let gate = KdfGate::Baseline(Some(KdfParams::INSECURE_TEST_COST));
        let unlocked = file
            .unlock_with_password(&master, APP_VERSION, gate)
            .unwrap();
        let body = unlocked.body.expose(|b| VaultBody::from_json(b).unwrap());
        assert_eq!(body.min_app_version(), APP_VERSION);
        assert_eq!(body.entries().count(), 0);
        // 복구 키로도 열립니다.
        let phrase = RecoveryPhrase::parse(secret(&words.join(" "))).unwrap();
        assert!(
            file.unlock_with_recovery(&phrase, APP_VERSION, gate)
                .is_ok()
        );
        // 다른 비밀번호로는 열리지 않습니다.
        let other = MasterPassword::new(secret("correct-horse-battery-0002")).unwrap();
        assert_eq!(
            file.unlock_with_password(&other, APP_VERSION, gate).err(),
            Some(CoreError::UnlockFailed)
        );
    }

    /// 볼트 파일과 `.bak`이 없어도 옛 볼트의 스냅샷이 남은 폴더에는 쓰지 않고, 스냅샷은 그대로입니다.
    /// 옛 첨부(`blobs/`)만 남은 폴더도 같습니다.
    #[test]
    fn finish_refuses_folder_with_old_vault_remnants() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("PassVault");
        let dir = VaultDir::open(&root).unwrap();
        // 옛 볼트를 저장하고 스냅샷을 하나 남긴 뒤 볼트 파일만 잃은 상태를 만듭니다.
        let mut old = pending("correct-horse-battery-0002").unwrap();
        old.confirm_all_for_tests();
        old.finish(&dir).unwrap();
        let body = old
            .unlocked
            .body
            .expose(|b| SecretBytes::copy_from(&mut b.to_vec()));
        dir.save_snapshot(&old.unlocked, &body).unwrap();
        std::fs::remove_file(root.join("vault.passvault")).unwrap();
        assert!(dir.read_vault().unwrap().is_none());
        let snapshots = dir.snapshots().unwrap();
        assert_eq!(snapshots.len(), 1);
        assert_eq!(has_remnants(&dir), Ok(true));

        let mut p = pending(GOOD).unwrap();
        p.confirm_all_for_tests();
        assert_eq!(p.finish(&dir), Err(CommandError::VaultRemnants));
        assert_eq!(dir.snapshots().unwrap(), snapshots);
        assert!(dir.read_vault().unwrap().is_none());

        // 첨부만 남은 폴더
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("PassVault");
        let dir = VaultDir::open(&root).unwrap();
        std::fs::create_dir(root.join("blobs")).unwrap();
        std::fs::write(
            root.join("blobs").join(format!("{}.enc", "0".repeat(32))),
            b"test-secret-0001",
        )
        .unwrap();
        assert_eq!(has_remnants(&dir), Ok(true));
        assert_eq!(p.finish(&dir), Err(CommandError::VaultRemnants));
        assert!(dir.read_vault().unwrap().is_none());
    }

    #[test]
    fn finish_refuses_existing_vault_or_backup() {
        for name in ["vault.passvault", "vault.bak"] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().join("PassVault");
            let dir = VaultDir::open(&root).unwrap();
            std::fs::write(root.join(name), b"test-vault-0001").unwrap();
            let mut p = pending(GOOD).unwrap();
            let (words, verify) = words_of(&mut p);
            for n in verify {
                p.quiz().check_word(n, word_at(&words, n)).unwrap();
            }
            assert_eq!(p.finish(&dir), Err(CommandError::VaultExists), "{name}");
            assert_eq!(std::fs::read(root.join(name)).unwrap(), b"test-vault-0001");
        }
    }
}
