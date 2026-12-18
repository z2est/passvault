//! 볼트 파일 `vault.passvault`: 해석, 생성, 잠금 해제, 무거운 KDF 확인
//! ([`KdfGate`]), 잠금 해제 상태([`Unlocked`])의 파일 쓰기와 헤더를 다시 쓰는 작업.
//!
//! 이 모듈은 바이트를 받고 바이트를 냅니다. 파일 시스템 읽기·쓰기(임시 파일, fsync, 이름 바꾸기,
//! `.bak`, 스냅샷)는 볼트 폴더 저장([`crate::VaultDir`])이 합니다.

mod body;
pub(crate) mod format;
mod rotate;
mod unlocked;

use passvault_types::limits::NONCE_LEN;
use passvault_types::{AppVersion, Epoch, Generation, KeyId, KeyRef, VaultId};

pub use unlocked::Unlocked;

pub(crate) use body::legacy_keys as body_legacy_keys;

use crate::crypto::random_bytes;
use crate::header::KeyHeader;
use crate::kdf::{KdfCost, KdfParams};
use crate::keys::VaultKeys;
use crate::limits::SALT_LEN;
use crate::{CoreError, MasterPassword, RecoveryPhrase, SecretBytes};

use format::KdfRule;

/// 새 볼트의 본문. `min_app_version`만 있는 가장 작은 본문이고, 어느 앱 버전도
/// 열 수 있습니다. 앱은 처음 저장할 때 `max(기존 값, 앱 버전)`으로 올려 씁니다.
const INITIAL_BODY: &[u8] = br#"{"min_app_version":"0.0.0"}"#;

/// 파일에서 읽어 검증만 한 볼트 파일. 키가 없습니다.
///
/// [`VaultFile::parse`](또는 [`VaultFile::parse_stored`])가 크기 상한, 포맷 버전, JSON 구조,
/// ID·base64 길이, `generation`·`epoch` 범위, 헤더 구조(`prev_key_ids`), KDF 범위를 KDF 전에
/// 검사합니다.
///
/// # Security
///
/// 파일 값은 신뢰하지 않는 입력입니다. 헤더는 잠금을 해제하며 MAC을 검증하기 전에는 믿지 않습니다.
/// 공개 필드를 바꾼 뒤 잠금을 해제해도 같은 검사를 다시 거칩니다. 본문 암호문은 공개하지 않고
/// 잠금 해제만 엽니다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultFile {
    /// 평문 `version`. 본문 AAD에 들어갑니다.
    pub format_version: u32,
    /// 볼트 ID.
    pub vault_id: VaultId,
    /// 키 헤더.
    pub header: KeyHeader,
    /// 봉인된 본문 `data`. 본문 상한이 47MiB라 비밀 칸용 `types::Sealed`(1MiB)와 다른 타입입니다.
    body: SealedBody,
}

/// 봉인된 본문 `data`. `ct`는 16바이트 이상, 본문 평문 상한 + 16바이트
/// 이하입니다.
#[derive(Clone, PartialEq, Eq)]
struct SealedBody {
    nonce: [u8; NONCE_LEN],
    ct: Vec<u8>,
}

impl std::fmt::Debug for SealedBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SealedBody(ct_len={})", self.ct.len())
    }
}

/// 무거운 KDF 확인의 기준.
///
/// `core`는 저장소를 다루지 않고 앱이 넘긴 값으로만 비교합니다. 잠금 해제에 성공하면 앱이 검증된
/// 헤더의 KDF 비용(`KeyHeader::kdf`)으로 OS 보호 저장소의 값을 갱신합니다.
///
/// # Security
///
/// 기준값은 볼트 폴더 밖의 OS 보호 저장소(키체인, DPAPI, Keystore)에 둡니다. 같은 폴더에 두면
/// 볼트 파일을 바꿀 수 있는 공격자가 기준값도 함께 올려 확인을 건너뜁니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfGate {
    /// 앱이 OS 보호 저장소에서 읽은, 이 볼트에서 마지막으로 검증된 비용. 읽지 못했으면 `None`이고
    /// [`KdfCost::DEFAULT`]와 비교합니다. 파일의 KDF가 하나라도 더 무거우면 `KdfNeedsConfirmation`.
    Baseline(Option<KdfCost>),
    /// 사용자가 `KdfNeedsConfirmation` 화면에서 확인한 비용. 파일의 KDF 비용이 이 값과 정확히
    /// 같을 때만 진행하고, 다르면 다시 `KdfNeedsConfirmation`입니다.
    UserConfirmed(KdfCost),
}

impl KdfGate {
    /// Argon2를 돌리기 전에 파일의 KDF를 이 기준과 비교합니다.
    fn check(self, kdf: &KdfParams) -> Result<(), CoreError> {
        let pass = match self {
            Self::Baseline(seen) => !kdf.heavier_than(&seen.unwrap_or(KdfCost::DEFAULT)),
            Self::UserConfirmed(cost) => kdf.cost() == cost,
        };
        if pass {
            Ok(())
        } else {
            Err(CoreError::KdfNeedsConfirmation)
        }
    }
}

impl VaultFile {
    /// 이 앱이 쓰는 포맷 버전. [`Unlocked::seal_file`]은 언제나 이 버전으로 씁니다.
    /// 옛 버전 파일은 잠금 해제 뒤 다시 저장하면 이 버전이 됩니다(마이그레이션).
    pub const FORMAT_VERSION: u32 = format::CURRENT_VERSION;

    /// 볼트 파일 바이트를 해석합니다. KDF를 돌리지 않습니다.
    ///
    /// - 64MiB를 넘으면 `TooLarge`.
    /// - JSON이 아니거나 `format`이 `"passvault"`가 아니거나 `version`이 정수가 아니면
    ///   `Malformed`, `version`이 읽는 목록에 없으면 `UnsupportedFormat`(다른 필드보다 먼저 봄).
    /// - 그 버전의 구조와 다르면(알 수 없는 필드, 중복 키, 타입이 다른 값, 실수·음수·범위 밖 정수,
    ///   ID·base64 형식, `prev_key_ids` 구조) `Malformed`.
    /// - KDF가 9.1 범위 밖이면(`alg`, 비용, salt 길이) `KdfOutOfRange`.
    ///
    /// # Security
    ///
    /// `test-params` 기능에서도 KDF 범위를 그대로 적용합니다. 오류에는 위치 이름만 담고 파일 내용과
    /// `serde_json`의 오류 문구를 담지 않습니다.
    pub fn parse(bytes: &[u8]) -> Result<Self, CoreError> {
        format::parse(bytes, KdfRule::File)
    }

    /// 테스트 전용: [`VaultFile::parse`]와 같되, `test-params`의 낮은 KDF 설정
    /// (`KdfParams::INSECURE_TEST_COST`)으로 만든 파일도 받습니다. 테스트 볼트를 파일로 왕복할 때
    /// 씁니다. `test-params` 기능에서만 있습니다.
    ///
    /// # Security
    ///
    /// 앱과 다른 크레이트의 일반 의존에서 이 기능을 켜지 않습니다(`scripts/check.sh`가 확인).
    /// [`VaultFile::parse`]는 이 기능이 켜져도 낮은 설정을 거부합니다.
    #[cfg(any(test, feature = "test-params"))]
    pub fn insecure_parse_for_tests(bytes: &[u8]) -> Result<Self, CoreError> {
        format::parse(bytes, KdfRule::AllowTestCost)
    }

    /// 이 앱이 저장한 볼트 파일을 다시 읽습니다(앱의 잠금 해제·저장 전 확인, [`crate::VaultDir`]의
    /// 저장 전 확인). 일반 빌드는 [`VaultFile::parse`]와 같고, `test-params` 기능(과 이 크레이트의 단위
    /// 테스트)에서는 [`VaultFile::insecure_parse_for_tests`]와 같습니다. 그래서 앱은 빌드에 따라 부를
    /// 함수를 나누지 않습니다.
    ///
    /// # Security
    ///
    /// 일반 빌드에서는 9.1 범위 밖 비용을 언제나 `KdfOutOfRange`로 거부합니다. 테스트 비용을 받는 것은
    /// `test-params`가 켜진 빌드뿐이고, 앱과 다른 크레이트의 일반 의존에서는 이 기능을 켜지 않습니다
    /// (`scripts/check.sh`가 확인). `cargo test`·`--all-targets` 빌드가 함께 만드는 앱 실행 파일도 dev
    /// 의존 때문에 이 기능이 켜지므로, 그 실행 파일은 배포하거나 실제로 쓰지 않습니다.
    pub fn parse_stored(bytes: &[u8]) -> Result<Self, CoreError> {
        #[cfg(any(test, feature = "test-params"))]
        let rule = KdfRule::AllowTestCost;
        #[cfg(not(any(test, feature = "test-params")))]
        let rule = KdfRule::File;
        format::parse(bytes, rule)
    }

    /// 마스터 비밀번호로 잠금을 해제합니다.
    ///
    /// 순서: 포맷 버전(`UnsupportedFormat`) → 헤더 구조·KDF 범위(`Malformed`, `KdfOutOfRange`) →
    /// 무거운 KDF 확인(`KdfNeedsConfirmation`) → 비밀번호 KEK(Argon2) → `wrap-password` 풀기
    /// (`UnlockFailed`) → 헤더 MAC(`HeaderAuth`) → 본문 열기(`BodyAuth`) → 본문 크기, 본문 공용
    /// 필드와 `legacy_keys`(`LimitExceeded`, `Malformed`) → 최소 앱 버전(`AppTooOld`).
    ///
    /// # Security
    ///
    /// 하나라도 실패하면 그 뒤를 하지 않고, 이미 만든 KEK와 키는 `Drop`에서 지워집니다.
    /// `device.json` 설정 확인은 앱이 이어서 [`Unlocked::verify_settings`]로 합니다.
    pub fn unlock_with_password(
        &self,
        pw: &MasterPassword,
        app: AppVersion,
        gate: KdfGate,
    ) -> Result<Unlocked, CoreError> {
        self.check_before_kdf(gate)?;
        let keys = self.header.open_with_password(&self.vault_id, pw)?;
        self.open(keys, app)
    }

    /// 복구 키로 잠금을 해제합니다. 순서와 오류는 [`VaultFile::unlock_with_password`]와 같고 KEK만
    /// 복구 KEK입니다.
    ///
    /// 복구 KEK는 Argon2를 쓰지 않지만, 잠금 해제 뒤 앱이 검증된 KDF 비용을 기준값으로 저장하므로
    /// 같은 `gate` 확인을 거칩니다(사용자가 보지 않은 무거운 비용이 다음 비밀번호 잠금 해제의 기준이
    /// 되지 않게).
    pub fn unlock_with_recovery(
        &self,
        rk: &RecoveryPhrase,
        app: AppVersion,
        gate: KdfGate,
    ) -> Result<Unlocked, CoreError> {
        self.check_before_kdf(gate)?;
        let keys = self.header.open_with_recovery(&self.vault_id, rk)?;
        self.open(keys, app)
    }

    /// 새 볼트를 만듭니다. 파일은 [`Unlocked::seal_file`]로 만듭니다.
    ///
    /// 볼트 ID, 키 ID, 볼트 키, KDF salt, 복구 salt, 복구 키를 새로 만들고 `epoch` 1,
    /// `generation` 1, 빈 `prev_key_ids`로 헤더를 만듭니다. 본문은 `{"min_app_version":"0.0.0"}`
    /// 입니다. 비용이 9.1 범위 밖이면 Argon2 전에 `KdfOutOfRange`, 비밀번호에 이 판의 Unicode에서
    /// 미할당인 글자가 있으면 `Malformed("master_password.unassigned")`입니다.
    ///
    /// # Security
    ///
    /// 돌려준 복구 키는 화면에 한 번 보이고 버립니다. 저장하지 않습니다.
    pub fn create(
        pw: &MasterPassword,
        cost: KdfCost,
    ) -> Result<(Unlocked, RecoveryPhrase), CoreError> {
        let kdf = KdfParams::fresh(cost)?;
        pw.check_stable()?;
        let vault_id = VaultId::random()?;
        let key_ref = KeyRef {
            epoch: Epoch::FIRST,
            key_id: KeyId::random()?,
        };
        let keys = VaultKeys::generate(vault_id, key_ref)?;
        let (header, rk) = new_generation_header(&keys, Generation::FIRST, Vec::new(), pw, kdf)?;
        let unlocked = Unlocked {
            keys,
            header,
            body: SecretBytes::copy_from_slice(INITIAL_BODY),
        };
        Ok((unlocked, rk))
    }

    /// 지원하는 포맷 버전, 헤더 구조와 KDF 범위, 무거운 KDF 확인.
    fn check_before_kdf(&self, gate: KdfGate) -> Result<(), CoreError> {
        format::check_supported(self.format_version)?;
        self.header.check_structure()?;
        gate.check(&self.header.kdf)
    }

    /// 헤더를 검증한 키로 본문을 열고(파일의 포맷 버전 AAD), 옛 버전이면 지금 버전 본문으로 바꾼 뒤
    /// 확인합니다(8번).
    pub(super) fn open(&self, keys: VaultKeys, app: AppVersion) -> Result<Unlocked, CoreError> {
        let digest = self.header.digest(&self.vault_id);
        let body = keys.open_body(
            self.format_version,
            &digest,
            &self.body.nonce,
            &self.body.ct,
        )?;
        let body = format::migrate_body(self.format_version, body)?;
        body::check(&body, Some(app))?;
        Ok(Unlocked {
            keys,
            header: self.header.clone(),
            body,
        })
    }
}

/// 새 키 세대의 헤더: 새 복구 키와 복구 salt를 만들고 두 wrap과 MAC을 계산합니다(생성, 키 교체).
fn new_generation_header(
    keys: &VaultKeys,
    generation: Generation,
    prev_key_ids: Vec<KeyId>,
    pw: &MasterPassword,
    kdf: KdfParams,
) -> Result<(KeyHeader, RecoveryPhrase), CoreError> {
    let rk = RecoveryPhrase::generate()?;
    let recovery_salt: [u8; SALT_LEN] = random_bytes()?;
    let wrapped_by_recovery = keys.wrap_recovery(&rk, &recovery_salt)?;
    let wrapped_by_password = keys.wrap_password(pw, &kdf)?;
    let header = KeyHeader::new_signed(
        keys,
        generation,
        prev_key_ids,
        kdf,
        recovery_salt,
        wrapped_by_password,
        wrapped_by_recovery,
    )?;
    Ok((header, rk))
}
