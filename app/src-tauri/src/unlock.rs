//! 잠금 해제와 복구 키로 비밀번호 재설정.
//!
//! 판단은 모두 여기서 하고 화면은 결과만 받습니다. Tauri에 기대지 않아 테스트가 임시
//! 폴더와 테스트 전용 키체인 서비스 이름으로 돌립니다.
//!
//! - **비밀번호**: `MasterPassword`로 옮긴 뒤 `VaultFile::unlock_with_password`에 넘깁니다. 무거운 KDF 확인
//!   은 키체인의 `last_kdf`를 `KdfGate::Baseline`으로 넘기고, 걸리면 비밀번호를 Rust에 둔 채
//!   비용만 화면에 보입니다. 사용자가 확인하면 파일을 다시 읽어 `KdfGate::UserConfirmed`로 엽니다(그사이 비용이
//!   바뀌었으면 기준값과 다시 비교). 비밀번호는 두 번 IPC로 오지 않습니다.
//! - **복구 키**: 24단어를 `RecoveryPhrase`로 옮기고 파일을 열어 맞는지 봅니다(KDF 없음). 맞으면 복구 키를 Rust에
//!   두고 새 비밀번호를 받아 `Unlocked::reset_password_with_recovery`로 헤더를 다시 만든 뒤 저장합니다.
//! - **열린 뒤**: 검증된 헤더의 KDF 비용을 `last_kdf`로 둡니다. `device.json` 보안 설정을 확인하고,
//!   실패하면 기본값을 쓰고 화면에 알립니다. 확인한 결과([`DeviceFile`])는 열린 볼트에 두고, 첫 저장이 그것으로
//!   이 설치 ID와 본문 기록을 정합니다(`save::install_id`).
//!
//! # Security
//!
//! - 비밀번호, 복구 단어, 키는 비밀 타입(`SecretString`, `MasterPassword`, `RecoveryPhrase`, `Unlocked`)에만
//!   담고 오류·`Debug`·로그·키체인에 남기지 않습니다. 키체인에는 비용(`m_kib`, `t`, `p`)만 씁니다.
//! - 키체인 오류는 잠금 해제를 막지 않습니다(`Baseline(None)`, 기본값과 비교).
//! - 볼트 파일은 [`parse_file`] 하나로 해석합니다. 저장 전 확인(`setup::written_by`)도 같은 함수입니다.

use std::path::PathBuf;

use passvault_core::{
    AppVersion, CoreError, KdfCost, KdfGate, MasterPassword, RecoveryPhrase, SecretBytes,
    SecretString, SettingValue, SettingsReject, SignedSettings, Unlocked, VaultDir, VaultFile,
    VaultStamp,
};
use passvault_crdt::VaultBody;
use serde::Serialize;

use crate::APP_VERSION;
use crate::commands::CommandError;
use crate::keychain::KdfStore;
use crate::rotate::{self, BlobState};
use crate::save::InstallState;
use crate::setup;
use crate::state::Slot;

/// 볼트 파일 바이트를 해석합니다. `test-params`가 꺼진 빌드(릴리스, `tauri dev`,
/// `cargo build --workspace`)에서는 `VaultFile::parse`와 같고, 앱 테스트는 dev 의존의 `test-params`로 테스트 비용
/// 볼트도 받습니다(`VaultFile::parse_stored`).
pub(crate) fn parse_file(bytes: &[u8]) -> Result<VaultFile, CoreError> {
    VaultFile::parse_stored(bytes)
}

/// 자동 잠금 기본값. `device.json`이 없거나 확인에 실패하면 이 값입니다.
pub(crate) const DEFAULT_AUTO_LOCK_SECS: u64 = 600;

/// `device.json` 보안 설정의 자동 잠금 키(값은 UINT 초).
pub(crate) const AUTO_LOCK_KEY: &str = "auto_lock_seconds";

/// 받아들이는 자동 잠금 범위(1분 ~ 24시간). 밖이면 기본값입니다. 고르는 목록은 설정 화면이 정합니다.
const AUTO_LOCK_RANGE: std::ops::RangeInclusive<u64> = 60..=86_400;

/// 클립보드 삭제 시간 기본값. `device.json`이 없거나 확인에 실패하면 이 값입니다.
pub(crate) const DEFAULT_CLIPBOARD_CLEAR_SECS: u64 = 30;

/// `device.json` 보안 설정의 클립보드 삭제 시간 키(값은 UINT 초).
pub(crate) const CLIPBOARD_CLEAR_KEY: &str = "clipboard_clear_seconds";

/// 받아들이는 클립보드 삭제 시간 범위(10초 ~ 5분). 밖이면 기본값입니다. 비우지 않는 값(0)은 받지 않습니다.
const CLIPBOARD_CLEAR_RANGE: std::ops::RangeInclusive<u64> = 10..=300;

/// `device.json` 보안 설정의 "브라우저 확장 연결" 키(값은 BOOL). 기본은 꺼짐입니다. core
/// 테스트 벡터의 `extension_enabled`는 계산 고정용 예시라 혼동을 피해 다른 이름을 씁니다.
pub(crate) const EXTENSION_CONNECTION_KEY: &str = "extension_connection";

/// `device.json` 보안 설정의 "확장에서 복사할 때 앱에서 확인" 키(값은 BOOL). 기본은 꺼짐입니다.
pub(crate) const EXTENSION_COPY_CONFIRM_KEY: &str = "extension_copy_confirm";

/// `device.json`에서 읽은 보안 설정 중 앱이 쓰는 값입니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DeviceSettings {
    /// 자동 잠금 시간(초).
    pub(crate) auto_lock_secs: u64,
    /// 클립보드 삭제 시간(초).
    pub(crate) clipboard_clear_secs: u64,
    /// "브라우저 확장 연결".
    pub(crate) extension_connection: bool,
    /// "확장에서 복사할 때 앱에서 확인".
    pub(crate) extension_copy_confirm: bool,
}

impl DeviceSettings {
    /// 가장 안전한 기본값입니다.
    pub(crate) const DEFAULT: Self = Self {
        auto_lock_secs: DEFAULT_AUTO_LOCK_SECS,
        clipboard_clear_secs: DEFAULT_CLIPBOARD_CLEAR_SECS,
        extension_connection: false,
        extension_copy_confirm: false,
    };
}

/// 잠금 해제 때 읽고 확인한 `device.json`. 첫 저장이 이것으로 이 설치 ID와 본문
/// 기록을 정합니다(`save::install_id`). 설치 ID는 `verify_settings`의 서명 확인을 지난 파일에서만 가져옵니다.
pub(crate) enum DeviceFile {
    /// 파일이 없습니다. 기본값을 쓰고 알리지 않습니다. 첫 저장이 새 설치 ID를 만듭니다.
    Missing,
    /// `verify_settings`를 통과했습니다. 그 설정을 쓰고, 첫 저장은 그 설치 ID를 씁니다.
    Verified(SignedSettings),
    /// 지금 키 세대의 서명은 맞지만 본문의 이 설치 기록과 맞지 않습니다(되돌리기 `Rollback`, 충돌 `Conflict`). 기본값을
    /// 쓰고 알립니다. 설치 ID는 키를 가진 쪽이 서명한 것이므로 첫 저장이 그 설치 ID로 "거부 뒤 회복"을 합니다.
    Rejected(SignedSettings),
    /// 믿을 수 없습니다: 해석하지 못함, 다른 볼트, 서명 불일치, 다른 키 세대. 기본값을 쓰고 알립니다. 첫 저장이 새 설치
    /// ID를 만들어 바꿔 씁니다.
    Untrusted,
    /// 읽지 못했습니다(I/O 오류). 기본값을 쓰고 알립니다. 일시적 오류로 새 설치 ID를 만들지 않도록 첫 저장이 다시
    /// 읽고, 또 읽지 못하면 그 저장은 `save_failed`입니다.
    Unread,
}

impl DeviceFile {
    /// `device.json`을 읽어 본문의 이 설치 기록과 함께 확인합니다.
    pub(crate) fn read(dir: &VaultDir, unlocked: &Unlocked, body: &VaultBody) -> Self {
        let signed = match dir.read_device() {
            Ok(None) => return Self::Missing,
            Ok(Some(signed)) => signed,
            Err(CoreError::Io(_)) => return Self::Unread,
            Err(_) => return Self::Untrusted,
        };
        let record = body.device_settings().get(signed.install_id());
        match unlocked.verify_settings(signed.install_id(), &signed, record) {
            Ok(_) => Self::Verified(signed),
            // 설치 ID를 이어 쓰는 회복은 지금 키 세대의 서명만 받습니다. 옛 키 세대(물러난 키를 가진 쪽이 서명했을 수
            // 있음)의 되돌리기·충돌은 믿을 수 없는 파일입니다(security review).
            Err(CoreError::SettingsRejected(
                SettingsReject::Rollback | SettingsReject::Conflict,
            )) if signed.key_ref() == unlocked.keys.key_ref() => Self::Rejected(signed),
            Err(_) => Self::Untrusted,
        }
    }

    /// 이번 실행에 쓸 자동 잠금·클립보드 삭제 시간과, 확인하지 못해 알릴지(둘째 값). 파일이 없으면 기본값이고 알리지
    /// 않습니다.
    fn settings(&self) -> (DeviceSettings, bool) {
        match self {
            Self::Missing => (DeviceSettings::DEFAULT, false),
            Self::Verified(signed) => {
                let settings = signed.settings();
                (
                    DeviceSettings {
                        auto_lock_secs: auto_lock_secs(settings.get(AUTO_LOCK_KEY)),
                        clipboard_clear_secs: clipboard_clear_secs(
                            settings.get(CLIPBOARD_CLEAR_KEY),
                        ),
                        extension_connection: flag(settings.get(EXTENSION_CONNECTION_KEY)),
                        extension_copy_confirm: flag(settings.get(EXTENSION_COPY_CONFIRM_KEY)),
                    },
                    false,
                )
            }
            Self::Rejected(_) | Self::Untrusted | Self::Unread => (DeviceSettings::DEFAULT, true),
        }
    }
}

/// 열린 볼트. `Debug`가 없습니다. 버리면 `Unlocked`의 키와 본문 JSON이 지워지고 해석한 본문(`body`)이 버려집니다.
///
/// 본문은 잠금을 풀 때 한 번 해석해 여기에 두고 목록·검색·상세·복사(`vault_view`)가 씁니다. 해석한
/// 사본은 이것 하나이고 잠그면 함께 버립니다. crdt `VaultBody`는 버릴 때 공개 문자열을 0으로 덮습니다.
/// 비밀 칸은 봉인된 바이트뿐입니다. 앱이 화면에 보내려고 만든 공개 정보의 사본은 앱의
/// 남는 한계입니다.
pub(crate) struct OpenVault {
    pub(crate) unlocked: Unlocked,
    /// 해석한 본문(`unlocked.body`를 `VaultBody::from_json`으로 읽은 것).
    pub(crate) body: VaultBody,
    /// 다음 저장이 기대할 디스크 파일. `vault.bak`으로만 열었으면 `None`입니다.
    pub(crate) expected: Option<VaultStamp>,
    /// 깨진 `vault.passvault` 대신 `vault.bak`으로 열었을 때 그 깨진 파일입니다. 첫 저장 전에 디스크 파일이 아직 이
    /// 파일이면 `set_aside_vault`로 다른 이름으로 남깁니다(`save::set_aside_broken`).
    pub(crate) set_aside: Option<VaultStamp>,
    /// 자동 잠금 시간(초).
    pub(crate) auto_lock_secs: u64,
    /// 클립보드 삭제 시간(초).
    pub(crate) clipboard_clear_secs: u64,
    /// "브라우저 확장 연결". 꺼져 있으면 확장 요청을 모두 거부합니다.
    pub(crate) extension_connection: bool,
    /// "확장에서 복사할 때 앱에서 확인".
    pub(crate) extension_copy_confirm: bool,
    /// 이 설치: 잠금 해제 때 확인한 `device.json`으로 시작하고, 첫 저장 때 `save::install_id`가 정합니다.
    pub(crate) install: InstallState,
    /// 키 교체 뒤 옛 키 세대 블롭을 옮긴 결과(잠금 해제 때와 키 교체 저장 뒤, `rotate::reseal`).
    pub(crate) blobs: BlobState,
    /// 앱 밖에서 바뀐 볼트 파일을 다룬 마지막 결과(알림, `crate::external`). 잠글 때까지 둡니다.
    pub(crate) file_change: Option<crate::external::FileChange>,
    /// 앱 밖 변경으로 마지막에 다른 이름으로 남긴 볼트 파일의 경로(`save::set_aside`). "항목 골라서 가져오기"
    /// (`restore_open_copy`)가 엽니다. 화면에 보내지 않고 잠글 때 함께 버립니다.
    pub(crate) set_aside_copy: Option<PathBuf>,
}

/// 잠금 해제 명령의 결과(`recover_*`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(
    tag = "result",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub(crate) enum UnlockResult {
    /// 볼트가 열렸습니다.
    Unlocked {
        /// `device.json` 보안 설정을 확인하지 못해 기본값을 씁니다.
        settings_rejected: bool,
        /// `vault.passvault`가 없어 직전 버전(`vault.bak`)으로 열었습니다.
        from_backup: bool,
        /// `vault.passvault`가 깨져(해석·인증 실패) 직전 버전(`vault.bak`)으로 열었습니다. 깨진 파일은 첫 저장 전에
        /// `vault.rejected-<16 hex>.passvault`로 남깁니다. 이때 `from_backup`도 참입니다.
        set_aside: bool,
    },
    /// 파일의 KDF가 기준값보다 무겁습니다. 이 비용으로 열지 사용자에게 묻습니다.
    ConfirmKdf {
        /// 이 파일의 비용.
        cost: CostView,
        /// 예상 시간(초, 올림, 1 이상). [`estimated_secs`]의 기준입니다.
        estimated_secs: u32,
        /// 비교한 기준 비용: 이 기기에서 마지막으로 연 비용(`last_kdf`), 없으면 기본값.
        baseline: CostView,
        /// 기준이 기본값입니다(`last_kdf`가 없거나 읽지 못함). 화면이 "마지막으로 연"이라고 적으면 사실이 아닌 경우입니다.
        baseline_is_default: bool,
    },
    /// 복구 키가 맞습니다. 새 비밀번호를 받습니다.
    RecoveryVerified,
    /// 볼트가 요구하는 앱 버전보다 이 앱이 낮습니다. 볼트를 열지 않았습니다.
    AppTooOld {
        /// 볼트가 요구하는 버전("1.4" 또는 "1.4.2").
        required: String,
        /// 이 앱의 버전.
        current: String,
    },
}

/// 화면에 보이는 KDF 비용입니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CostView {
    /// 메모리(MiB, 올림).
    memory_mib: u32,
    /// 반복 횟수.
    iterations: u32,
    /// 병렬도.
    parallelism: u32,
}

impl From<KdfCost> for CostView {
    fn from(cost: KdfCost) -> Self {
        Self {
            memory_mib: cost.m_kib.div_ceil(1024),
            iterations: cost.t,
            parallelism: cost.p,
        }
    }
}

/// 예상 시간의 기준: 초당 처리하는 "메모리(KiB) × 반복"입니다. 기본 비용(256MiB, 3회)이 1초인 값입니다.
/// M1 Pro 최적화 빌드가 기본 비용을 약 0.4초에 열었습니다(`argon2`의 `parallel` 기능이 꺼져 병렬도는 시간을 줄이지
/// 않음). 느린 기기를 생각해 2.5배 여유를 둡니다. 병렬도는 셈에 넣지 않습니다.
const KIB_PASSES_PER_SEC: u64 = 262_144 * 3;

/// 이 비용의 예상 시간(초, 올림, 1 이상)입니다.
pub(crate) fn estimated_secs(cost: KdfCost) -> u32 {
    let work = u64::from(cost.m_kib) * u64::from(cost.t);
    u32::try_from(work.div_ceil(KIB_PASSES_PER_SEC).max(1)).unwrap_or(u32::MAX)
}

impl UnlockResult {
    /// `baseline`은 키체인에서 읽은 기준값입니다. 없으면 기본값과 비교한 것이고 화면에 그렇게 알립니다.
    fn confirm(cost: KdfCost, baseline: Option<KdfCost>) -> Self {
        Self::ConfirmKdf {
            cost: cost.into(),
            estimated_secs: estimated_secs(cost),
            baseline: baseline.unwrap_or(KdfCost::DEFAULT).into(),
            baseline_is_default: baseline.is_none(),
        }
    }

    fn too_old(required: AppVersion) -> Self {
        Self::AppTooOld {
            required: short_version(required),
            current: short_version(APP_VERSION),
        }
    }
}

/// 화면에 적는 버전입니다. 수 버전이 0이면 "1.4"처럼 두 자리로 적습니다.
fn short_version(version: AppVersion) -> String {
    if version.patch == 0 {
        format!("{}.{}", version.major, version.minor)
    } else {
        version.to_string()
    }
}

/// 사용자의 확인을 기다리는 비밀번호와 화면에 보인 비용. `Debug`가 없고 버리면 비밀번호가 지워집니다.
pub(crate) struct PendingKdf {
    pub(crate) password: MasterPassword,
    pub(crate) cost: KdfCost,
}

/// 연 볼트 파일에 대해 열린 볼트가 기억할 것: 다음 저장이 기대할 파일과 남길 깨진 파일입니다.
pub(crate) struct ReadVault {
    expected: Option<VaultStamp>,
    /// 깨진 `vault.passvault` 대신 `vault.bak`을 열었으면 그 깨진 파일([`OpenVault::set_aside`]).
    set_aside: Option<VaultStamp>,
}

impl ReadVault {
    /// 방금 저장한 파일(`stamp`)입니다.
    pub(crate) fn saved(stamp: VaultStamp) -> Self {
        Self {
            expected: Some(stamp),
            set_aside: None,
        }
    }
}

/// `vault.passvault`가 깨졌다고 보는 오류: 해석·KDF 범위·헤더·본문 인증 실패. 틀린 비밀번호(`UnlockFailed`,
/// wrap 변조와 구분하지 않음), 더 새 포맷(`UnsupportedFormat`), 앱 버전(`AppTooOld`), 무거운 KDF 확인은 깨짐이 아닙니다.
fn damaged(error: CoreError) -> bool {
    match error {
        // 새 비밀번호의 미할당 글자(복구 키 재설정)는 파일이 아니라 입력의 문제입니다.
        CoreError::Malformed(location) => location != "master_password.unassigned",
        _ => matches!(
            error,
            CoreError::KdfOutOfRange
                | CoreError::HeaderAuth
                | CoreError::HeaderInvariant
                | CoreError::BodyAuth
                | CoreError::LimitExceeded(_)
        ),
    }
}

/// 볼트 파일을 읽어 `f`로 엽니다(바깥 `Err`는 읽지 못함·파일 없음, 안쪽 `Err`는 `f`나 해석의 core 오류).
///
/// - `vault.passvault`가 없고 `vault.bak`만 있으면 `.bak`을 씁니다. 다음 저장은 파일이 없기를 기대하고(`None`) `.bak`은
///   그대로 둡니다.
/// - `vault.passvault`가 깨졌으면([`damaged`]) `.bak`이 있을 때 같은 `f`로 `.bak`을 열어 봅니다. 열리면 다음 저장은 파일이
///   없기를 기대하고, 깨진 파일은 첫 저장 전에 다른 이름으로 남깁니다. `.bak`에서 무거운 KDF 확인이나
///   앱 버전이 낮음이 나오면 그것을 돌려주고, 그 밖의 실패는 처음 파일의 오류입니다.
fn open_vault<T>(
    dir: &VaultDir,
    mut f: impl FnMut(&VaultFile) -> Result<T, CoreError>,
) -> Result<Result<(T, ReadVault), CoreError>, CommandError> {
    let read_backup = || {
        dir.read_backup()
            .map_err(unlock_error)?
            .ok_or(CommandError::VaultMissing)
    };
    let Some(bytes) = dir.read_vault().map_err(unlock_error)? else {
        let bytes = read_backup()?;
        return Ok(parse_file(&bytes).and_then(|file| {
            let value = f(&file)?;
            Ok((
                value,
                ReadVault {
                    expected: None,
                    set_aside: None,
                },
            ))
        }));
    };
    let stamp = VaultStamp::of(&bytes);
    let first = parse_file(&bytes).and_then(|file| f(&file));
    let error = match first {
        Ok(value) => {
            return Ok(Ok((
                value,
                ReadVault {
                    expected: Some(stamp),
                    set_aside: None,
                },
            )));
        }
        Err(error) if damaged(error) => error,
        Err(error) => return Ok(Err(error)),
    };
    let Ok(Some(bak)) = dir.read_backup() else {
        return Ok(Err(error));
    };
    let Ok(file) = parse_file(&bak) else {
        return Ok(Err(error));
    };
    match f(&file) {
        Ok(value) => Ok(Ok((
            value,
            ReadVault {
                expected: None,
                set_aside: Some(stamp),
            },
        ))),
        Err(next @ (CoreError::KdfNeedsConfirmation | CoreError::AppTooOld { .. })) => {
            Ok(Err(next))
        }
        Err(_) => Ok(Err(error)),
    }
}

/// 마스터 비밀번호로 엽니다. `confirmed`가 `None`이면 키체인의 기준값(`Baseline`)과 비교하고, `Some(cost)`이고
/// 파일의 비용이 그 값과 같으면 사용자가 확인한 비용(`UserConfirmed`)으로 엽니다. 확인한 뒤 파일의 비용이
/// 바뀌었으면 처음처럼 기준값과 다시 비교합니다. 기준값보다 무거우면 새 비용으로 다시 묻고,
/// 무겁지 않으면 묻지 않고 엽니다. 다시 묻는 화면의 "기준보다 무겁습니다"가 언제나 사실이 되도록 하기 위해서입니다.
/// 돌려준 [`Slot`]을 상태에 둡니다. Argon2를 돌리므로 블로킹 스레드에서 부릅니다.
///
/// # Errors
///
/// 비밀번호가 1024바이트를 넘으면 `password_too_long`, 틀리면 `unlock_failed`, 볼트 파일이 없으면
/// `vault_missing`, 해석·인증 실패는 `vault_unreadable`, 볼트 폴더 오류는 `vault_folder_*`, 그 밖은
/// `unlock_error`입니다.
pub(crate) fn unlock_with_password(
    dir: &VaultDir,
    store: KdfStore,
    password: MasterPassword,
    confirmed: Option<KdfCost>,
) -> Result<(Slot, UnlockResult), CommandError> {
    // 키체인 오류는 기준값 없음(기본값과 비교)입니다. 확인한 뒤 다시 묻는 화면에도 기준값을 보입니다. 마지막으로 열어 본
    // 파일(깨진 vault.passvault 대신 .bak일 수 있음)의 비용과 기준값입니다.
    let mut tried = (KdfCost::DEFAULT, None);
    let opened = open_vault(dir, |file| {
        let baseline = store.load(&file.vault_id).ok().flatten();
        let cost = file.header.kdf.cost();
        tried = (cost, baseline);
        let gate = if confirmed == Some(cost) {
            KdfGate::UserConfirmed(cost)
        } else {
            KdfGate::Baseline(baseline)
        };
        file.unlock_with_password(&password, APP_VERSION, gate)
    })?;
    let (cost, baseline) = tried;
    match opened {
        Ok((unlocked, read)) => {
            drop(password);
            let body = parse_body(&unlocked)?;
            Ok(finish_open(dir, store, baseline, unlocked, body, read))
        }
        Err(CoreError::KdfNeedsConfirmation) => Ok((
            Slot::Confirm(PendingKdf { password, cost }),
            UnlockResult::confirm(cost, baseline),
        )),
        Err(CoreError::AppTooOld { required }) => {
            Ok((Slot::Nothing, UnlockResult::too_old(required)))
        }
        Err(error) => Err(unlock_error(error)),
    }
}

/// 열린 본문 JSON을 한 번 해석합니다. 본문 인증은 지났으므로 해석하지 못하면(지원하지 않는 모양, 상한 초과) 목록을
/// 보일 수 없어 `vault_unreadable`입니다.
fn parse_body(unlocked: &Unlocked) -> Result<VaultBody, CommandError> {
    unlocked
        .body
        .expose(VaultBody::from_json)
        .map_err(|_| CommandError::VaultUnreadable)
}

/// 열린 볼트를 만들고 기준값과 보안 설정을 정리합니다. `baseline`은 잠금 해제 전에 읽은 기준값이고, 검증된
/// 비용과 같으면 키체인에 다시 쓰지 않습니다. `body`는 해석한 본문이고 열린 볼트에 둡니다.
pub(crate) fn finish_open(
    dir: &VaultDir,
    store: KdfStore,
    baseline: Option<KdfCost>,
    unlocked: Unlocked,
    body: VaultBody,
    read: ReadVault,
) -> (Slot, UnlockResult) {
    let ReadVault {
        expected,
        set_aside,
    } = read;
    let cost = unlocked.header.kdf.cost();
    if baseline != Some(cost) {
        // 키체인 오류는 잠금 해제를 막지 않습니다. 다음 잠금 해제가 기본값과 비교할 뿐입니다.
        let _ = store.save(unlocked.keys.vault_id(), cost);
    }
    let device = DeviceFile::read(dir, &unlocked, &body);
    let (settings, settings_rejected) = device.settings();
    // 키 교체 유예 중이면 남은 옛 키 세대 블롭을 이어서 옮깁니다.
    let blobs = rotate::reseal(dir, &unlocked, &body, expected);
    let result = UnlockResult::Unlocked {
        settings_rejected,
        from_backup: expected.is_none(),
        set_aside: set_aside.is_some(),
    };
    let open = OpenVault {
        unlocked,
        body,
        expected,
        set_aside,
        auto_lock_secs: settings.auto_lock_secs,
        clipboard_clear_secs: settings.clipboard_clear_secs,
        extension_connection: settings.extension_connection,
        extension_copy_confirm: settings.extension_copy_confirm,
        install: InstallState::Unresolved(device),
        blobs,
        file_change: None,
        set_aside_copy: None,
    };
    (Slot::Open(Box::new(open)), result)
}

/// UINT 초 값이 범위 안이면 그 값, 아니면(없음, 범위 밖, BOOL) 기본값입니다.
fn seconds_in(
    value: Option<SettingValue>,
    range: std::ops::RangeInclusive<u64>,
    default: u64,
) -> u64 {
    match value {
        Some(SettingValue::Uint(secs)) if range.contains(&secs) => secs,
        _ => default,
    }
}

fn auto_lock_secs(value: Option<SettingValue>) -> u64 {
    seconds_in(value, AUTO_LOCK_RANGE, DEFAULT_AUTO_LOCK_SECS)
}

fn clipboard_clear_secs(value: Option<SettingValue>) -> u64 {
    seconds_in(value, CLIPBOARD_CLEAR_RANGE, DEFAULT_CLIPBOARD_CLEAR_SECS)
}

/// BOOL 값이면 그 값, 아니면(없음, UINT) 꺼짐입니다.
fn flag(value: Option<SettingValue>) -> bool {
    matches!(value, Some(SettingValue::Bool(true)))
}

/// 24단어가 이 볼트의 복구 키인지 봅니다. 맞으면 복구 키를 담은 [`Slot`]을 돌려주고, 호출한 쪽이 새 비밀번호를
/// 받을 때까지 상태에 둡니다.
///
/// 무거운 KDF 확인은 하지 않습니다. 복구 KEK는 Argon2를 쓰지 않고, 재설정한 헤더는 기본 비용
/// ([`KdfCost::DEFAULT`])으로 새로 만들어 파일의 비용을 돌리지도 기준값으로 두지도 않기 때문입니다. 그래서 파일의
/// 비용을 그대로 `UserConfirmed`로 넘깁니다.
///
/// # Errors
///
/// 단어 수·목록·체크섬이 맞지 않거나 입력이 너무 길면 `recovery_invalid`, 이 볼트의 복구 키가 아니면
/// `unlock_failed`, 그 밖은 [`unlock_with_password`]와 같습니다.
pub(crate) fn check_recovery(
    dir: &VaultDir,
    words: SecretString,
) -> Result<(Slot, UnlockResult), CommandError> {
    let phrase = RecoveryPhrase::parse(words).map_err(recovery_error)?;
    let opened = open_vault(dir, |file| {
        let gate = KdfGate::UserConfirmed(file.header.kdf.cost());
        file.unlock_with_recovery(&phrase, APP_VERSION, gate)
    })?;
    match opened {
        Ok((unlocked, _)) => {
            drop(unlocked);
            Ok((Slot::Recovery(phrase), UnlockResult::RecoveryVerified))
        }
        Err(CoreError::AppTooOld { required }) => {
            Ok((Slot::Nothing, UnlockResult::too_old(required)))
        }
        Err(error) => Err(unlock_error(error)),
    }
}

/// 복구 키로 비밀번호를 다시 정하고 저장한 뒤 엽니다. 새 비밀번호는 처음 설정과 같은 규칙입니다
/// (`setup::new_password`). Argon2를 돌리므로 블로킹 스레드에서 부릅니다.
///
/// 볼트 파일은 이때 다시 읽어 그 파일로 재설정합니다. 복구 키를 확인한 뒤 파일이 다른 볼트로 바뀌었으면 복구 키가
/// 맞지 않아 `unlock_failed`이고, 다시 읽은 뒤 저장하기 전에 바뀌었으면 저장하지 않고 `vault_changed`입니다
/// ([`save_and_open`]). 저장 전에 본문의 최소 앱 버전을 이 앱 버전으로 올립니다(`AppVersionLowered`
/// 방지).
///
/// # Errors
///
/// 새 비밀번호 규칙은 `password_*`, 복구 키가 맞지 않으면 `unlock_failed`, 다시 읽은 뒤 디스크 파일이 바뀌었으면
/// `vault_changed`, 그 밖은 [`unlock_with_password`]와 같습니다.
pub(crate) fn reset_with_recovery(
    dir: &VaultDir,
    store: KdfStore,
    phrase: &RecoveryPhrase,
    password: SecretString,
    confirm: SecretString,
    cost: KdfCost,
) -> Result<(Slot, UnlockResult), CommandError> {
    let master = setup::new_password(password, confirm)?;
    let (unlocked, read) = open_vault(dir, |file| {
        Unlocked::reset_password_with_recovery(file, phrase, &master, cost, APP_VERSION)
    })?
    .map_err(|error| match error {
        CoreError::Malformed("master_password.unassigned") => CommandError::PasswordUnassigned,
        other => unlock_error(other),
    })?;
    drop(master);
    if let Some(broken) = read.set_aside {
        crate::save::set_aside_if(dir, broken)?;
    }
    save_and_open(dir, store, unlocked, read.expected)
}

/// 재설정한 볼트를 `expected` 파일 자리에 저장하고 엽니다. 본문의 최소 앱 버전을 이 앱 버전으로 올리고,
/// 저장한 본문을 열린 볼트의 본문으로 둡니다. 디스크 파일이 `expected`가 아니면 `vault_changed`입니다.
fn save_and_open(
    dir: &VaultDir,
    store: KdfStore,
    mut unlocked: Unlocked,
    expected: Option<VaultStamp>,
) -> Result<(Slot, UnlockResult), CommandError> {
    let mut body = parse_body(&unlocked)?;
    body.raise_min_app_version(APP_VERSION);
    let mut json = body.to_json().map_err(|_| CommandError::UnlockError)?;
    let raised = SecretBytes::copy_from(&mut json);
    let stamp = dir
        .save_vault(&unlocked, &raised, APP_VERSION, expected)
        .map_err(save_error)?;
    unlocked.body = raised;
    Ok(finish_open(
        dir,
        store,
        None,
        unlocked,
        body,
        ReadVault::saved(stamp),
    ))
}

/// 화면에서 받은 마스터 비밀번호를 옮깁니다(잠금 해제, 재인증). 1024바이트를 넘으면 `password_too_long`, 비면
/// `unlock_failed`입니다.
pub(crate) fn master_password(password: SecretString) -> Result<MasterPassword, CommandError> {
    MasterPassword::new(password).map_err(|error| match error {
        CoreError::LimitExceeded(_) => CommandError::PasswordTooLong,
        _ => CommandError::UnlockFailed,
    })
}

/// 잠금 해제 중의 core 오류를 화면 코드로 바꿉니다.
fn unlock_error(error: CoreError) -> CommandError {
    match error {
        CoreError::UnlockFailed => CommandError::UnlockFailed,
        CoreError::LimitExceeded(passvault_core::limits::Limit::MasterPasswordInput) => {
            CommandError::PasswordTooLong
        }
        CoreError::UnsafePath | CoreError::Io(_) => CommandError::from(error),
        CoreError::TooLarge { .. }
        | CoreError::Malformed(_)
        | CoreError::UnsupportedFormat { .. }
        | CoreError::KdfOutOfRange
        | CoreError::HeaderAuth
        | CoreError::HeaderInvariant
        | CoreError::BodyAuth
        | CoreError::LimitExceeded(_) => CommandError::VaultUnreadable,
        _ => CommandError::UnlockError,
    }
}

fn recovery_error(error: CoreError) -> CommandError {
    match error {
        CoreError::InvalidRecoveryPhrase | CoreError::LimitExceeded(_) => {
            CommandError::RecoveryInvalid
        }
        other => unlock_error(other),
    }
}

fn save_error(error: CoreError) -> CommandError {
    match error {
        CoreError::VaultFileChanged => CommandError::VaultChanged,
        other => unlock_error(other),
    }
}

#[cfg(test)]
mod tests {
    use passvault_core::{KdfParams, SignedSettings};

    use super::*;
    use crate::setup::Pending;

    const GOOD: &str = "correct-horse-battery-0001";
    const NEW: &str = "correct-horse-battery-0002";

    fn secret(text: &str) -> SecretString {
        SecretString::copy_from(&mut text.to_owned())
    }

    fn master(text: &str) -> MasterPassword {
        MasterPassword::new(secret(text)).unwrap()
    }

    /// 앱의 실제 항목을 건드리지 않는 테스트 저장소입니다. 서명하지 않은 테스트 바이너리에서는 쓰기가 실패하고
    /// 읽기는 항목 없음이어서, 잠금 해제는 언제나 기본값과 비교합니다(키체인 오류가 막지 않음).
    const STORE: KdfStore = KdfStore::with_service("com.passvault.passvault.test.unlock");

    /// 낮은 Argon2 설정으로 볼트를 만들어 임시 폴더에 저장하고 24단어를 돌려줍니다.
    fn saved_vault(dir: &VaultDir) -> String {
        let mut pending =
            Pending::create(secret(GOOD), secret(GOOD), KdfParams::INSECURE_TEST_COST).unwrap();
        let words = pending.confirm_all_for_tests();
        pending.finish(dir).unwrap();
        words
    }

    fn temp_dir() -> (tempfile::TempDir, VaultDir) {
        let tmp = tempfile::tempdir().unwrap();
        let dir = VaultDir::open(tmp.path().join("PassVault")).unwrap();
        (tmp, dir)
    }

    fn recovered(outcome: (Slot, UnlockResult)) -> (RecoveryPhrase, UnlockResult) {
        match outcome {
            (Slot::Recovery(phrase), result) => (phrase, result),
            (_, result) => unreachable!("복구 키가 맞아야 합니다: {result:?}"),
        }
    }

    fn opened(outcome: (Slot, UnlockResult)) -> (OpenVault, UnlockResult) {
        match outcome {
            (Slot::Open(open), result) => (*open, result),
            (_, result) => unreachable!("열려야 합니다: {result:?}"),
        }
    }

    /// 테스트 볼트의 KDF(INSECURE_TEST_COST)보다 낮은 기준을 쓰려면 사용자가 확인한 비용으로 엽니다. 기본
    /// 기준(KdfCost::DEFAULT)보다 가벼우므로 Baseline으로도 열립니다.
    #[test]
    fn unlock_success_and_failure() {
        let (_tmp, dir) = temp_dir();
        saved_vault(&dir);
        let (open, result) = opened(unlock_with_password(&dir, STORE, master(GOOD), None).unwrap());
        assert_eq!(
            result,
            UnlockResult::Unlocked {
                settings_rejected: false,
                from_backup: false,
                set_aside: false,
            }
        );
        assert_eq!(open.auto_lock_secs, DEFAULT_AUTO_LOCK_SECS);
        assert_eq!(open.clipboard_clear_secs, DEFAULT_CLIPBOARD_CLEAR_SECS);
        assert_eq!(
            open.expected,
            Some(VaultStamp::of(&dir.read_vault().unwrap().unwrap()))
        );
        assert!(matches!(
            unlock_with_password(&dir, STORE, master(NEW), None),
            Err(CommandError::UnlockFailed)
        ));
    }

    /// 열린 볼트를 상태에 둔 뒤 잠그면 키와 본문이 버려지고 잠김으로 돌아갑니다. 자동 잠금 시간도 봅니다.
    #[test]
    fn lock_drops_open_vault() {
        use std::time::{Duration, Instant};

        use crate::state::{AppState, VaultPresence};

        let (tmp, dir) = temp_dir();
        saved_vault(&dir);
        let state = AppState::new(tmp.path().join("PassVault"));
        state.attach_window("main");
        let epoch = state.begin_unlock("main").unwrap();
        let (open, _) = opened(unlock_with_password(&dir, STORE, master(GOOD), None).unwrap());
        state.install(epoch, Slot::Open(Box::new(open))).unwrap();
        assert!(state.is_open());
        assert_eq!(state.status().unwrap().vault, VaultPresence::Unlocked);
        // 열린 동안 다시 열지 않습니다.
        assert_eq!(
            state.begin_unlock("main").err(),
            Some(CommandError::UnlockState)
        );
        let now = Instant::now();
        assert!(!state.idle_expired(now + Duration::from_secs(10)));
        assert!(state.idle_expired(now + Duration::from_secs(DEFAULT_AUTO_LOCK_SECS + 1)));

        state.lock();
        assert!(!state.is_open());
        assert_eq!(state.status().unwrap().vault, VaultPresence::Locked);
        assert!(!state.idle_expired(now + Duration::from_secs(DEFAULT_AUTO_LOCK_SECS + 1)));
    }

    #[test]
    fn missing_and_broken_vault() {
        let (tmp, dir) = temp_dir();
        assert!(matches!(
            unlock_with_password(&dir, STORE, master(GOOD), None),
            Err(CommandError::VaultMissing)
        ));
        std::fs::write(
            tmp.path().join("PassVault/vault.passvault"),
            b"test-vault-0001",
        )
        .unwrap();
        assert!(matches!(
            unlock_with_password(&dir, STORE, master(GOOD), None),
            Err(CommandError::VaultUnreadable)
        ));
    }

    /// `vault.passvault`가 없고 `.bak`만 있으면 `.bak`으로 열고 다음 저장은 파일이 없기를 기대합니다.
    #[test]
    fn backup_only_opens_and_expects_no_file() {
        let (tmp, dir) = temp_dir();
        saved_vault(&dir);
        let root = tmp.path().join("PassVault");
        std::fs::rename(root.join("vault.passvault"), root.join("vault.bak")).unwrap();
        let (open, result) = opened(unlock_with_password(&dir, STORE, master(GOOD), None).unwrap());
        assert_eq!(
            result,
            UnlockResult::Unlocked {
                settings_rejected: false,
                from_backup: true,
                set_aside: false,
            }
        );
        assert_eq!(open.expected, None);
    }

    /// 무거운 KDF 확인: 기준값 없음(기본값과 비교), 확인한 비용으로 열기. 기준값보다 무거운
    /// 파일에서 멈추는 것은 core와 아래 확인 뒤 바뀐 파일 테스트가 봅니다.
    #[test]
    fn heavy_kdf_needs_confirmation() {
        let (_tmp, dir) = temp_dir();
        saved_vault(&dir);
        let test_cost = parse_file(&dir.read_vault().unwrap().unwrap())
            .unwrap()
            .header
            .kdf
            .cost();

        // 기준값이 없으면 기본값(256MiB)과 비교합니다. 테스트 볼트(8KiB)는 가벼워 바로 열립니다.
        assert!(matches!(
            unlock_with_password(&dir, STORE, master(GOOD), None).unwrap(),
            (Slot::Open(_), _)
        ));

        // 확인한 비용이 파일과 같으면 그 비용(UserConfirmed)으로 엽니다.
        let (_, result) =
            opened(unlock_with_password(&dir, STORE, master(GOOD), Some(test_cost)).unwrap());
        assert!(matches!(result, UnlockResult::Unlocked { .. }));
        // 확인한 비밀번호가 틀리면 unlock_failed입니다.
        assert!(matches!(
            unlock_with_password(&dir, STORE, master(NEW), Some(test_cost)),
            Err(CommandError::UnlockFailed)
        ));
    }

    /// 볼트 파일의 KDF 비용만 바꿉니다. KDF 확인은 MAC 전에 하므로 Argon2를 돌리지 않는 경로만 봅니다.
    fn rewrite_kdf_cost(tmp: &tempfile::TempDir, cost: KdfCost) {
        let path = tmp.path().join("PassVault/vault.passvault");
        let mut json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let kdf = &mut json["key_header"]["kdf"];
        kdf["m_kib"] = cost.m_kib.into();
        kdf["t"] = cost.t.into();
        kdf["p"] = cost.p.into();
        std::fs::write(&path, serde_json::to_vec(&json).unwrap()).unwrap();
    }

    /// 확인한 비용과 파일이 같으면 기준값보다 무거워도 `UserConfirmed`로 Argon2까지 갑니다. 기본값보다 `t`만 무거운
    /// 비용으로 바꾼 파일은 확인 없이(`None`) 묻고, 그 비용을 확인하면(`Some`) Argon2가 돌아 KEK가 맞지 않아
    /// `unlock_failed`입니다(비용을 바꿔 KEK가 다름). `Baseline`으로만 부르면 다시 묻기만 되풀이해 이 테스트가
    /// 실패합니다.
    #[test]
    fn confirmed_cost_reaches_argon2() {
        let (tmp, dir) = temp_dir();
        saved_vault(&dir);
        let heavier = KdfCost {
            m_kib: 65_536,
            t: KdfCost::DEFAULT.t + 1,
            p: 1,
        };
        rewrite_kdf_cost(&tmp, heavier);
        match unlock_with_password(&dir, STORE, master(GOOD), None).unwrap() {
            (Slot::Confirm(pending), result) => {
                assert_eq!(result, UnlockResult::confirm(heavier, None));
                assert_eq!(pending.cost, heavier);
            }
            (_, result) => unreachable!("물어야 합니다: {result:?}"),
        }
        assert!(matches!(
            unlock_with_password(&dir, STORE, master(GOOD), Some(heavier)),
            Err(CommandError::UnlockFailed)
        ));
    }

    /// 확인("계속")한 뒤 파일의 비용이 바뀌면 처음처럼 기준값과 다시 비교합니다. 기준보다
    /// 가볍거나 같게 바뀌었으면 묻지 않고 엽니다. 다시 묻는 화면의 "기준보다 무겁습니다"는 사실일 때만 나옵니다.
    #[test]
    fn changed_after_confirmation_compares_with_baseline_again() {
        let (tmp, dir) = temp_dir();
        saved_vault(&dir);
        let test_cost = parse_file(&dir.read_vault().unwrap().unwrap())
            .unwrap()
            .header
            .kdf
            .cost();
        // 사용자가 확인한 비용(무거운 설정)과 달리, 그사이 파일이 기준(키체인 값 없음 → 기본값)보다 가벼워졌습니다.
        let confirmed = KdfCost {
            m_kib: 524_288,
            t: 3,
            p: 4,
        };
        assert_ne!(confirmed, test_cost);
        let (_, result) =
            opened(unlock_with_password(&dir, STORE, master(GOOD), Some(confirmed)).unwrap());
        assert!(matches!(result, UnlockResult::Unlocked { .. }));
        // 기준보다 가벼워진 파일도 비밀번호가 틀리면 unlock_failed입니다(다시 묻지 않음).
        assert!(matches!(
            unlock_with_password(&dir, STORE, master(NEW), Some(confirmed)),
            Err(CommandError::UnlockFailed)
        ));

        // 그사이 파일이 기준보다 무겁고 확인한 비용과 다른 값으로 바뀌었으면 새 비용으로 다시 묻습니다. 비밀번호는
        // 담아 둡니다.
        let changed = KdfCost {
            m_kib: 1_048_576,
            t: 10,
            p: 8,
        };
        rewrite_kdf_cost(&tmp, changed);
        match unlock_with_password(&dir, STORE, master(GOOD), Some(confirmed)).unwrap() {
            (Slot::Confirm(pending), result) => {
                assert_eq!(result, UnlockResult::confirm(changed, None));
                assert_eq!(pending.cost, changed);
            }
            (_, result) => unreachable!("다시 물어야 합니다: {result:?}"),
        }
    }

    #[test]
    fn confirm_result_rounds_memory_up_and_estimates_time() {
        let heavy = KdfCost {
            m_kib: 1_048_576,
            t: 10,
            p: 8,
        };
        assert_eq!(
            serde_json::to_value(UnlockResult::confirm(heavy, None)).unwrap(),
            serde_json::json!({
                "result": "confirm_kdf",
                "cost": { "memoryMib": 1024, "iterations": 10, "parallelism": 8 },
                "estimatedSecs": 14,
                "baseline": { "memoryMib": 256, "iterations": 3, "parallelism": 4 },
                "baselineIsDefault": true,
            })
        );
        // 기준값이 있으면 그 값이고 기본값이 아니라고 알립니다(기본값과 같은 값이어도 마지막으로 연 설정입니다).
        let last = KdfCost {
            m_kib: 65_536,
            t: 2,
            p: 1,
        };
        for (baseline, expected) in [
            (
                last,
                serde_json::json!({ "memoryMib": 64, "iterations": 2, "parallelism": 1 }),
            ),
            (
                KdfCost::DEFAULT,
                serde_json::json!({ "memoryMib": 256, "iterations": 3, "parallelism": 4 }),
            ),
        ] {
            let value = serde_json::to_value(UnlockResult::confirm(heavy, Some(baseline))).unwrap();
            assert_eq!(value["baseline"], expected);
            assert_eq!(value["baselineIsDefault"], false);
        }
        assert_eq!(
            CostView::from(KdfCost {
                m_kib: 65_537,
                t: 1,
                p: 1
            }),
            CostView {
                memory_mib: 65,
                iterations: 1,
                parallelism: 1
            }
        );
        // 기본 비용은 1초, 가장 가벼운 비용도 1초입니다.
        assert_eq!(estimated_secs(KdfCost::DEFAULT), 1);
        assert_eq!(
            estimated_secs(KdfCost {
                m_kib: 65_536,
                t: 1,
                p: 1
            }),
            1
        );
    }

    #[test]
    fn versions_are_short_when_patch_is_zero() {
        assert_eq!(short_version(AppVersion::new(1, 4, 0)), "1.4");
        assert_eq!(short_version(AppVersion::new(1, 4, 2)), "1.4.2");
    }

    /// 복구 키 확인 → 새 비밀번호로 재설정·저장 → 새 비밀번호로 열림, 옛 비밀번호는 안 열림.
    #[test]
    fn recovery_reset_saves_new_password() {
        let (_tmp, dir) = temp_dir();
        let words = saved_vault(&dir);
        assert!(matches!(
            check_recovery(&dir, secret("abandon abandon")),
            Err(CommandError::RecoveryInvalid)
        ));
        let (phrase, result) = recovered(check_recovery(&dir, secret(&words)).unwrap());
        assert_eq!(result, UnlockResult::RecoveryVerified);

        // 새 비밀번호 규칙은 처음 설정과 같습니다.
        let weak = reset_with_recovery(
            &dir,
            STORE,
            &phrase,
            secret("aaaaaaaaaa"),
            secret("aaaaaaaaaa"),
            KdfParams::INSECURE_TEST_COST,
        );
        assert!(matches!(weak, Err(CommandError::PasswordWeak)));
        let mismatch = reset_with_recovery(
            &dir,
            STORE,
            &phrase,
            secret(NEW),
            secret(GOOD),
            KdfParams::INSECURE_TEST_COST,
        );
        assert!(matches!(mismatch, Err(CommandError::PasswordMismatch)));
        let fdfa = reset_with_recovery(
            &dir,
            STORE,
            &phrase,
            secret("\u{FDFA}"),
            secret("\u{FDFA}"),
            KdfParams::INSECURE_TEST_COST,
        );
        assert!(matches!(fdfa, Err(CommandError::PasswordWeak)));

        let before = dir.read_vault().unwrap().unwrap();
        let (slot, result) = reset_with_recovery(
            &dir,
            STORE,
            &phrase,
            secret(NEW),
            secret(NEW),
            KdfParams::INSECURE_TEST_COST,
        )
        .unwrap();
        assert!(matches!(result, UnlockResult::Unlocked { .. }));
        let Slot::Open(open) = slot else {
            unreachable!("열려야 합니다")
        };
        let after = dir.read_vault().unwrap().unwrap();
        assert_eq!(open.expected, Some(VaultStamp::of(&after)));
        // 직전 파일은 .bak입니다.
        assert_eq!(
            dir.read_backup().unwrap().as_deref(),
            Some(before.as_slice())
        );
        // 본문의 최소 앱 버전은 이 앱 버전 이상입니다.
        let body = open
            .unlocked
            .body
            .expose(|b| VaultBody::from_json(b).unwrap());
        assert!(body.min_app_version() >= APP_VERSION);
        drop(open);
        assert!(matches!(
            unlock_with_password(&dir, STORE, master(GOOD), None),
            Err(CommandError::UnlockFailed)
        ));
        let (_, result) = opened(unlock_with_password(&dir, STORE, master(NEW), None).unwrap());
        assert!(matches!(result, UnlockResult::Unlocked { .. }));
    }

    /// 받아들인 한계: 복구 키로 재설정해도 볼트 키를 바꾸지 않으므로, 재설정 직후의
    /// `vault.bak`(직전 파일)은 다음 저장 전까지 옛 비밀번호로 열리고 키 세대가 새 `vault.passvault`와 같습니다.
    /// 새 `vault.passvault`는 옛 비밀번호로 열리지 않습니다. 옛 비밀번호가 새었으면 키 교체("유출이 의심됨")를
    /// 씁니다. 이 테스트는 그 동작을 고정합니다. 바뀌면(예: 재설정이 `.bak`을 남기지 않음) 문서와 함께 고칩니다.
    #[test]
    fn accepted_limit_old_password_opens_bak_after_recovery_reset() {
        let (_tmp, dir) = temp_dir();
        let words = saved_vault(&dir);
        let (phrase, _) = recovered(check_recovery(&dir, secret(&words)).unwrap());
        reset_with_recovery(
            &dir,
            STORE,
            &phrase,
            secret(NEW),
            secret(NEW),
            KdfParams::INSECURE_TEST_COST,
        )
        .unwrap();
        let gate = KdfGate::Baseline(Some(KdfParams::INSECURE_TEST_COST));
        let current = parse_file(&dir.read_vault().unwrap().unwrap()).unwrap();
        let bak = parse_file(&dir.read_backup().unwrap().unwrap()).unwrap();

        // 새 파일은 옛 비밀번호로 열리지 않고 새 비밀번호로 열립니다.
        assert_eq!(
            current
                .unlock_with_password(&master(GOOD), APP_VERSION, gate)
                .err(),
            Some(CoreError::UnlockFailed)
        );
        let opened_current = current
            .unlock_with_password(&master(NEW), APP_VERSION, gate)
            .unwrap();
        // .bak은 옛 비밀번호로 열리고, 같은 볼트·같은 키 세대(같은 볼트 키)입니다.
        let opened_bak = bak
            .unlock_with_password(&master(GOOD), APP_VERSION, gate)
            .unwrap();
        assert_eq!(bak.vault_id, current.vault_id);
        assert_eq!(opened_bak.keys.key_ref(), opened_current.keys.key_ref());
        assert_eq!(opened_bak.keys.key_ref(), current.header.key_ref());
    }

    /// 복구 키를 확인한 뒤 디스크 파일이 바뀌면 저장하지 않습니다.
    #[test]
    fn recovery_reset_refuses_changed_file() {
        let (tmp, dir) = temp_dir();
        let words = saved_vault(&dir);
        let (phrase, _) = recovered(check_recovery(&dir, secret(&words)).unwrap());
        // 다른 볼트로 바꿔치기
        let root = tmp.path().join("PassVault");
        let other_tmp = tempfile::tempdir().unwrap();
        let other = VaultDir::open(other_tmp.path().join("PassVault")).unwrap();
        saved_vault(&other);
        std::fs::copy(
            other_tmp.path().join("PassVault/vault.passvault"),
            root.join("vault.passvault"),
        )
        .unwrap();
        let reset = reset_with_recovery(
            &dir,
            STORE,
            &phrase,
            secret(NEW),
            secret(NEW),
            KdfParams::INSECURE_TEST_COST,
        );
        assert!(matches!(reset, Err(CommandError::UnlockFailed)));
    }

    /// 다시 읽은 뒤 저장하기 전에 디스크 파일이 바뀌면 저장하지 않고 `vault_changed`입니다.
    #[test]
    fn recovery_save_refuses_file_changed_after_read() {
        let (_tmp, dir) = temp_dir();
        let words = saved_vault(&dir);
        let (phrase, _) = recovered(check_recovery(&dir, secret(&words)).unwrap());
        let bytes = dir.read_vault().unwrap().unwrap();
        let stale = Some(VaultStamp::of(&bytes));
        let file = parse_file(&bytes).unwrap();
        let reset = |password: &str| {
            Unlocked::reset_password_with_recovery(
                &file,
                &phrase,
                &master(password),
                KdfParams::INSECURE_TEST_COST,
                APP_VERSION,
            )
            .unwrap()
        };
        // 다른 재설정이 먼저 저장해 디스크 파일이 바뀝니다.
        assert!(save_and_open(&dir, STORE, reset(NEW), stale).is_ok());
        let after = dir.read_vault().unwrap().unwrap();
        assert!(matches!(
            save_and_open(&dir, STORE, reset("correct-horse-battery-0003"), stale),
            Err(CommandError::VaultChanged)
        ));
        assert_eq!(dir.read_vault().unwrap().as_deref(), Some(after.as_slice()));
    }

    #[test]
    fn auto_lock_from_settings_value() {
        assert_eq!(auto_lock_secs(None), DEFAULT_AUTO_LOCK_SECS);
        assert_eq!(auto_lock_secs(Some(SettingValue::Uint(300))), 300);
        assert_eq!(
            auto_lock_secs(Some(SettingValue::Uint(10))),
            DEFAULT_AUTO_LOCK_SECS
        );
        assert_eq!(
            auto_lock_secs(Some(SettingValue::Uint(100_000))),
            DEFAULT_AUTO_LOCK_SECS
        );
        assert_eq!(
            auto_lock_secs(Some(SettingValue::Bool(true))),
            DEFAULT_AUTO_LOCK_SECS
        );
    }

    #[test]
    fn clipboard_clear_from_settings_value() {
        assert_eq!(clipboard_clear_secs(None), DEFAULT_CLIPBOARD_CLEAR_SECS);
        assert_eq!(clipboard_clear_secs(Some(SettingValue::Uint(10))), 10);
        assert_eq!(clipboard_clear_secs(Some(SettingValue::Uint(300))), 300);
        for out in [0, 9, 301] {
            assert_eq!(
                clipboard_clear_secs(Some(SettingValue::Uint(out))),
                DEFAULT_CLIPBOARD_CLEAR_SECS,
                "{out}"
            );
        }
        assert_eq!(
            clipboard_clear_secs(Some(SettingValue::Bool(false))),
            DEFAULT_CLIPBOARD_CLEAR_SECS
        );
    }

    /// 확장 설정은 BOOL 참일 때만 켜짐이고, 없거나 UINT면 꺼짐입니다.
    #[test]
    fn extension_flags_default_off() {
        assert!(flag(Some(SettingValue::Bool(true))));
        assert!(!flag(Some(SettingValue::Bool(false))));
        assert!(!flag(Some(SettingValue::Uint(1))));
        assert!(!flag(None));
        const { assert!(!DeviceSettings::DEFAULT.extension_connection) };
        const { assert!(!DeviceSettings::DEFAULT.extension_copy_confirm) };
    }

    /// 서명된 `device.json`이 맞으면 그 자동 잠금 시간을 쓰고, 변조되었으면 기본값과 알림입니다.
    #[test]
    fn settings_verified_or_rejected() {
        let (tmp, dir) = temp_dir();
        saved_vault(&dir);
        let (open, _) = opened(unlock_with_password(&dir, STORE, master(GOOD), None).unwrap());
        let install = passvault_core::InstallId::random().unwrap();
        let mut settings = passvault_core::Settings::new();
        settings
            .insert(AUTO_LOCK_KEY, SettingValue::Uint(300))
            .unwrap();
        settings
            .insert(CLIPBOARD_CLEAR_KEY, SettingValue::Uint(45))
            .unwrap();
        let signed: SignedSettings = open
            .unlocked
            .keys
            .sign_settings(&install, 1, &settings)
            .unwrap();
        dir.write_device(&signed).unwrap();
        // 본문에 기록이 없으면 받아들입니다.
        let chosen = DeviceSettings {
            auto_lock_secs: 300,
            clipboard_clear_secs: 45,
            extension_connection: false,
            extension_copy_confirm: false,
        };
        assert_eq!(
            DeviceFile::read(&dir, &open.unlocked, &open.body).settings(),
            (chosen, false)
        );
        // 값을 바꾼 파일은 MAC이 맞지 않아 거부됩니다.
        let path = tmp.path().join("PassVault/device.json");
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replace("300", "900")).unwrap();
        assert_eq!(
            DeviceFile::read(&dir, &open.unlocked, &open.body).settings(),
            (DeviceSettings::DEFAULT, true)
        );
    }
}
