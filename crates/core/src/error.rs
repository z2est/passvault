//! `core`의 오류.

use passvault_types::{AppVersion, TypesError};

use crate::limits::Limit;
use crate::settings::SettingsReject;

/// `core`의 오류.
///
/// `#[non_exhaustive]`이므로 호출한 쪽은 `_` 갈래를 둡니다.
///
/// # Security
///
/// 오류에는 고정 위치 이름(`&'static str`)과 상한 종류만 담습니다. 비밀값, 입력 일부, 항목
/// 제목, 파일 이름, 경로를 담지 않습니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CoreError {
    /// 볼트 폴더의 파일 연산이 실패했습니다([`crate::VaultDir`]). OS 오류의 종류만 담고 경로와 OS
    /// 오류 번호는 담지 않습니다.
    #[error("io: {0:?}")]
    Io(std::io::ErrorKind),
    /// 볼트 폴더, 그 안의 폴더(`blobs/`, `snapshots/`)나 파일이 심볼릭 링크·정션(재분석 지점)이거나
    /// 일반 폴더·파일이 아니거나, 검사한 뒤 다른 파일로 바뀌었습니다([`crate::VaultDir`]).
    /// 따라가지 않고 거부합니다.
    #[error("unsafe path in vault folder")]
    UnsafePath,
    /// 디스크의 `vault.passvault`가 앱이 기대한 파일(잠금 해제·병합에 쓴 파일이나 지난 저장이 쓴
    /// 파일, [`crate::VaultStamp`])이 아니거나, 저장하려는 볼트의 파일이 아닙니다(깨짐, 다른 볼트, 다른
    /// 키 세대, 헤더 MAC 불일치, 크기 초과). 아무 파일도 바꾸지 않았습니다([`crate::VaultDir::save_vault`]).
    /// 앱은 바뀐 파일을 읽어 병합하거나 [`crate::VaultDir::set_aside_vault`]로 다른 이름으로
    /// 남긴 뒤 다시 저장합니다.
    #[error("vault file on disk changed")]
    VaultFileChanged,
    /// 저장할 본문의 `min_app_version`이 지금 본문의 값이나 이 앱 버전보다 낮습니다. 쓰지
    /// 않았습니다. 올리는 것은 본문을 만드는 쪽(`crdt`의 `raise_min_app_version`)입니다.
    #[error("min app version lowered")]
    AppVersionLowered {
        /// 본문이 적어도 가져야 하는 값: `max(지금 본문의 값, 앱 버전)`.
        required: AppVersion,
    },
    /// 저장할 본문이 `legacy_keys`에서 버리는 옛 키로 봉인된 블롭이 아직 `blobs/`에 있습니다.
    /// 쓰지 않았습니다. 앱은 [`crate::VaultDir::reseal_blobs`]로 블롭을 모두 지금 키
    /// 세대로 옮긴 뒤 옛 키를 버립니다. 막는 블롭은 [`crate::VaultDir::blobs_with_dropped_keys`]로
    /// 찾습니다.
    #[error("legacy key still used by a blob")]
    LegacyKeyInUse,
    /// 파일이 크기 상한을 넘습니다. `limit`은 그 상한(바이트)입니다.
    #[error("file too large")]
    TooLarge {
        /// 넘은 상한(바이트).
        limit: u64,
    },
    /// 형식이 틀렸습니다. 값은 `"master_password"`, `"kdf.salt"` 같은 고정 위치 이름입니다.
    #[error("malformed: {0}")]
    Malformed(&'static str),
    /// 볼트 파일의 포맷 버전(`version`)이 이 앱이 읽는 목록에 없습니다.
    /// 더 크면 새 앱이 필요합니다.
    #[error("unsupported format version")]
    UnsupportedFormat {
        /// 파일의 `version`.
        found: u64,
    },
    /// KDF 설정이 허용 범위 밖입니다. Argon2를 돌리기 전에 냅니다.
    #[error("kdf parameters out of range")]
    KdfOutOfRange,
    /// 파일의 KDF가 이 기기가 마지막으로 검증한 비용(없으면 기본값)보다 무겁거나, 사용자가 확인한
    /// 비용과 다릅니다([`crate::KdfGate`]). Argon2를 돌리기 전에 냅니다.
    #[error("kdf heavier than expected")]
    KdfNeedsConfirmation,
    /// 비밀번호나 복구 키로 볼트 키를 풀지 못했습니다. 틀린 비밀번호·복구 키와 wrap 변조를
    /// 구분하지 않습니다.
    #[error("unlock failed")]
    UnlockFailed,
    /// 키 헤더 MAC이 맞지 않습니다.
    #[error("key header authentication failed")]
    HeaderAuth,
    /// 같은 키 세대인데 `recovery_salt`나 `wrapped_by_recovery`가 다른 헤더입니다.
    #[error("key header invariant violated")]
    HeaderInvariant,
    /// 볼트 본문을 열지 못했습니다. 헤더와 본문 짝이 맞지 않는 경우를 포함합니다.
    #[error("vault body authentication failed")]
    BodyAuth,
    /// 봉인된 값(비밀 칸, 블롭, 옛 키)을 열지 못했습니다. 연 평문의 모양이나 내용 해시가 맞지 않는
    /// 경우를 포함합니다.
    #[error("sealed value authentication failed")]
    SealAuth,
    /// 블롭 평문 길이가 파일 참조의 `size`와 다릅니다.
    #[error("blob size mismatch")]
    BlobSize,
    /// 이 앱 버전이 볼트 본문의 `min_app_version`보다 낮습니다. 키는 지워졌습니다.
    #[error("app too old")]
    AppTooOld {
        /// 본문의 `min_app_version`.
        required: AppVersion,
    },
    /// 다른 볼트(`vault_id`)의 키나 값입니다.
    #[error("vault mismatch")]
    VaultMismatch,
    /// 해당 키 세대(`epoch`, `key_id`)의 키가 없습니다.
    #[error("unknown key")]
    UnknownKey,
    /// 파일로 들어온 볼트가 이 기기의 키 세대보다 옛 키 세대입니다. 자동으로
    /// 병합하지 않습니다.
    #[error("old key generation from file")]
    OldKeyFromFile,
    /// `device.json`의 보안 설정을 받아들이지 않았습니다. 가장 안전한 기본값을 씁니다.
    #[error("settings rejected")]
    SettingsRejected(SettingsReject),
    /// 복구 키가 24단어가 아니거나, 목록 밖 단어가 있거나, 체크섬이 틀렸습니다.
    #[error("invalid recovery phrase")]
    InvalidRecoveryPhrase,
    /// 상한을 넘었습니다.
    #[error("limit exceeded: {0:?}")]
    LimitExceeded(Limit),
    /// KDF 메모리를 잡지 못했습니다. 범위 안 설정이어도 기기 메모리가 모자라면 냅니다.
    #[error("out of memory")]
    OutOfMemory,
    /// OS 난수를 얻지 못했습니다.
    #[error("random source failed")]
    Rng,
}

impl From<TypesError> for CoreError {
    fn from(e: TypesError) -> Self {
        match e {
            TypesError::Malformed(loc) => Self::Malformed(loc),
            TypesError::LimitExceeded(l) => Self::LimitExceeded(Limit::Shared(l)),
            TypesError::Rng => Self::Rng,
            // TypesError는 #[non_exhaustive]입니다. 새 종류는 위치 이름 하나로 묶고, 그 종류를
            // 더하는 브랜치가 여기에 갈래를 더합니다.
            _ => Self::Malformed("types"),
        }
    }
}
