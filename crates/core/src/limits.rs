//! 포맷 상한.
//!
//! `core`만 쓰는 상한(KDF 범위, 키 길이, 비밀번호·복구 키 입력)을 여기에 두고, `core`와
//! `crdt`가 함께 쓰는 상한은 [`shared`](`passvault_types::limits`)로 다시 내보냅니다. 넘으면
//! 해당 작업을 거부합니다(`KdfOutOfRange`, `TooLarge`, `LimitExceeded`).

pub use passvault_types::limits as shared;

/// KDF 알고리즘 이름. 파일의 `kdf.alg`는 이 값만 받습니다.
pub const KDF_ALG: &str = "argon2id";
/// Argon2 메모리 하한 64MiB(KiB 단위).
pub const KDF_M_KIB_MIN: u32 = 64 * 1024;
/// Argon2 메모리 상한 1GiB(KiB 단위).
pub const KDF_M_KIB_MAX: u32 = 1024 * 1024;
/// Argon2 반복 하한.
pub const KDF_T_MIN: u32 = 1;
/// Argon2 반복 상한.
pub const KDF_T_MAX: u32 = 10;
/// Argon2 병렬도 하한.
pub const KDF_P_MIN: u32 = 1;
/// Argon2 병렬도 상한.
pub const KDF_P_MAX: u32 = 8;
/// KDF salt와 복구 salt 길이.
pub const SALT_LEN: usize = 32;

/// 볼트 키, KEK, 파생 키 길이.
pub const KEY_LEN: usize = 32;

/// 마스터 비밀번호 입력 상한 1KiB. NFKC 정규화 **전** 바이트 길이로 셉니다.
pub const MAX_MASTER_PASSWORD_INPUT: usize = 1024;
/// NFKC 출력 버퍼를 입력 바이트 × 이 값으로 미리 잡습니다.
pub const NFKC_BUFFER_FACTOR: usize = 18;
/// 복구 키 입력 상한 1KiB. 해석 전 바이트 길이로 셉니다.
pub const MAX_RECOVERY_PHRASE_INPUT: usize = 1024;
/// 복구 키 단어 수(BIP39 영어 24단어).
pub const RECOVERY_WORDS: usize = 24;
/// 복구 키 엔트로피 길이 256비트.
pub const RECOVERY_ENTROPY_LEN: usize = 32;

/// wrap 암호문 길이: 볼트 키 32 + 태그 16.
pub const WRAP_CT_LEN: usize = KEY_LEN + shared::TAG_LEN;
/// 키 헤더 MAC 길이.
pub const MAC_LEN: usize = 32;

/// 키 헤더 `prev_key_ids`의 최대 개수. 길이는 정확히 `min(epoch - 1, 16)`입니다.
pub const MAX_PREV_KEY_IDS: usize = 16;
/// 본문 `legacy_keys`의 최대 개수.
pub const MAX_LEGACY_KEYS: usize = 4;

/// 첨부 평문 상한 20MiB. 실제 길이로 검사합니다.
pub const MAX_BLOB_PLAINTEXT: usize = 20 * 1024 * 1024;
/// 블롭 파일 머리 길이: magic 8 + epoch 8 + key_id 16 + nonce 24.
pub const BLOB_HEADER_LEN: usize = 56;
/// 블롭 파일 상한: 첨부 평문 상한 + 머리 56 + 태그 16.
pub const MAX_BLOB_FILE: usize = MAX_BLOB_PLAINTEXT + BLOB_HEADER_LEN + shared::TAG_LEN;

/// 볼트 파일(`vault.passvault`, `vault.bak`, 스냅샷) 상한 64MiB. 읽을 때 넘으면
/// `TooLarge`, 만든 파일이 넘으면 쓰기 전에 `LimitExceeded(VaultFile)`입니다.
pub const MAX_VAULT_FILE: usize = 64 * 1024 * 1024;
/// `device.json` 상한 64KiB.
pub const MAX_DEVICE_FILE: usize = 64 * 1024;
/// 키 세대마다 남기는 병합 전 스냅샷 수. 넘는 옛것은 지웁니다.
pub const MAX_SNAPSHOTS: usize = 5;

/// 환경변수 이름의 최대 길이(바이트). 이름이 칸 경로 `["env", <이름>]`의 한 부분이므로 칸 경로 부분
/// 하나의 상한과 같습니다. 규칙은 [`crate::validate_env_name`]입니다.
pub const MAX_ENV_NAME: usize = shared::MAX_FIELD_PATH_PART_LEN;

/// 가져오기 텍스트([`crate::parse_import_text`]) 입력 상한 512KiB. BOM을 포함한 바이트 길이로
/// 셉니다. 메모 후보 하나가 입력 전체여도 비밀 칸 평문 상한(1MiB) 안에 들도록 그
/// 절반으로 둡니다.
pub const MAX_IMPORT_TEXT: usize = 512 * 1024;
/// 가져오기 텍스트 한 줄의 상한 64KiB(줄바꿈 제외). 한 줄이 제목·아이디·URL 후보가 될 수 있으므로
/// 공개 칸 값 상한과 같습니다.
pub const MAX_IMPORT_LINE: usize = shared::MAX_PUBLIC_VALUE;
/// 가져오기 후보 수 상한. 후보 하나가 항목 하나가 되므로 항목 상한과 같습니다.
pub const MAX_IMPORT_CANDIDATES: usize = shared::MAX_ENTRIES;
/// 환경변수 후보 하나의 변수 수 상한 999. 항목 하나의 칸 상한(1,000)에서 제목 칸
/// (`["title"]`) 하나를 남긴 값이고, 넘으면 다음 후보로 나눕니다.
pub const MAX_IMPORT_ENV_VARS: usize = shared::MAX_FIELDS_PER_ENTRY - 1;

/// 백업 묶음 `.passvault-backup` 상한 16GiB. 연 핸들의 크기로 내용을 읽기 전에 봅니다.
pub const MAX_BACKUP_FILE: u64 = 16 * 1024 * 1024 * 1024;
/// 백업 묶음의 블롭 항목 수 상한. 본문 항목 기록 상한(40,000)과 같습니다.
pub const MAX_BACKUP_BLOBS: usize = 40_000;
/// 백업 묶음 항목 이름(`name_len`)의 상한 64바이트. 넘으면 이름을 읽기 전에 거부합니다.
pub const MAX_BACKUP_NAME: usize = 64;

/// 넘은 상한의 종류. [`crate::CoreError::LimitExceeded`]에 담깁니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Limit {
    /// 마스터 비밀번호 입력([`MAX_MASTER_PASSWORD_INPUT`]).
    MasterPasswordInput,
    /// 복구 키 입력([`MAX_RECOVERY_PHRASE_INPUT`]).
    RecoveryPhraseInput,
    /// 비밀 칸 평문 `canon(value)`([`shared::MAX_SECRET_FIELD_PLAINTEXT`]).
    SecretFieldPlaintext,
    /// 첨부 평문([`MAX_BLOB_PLAINTEXT`]). 파일 참조의 `size`도 이 상한으로 봅니다.
    BlobPlaintext,
    /// `legacy_keys` 개수([`MAX_LEGACY_KEYS`]).
    LegacyKeys,
    /// 만든 볼트 파일 크기([`MAX_VAULT_FILE`]).
    VaultFile,
    /// 만든 `device.json` 크기([`MAX_DEVICE_FILE`]).
    DeviceFile,
    /// 가져오기 텍스트 입력 크기([`MAX_IMPORT_TEXT`]).
    ImportText,
    /// 가져오기 텍스트 한 줄 길이([`MAX_IMPORT_LINE`]).
    ImportLine,
    /// 가져오기 후보 수([`MAX_IMPORT_CANDIDATES`]).
    ImportCandidates,
    /// 만들 백업 묶음 크기([`MAX_BACKUP_FILE`]).
    BackupFile,
    /// 백업 묶음의 블롭 항목 수([`MAX_BACKUP_BLOBS`]).
    BackupBlobs,
    /// `types`의 공용 상한.
    Shared(shared::Limit),
}
