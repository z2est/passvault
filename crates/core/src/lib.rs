//! PassVault의 암호 코어.
//!
//! 지금 있는 것: 비밀 타입([`SecretBytes`], [`SecretString`], [`MasterPassword`]), KDF 설정
//! ([`KdfCost`], [`KdfParams`])과 비밀번호 KEK, 복구 키([`RecoveryPhrase`])와 복구 KEK, 볼트
//! 키와 파생 키 묶음([`VaultKeys`]), 키 헤더([`KeyHeader`], [`Wrapped`], [`HeaderDigest`],
//! [`HeaderChange`]), 비밀 칸 봉인([`FieldContext`], [`FieldValue`]), 블롭 파일([`BlobFile`]),
//! 옛 키 보관([`LegacyKey`], [`LegacyKeys`]), 해시 핸들([`ContentHasher`], [`StateHasher`]), 키
//! 교체 변환기([`Rekeyer`]), 볼트 파일([`VaultFile`], [`Unlocked`], [`KdfGate`]: 해석, 생성,
//! 잠금 해제, 파일 쓰기), `device.json` 보안 설정 서명([`Settings`], [`SignedSettings`]), 키 보호
//! 메모리의 고정 실패 여부([`key_memory_lock_failed`]), 볼트 폴더 저장([`VaultDir`], [`SnapshotId`]:
//! 볼트 파일·`.bak`·스냅샷·블롭·`device.json`의 원자적 쓰기와 검사한 읽기, 키 교체 뒤 블롭 다시 봉인과
//! 그 결과 [`ResealReport`]), 백업 묶음의 틀([`BackupWriter`], [`BackupReader`], [`BackupEntry`]: 키 없이 바이트만
//! 다룸), 환경변수 이름 규칙([`validate_env_name`]), 메모장 텍스트 가져오기 파서
//! ([`parse_import_text`], [`ImportCandidate`]), 상한([`limits`]), 오류([`CoreError`]).
//!
//! 볼트 폴더에 쓰는 것은 [`VaultDir`]뿐입니다. 나머지는 바이트를 받고
//! 바이트를 냅니다. 폴더 위치는 앱이 정해 넘깁니다.
//!
//! 앱은 이 크레이트만 보고 쓸 수 있도록 `passvault-types`의 공개 타입을 다시 내보냅니다.
//!
//! # Security
//!
//! - 키, 비밀번호, 복호화한 비밀값은 이 크레이트의 비밀 타입에만 담습니다. 비밀 타입은
//!   `Debug`, `Display`, `Clone`, `Serialize`가 없고 `Drop`에서 지워집니다.
//! - KEK와 파생 키를 계산하는 함수는 크레이트 밖에 공개하지 않습니다. 키 헤더와 볼트 파일
//!   API로만 씁니다.
//! - 볼트 키와 파생 키(옛 키 보관을 연 키와 키 교체 변환기의 사본 포함)는 보호 메모리에 둡니다.
//!   고정한 페이지에 보호 페이지를 앞뒤로 두고, 프로세스
//!   임시 키로 한 번 더 봉인한 값만 보관합니다(Windows는 `CryptProtectMemory`). 평문 키는 키를 빌려
//!   쓰는 동안 그 함수의 스택 버퍼에만 있고 끝나면 지웁니다. 고정에 실패해도 계속하며
//!   [`key_memory_lock_failed`]로 알립니다. 배치와 실패 처리는 `src/protected.rs` 문서에 있습니다.
//! - 이 크레이트는 로그를 남기지 않고, 오류에 비밀값과 입력 일부를 담지 않습니다.
//! - 의존 크레이트 안에서 지울 수 없는 사본이 남습니다. 메모리 덤프 테스트에서 확인할
//!   목록이며 자세한 내용은 각 항목 문서에 있습니다: `hkdf` Expand의 마지막 출력 블록(파생 키·복구
//!   KEK 전체), `unicode-normalization`의 분해·재조합 버퍼(대기 글자 다섯 개 이상이면 힙,
//!   [`MasterPassword`]), `bip39`의 엔트로피 지역 배열, 단어 번호 배열, SHA-256 엔진 블록
//!   버퍼([`RecoveryPhrase`]), Argon2 초기 해시 H0를 만드는 Blake2b 마무리 단계의 사본(`digest`
//!   `CtOutWrapper::finalize_fixed_core`의 지역 `full_res`에 H0 전체, `blake2`
//!   `finalize_variable_core`의 `pad_with_zeros` 마지막 입력 블록과 `compress`의 메시지 워드 `m`.
//!   NFKC 비밀번호가 56바이트 이하이면 이 블록에 비밀번호 전체와 salt가 들어 있음).
//! - `hmac` 0.13.0 `HmacCore::new_from_slice`의 지역 `buf`: 키를 블록 길이로 채운 뒤 ipad, opad를
//!   차례로 XOR한 버퍼로, 끝에 키 ⊕ opad가 남습니다(opad는 상수라 키 전체를 되돌릴 수 있음). 헤더
//!   MAC 키, 도트 해시 키, 상태 해시 키와 HKDF의 PRK·볼트 키(HKDF 안의 HMAC)에 해당합니다.
//! - XChaCha20 봉인·열기가 남기는 사본. 아래 세 가지는 모두 그 nonce의 메시지 하나를 되살릴 수
//!   있습니다. `wrap-password`·`wrap-recovery`·`legacy-key`는 그 메시지가 볼트 키
//!   32바이트 전체이므로, 이 사본과 파일의 공개 암호문이 있으면 **볼트 키를 되살릴 수 있습니다**.
//!   본문·비밀 칸·블롭에서는 아래 범위의 평문입니다.
//!   - `chacha20` 0.10.2 `XChaChaCore::new`의 HChaCha20 부분 키(`hchacha`가 돌려주는 `subkey`와 그
//!     함수의 지역 상태 `state`): 봉인 키와 nonce 앞 16바이트로 만든 키입니다. aarch64 NEON
//!     백엔드(`backends/neon.rs`의 `Backend`)는 부분 키 워드를 포함한 ChaCha 상태를 지역 값으로
//!     복사해 두고 지우지 않습니다.
//!   - 키스트림 사본: aarch64(macOS, iOS, Android)에서 NEON 백엔드 `gen_ks_block`의 지역 `par`
//!     (8블록 512바이트를 만들어 첫 블록만 씀). 64바이트 미만 꼬리가 이 경로라 wrap·옛 키 보관의
//!     32바이트 평문 전체에 해당합니다. 64바이트 이상은 `cipher` 0.5.2 `ApplyBlocksCtx::call`의 지역
//!     `tmp`·`buf`에 마지막 묶음(최대 512바이트)의 키스트림이 남습니다(x86 AVX2·SSE2 백엔드도
//!     이 경로). 키스트림 ⊕ 암호문 = 평문입니다. `chacha20poly1305`가 키스트림 0번 블록 32바이트로
//!     만드는 그 메시지의 일회용 Poly1305 키(r, s)도 aarch64에서 이 `par`를 거쳐 남습니다(그 nonce의
//!     값 하나를 위조하는 데만 쓰임).
//!   - 키 보호 메모리를 봉인하고 풀 때(Windows 밖, `src/protected.rs`)도 같은 사본이 남습니다. 봉인
//!     키가 프로세스 임시 키이고 평문이 볼트 키나 파생 키 32바이트이므로, 스택에 남은 HChaCha20 부분
//!     키나 키스트림 `par`가 아직 덮이지 않았으면 보호 메모리의 봉인 값과 함께 **그 키를 되살릴 수
//!     있습니다**(대개 마지막으로 봉인하거나 빌려 쓴 키). 볼트를 잠그면 슬롯이 지워지므로 남은
//!     키스트림·부분 키만으로는 되살릴 수 없습니다. 이중 보호가 막는 것은 덤프의 단순 키
//!     검색입니다.
//!   - 봉인 키 자체, ChaCha 상태(`chacha20/zeroize`), 스트림 래퍼의 키스트림 버퍼(`cipher/zeroize`가
//!     켜는 `block-buffer/zeroize`), Poly1305 상태(`poly1305/zeroize`)는 `Drop`에서 지워집니다.
//!     Poly1305 soft 백엔드(aarch64) `compute_block`의 지역 값 `r`, `r × 5`는 남습니다. 같은 함수가
//!     16바이트 메시지 블록마다 올리는 지역 값도 남아, 비밀 칸 AAD의 칸 경로(환경변수 이름) 조각이
//!     스택에 남을 수 있습니다. `universal-hash`의 `update_padded`가 지우지 않는 스택 끝 조각에는 AAD
//!     끝 30바이트(설치 ID·카운터)만 들어가 칸 경로가 없습니다.
//! - `sha2` 0.11.3 `compress`의 메시지 워드(**확인 필요**): `zeroize` 기능은 상태와 블록 버퍼를
//!   지우지만, 압축 함수가 메시지 워드를 올리는 자리(aarch64는 `sha256/aarch64_sha2.rs`의 NEON
//!   레지스터와 넘친 스택, soft 백엔드는 지역 배열)는 덮지 않습니다. 비밀 칸 내용 해시(HMAC에
//!   `canon(secret)` 평문을 넣음)의 마지막 64바이트 블록이 남을 수 있습니다. 실제로 남는지는
//!   메모리 덤프 테스트에서 봅니다.
//! - 열린 본문 JSON의 해석(잠금 해제와 [`Unlocked::seal_file`]의 본문 확인: `CoreFields::parse`,
//!   `legacy_keys`)은 나머지 값을 `serde_json`의 `IgnoredAny`로 복사 없이 건너뜁니다. 이스케이프가
//!   든 최상위 키 이름과 `min_app_version`·`device_settings`·`legacy_keys`의 값(모두 공개 값이거나
//!   봉인된 값)만 `serde_json` 1.0.157 `Deserializer`의 지우지 않는 `scratch` 버퍼를 지납니다. 비밀 칸
//!   평문은 본문에 봉인된 채 있어 이 경로를 지나지 않습니다.
//! - 이 크레이트가 지우는 것: Argon2 메모리 블록, Blake2b 체이닝 상태(`blake2`의 `zeroize` 기능),
//!   Poly1305 상태와 스트림 래퍼의 키스트림 버퍼(`poly1305`·`cipher`의 `zeroize` 기능.
//!   `chacha20poly1305`의 `zeroize` 기능이 이 둘을 켜지 않아 직접 켭니다). `argon2`는 자신이
//!   돌려받은 H0 사본과 블록 해시를 스스로 지웁니다. 위의 마무리 단계 사본은 지우지 못합니다.
//! - 공개 문자열이 든 정규 인코딩도 버릴 때 덮습니다: 내용
//!   해시의 공개 값 평문과 자리(칸 경로, 환경변수 이름), 비밀 칸 AAD의 칸 경로. 모든 AAD와 HKDF
//!   `info`가 같은 도우미를 거쳐 함께 덮입니다.

#![warn(missing_docs)]

mod backup;
mod blob;
mod crypto;
mod env_name;
mod error;
mod hash;
mod header;
mod import_text;
mod json;
mod kdf;
mod keys;
mod legacy;
pub mod limits;
mod protected;
mod recovery;
mod rekey;
mod seal;
mod secret;
mod settings;
mod storage;
mod vault_file;

#[cfg(test)]
mod kat;
#[cfg(test)]
mod kat_rotate;
#[cfg(test)]
mod kat_seal;
#[cfg(test)]
mod kat_settings;
#[cfg(test)]
mod kat_vault;

pub use backup::{BackupEntry, BackupItem, BackupReader, BackupWriter, backup_size};
pub use blob::BlobFile;
pub use env_name::validate_env_name;
pub use error::CoreError;
pub use hash::{ContentHasher, StateHasher};
pub use header::{HeaderChange, HeaderDigest, KeyHeader, Wrapped};
pub use import_text::{
    EnvCandidate, EnvVarCandidate, ImportCandidate, ImportLines, LoginCandidate,
    UnrecognizedCandidate, parse_import_text,
};
pub use kdf::{KdfCost, KdfParams};
pub use keys::VaultKeys;
pub use legacy::{LegacyKey, LegacyKeys};
pub use protected::key_memory_lock_failed;
pub use recovery::RecoveryPhrase;
pub use rekey::Rekeyer;
pub use seal::{FieldContext, FieldValue};
pub use secret::{MasterPassword, SecretBytes, SecretString};
pub use settings::{SettingValue, Settings, SettingsRecord, SettingsReject, SignedSettings};
pub use storage::{ResealReport, SkippedBlob, SnapshotId, VaultDir, VaultStamp};
pub use vault_file::{KdfGate, Unlocked, VaultFile};

pub use passvault_types::{
    AppVersion, BlobId, ContentHash, ContentHashing, EntryId, Epoch, FieldPath, FieldRekey,
    Generation, InstallId, KeyId, KeyRef, Location, PublicValue, RekeyError, Sealed, StateHash,
    StateHashing, TypesError, VaultId, body, canon,
};

/// 테스트 전용 고정 값 주입.
/// `test-params` 기능과 이 크레이트의 단위 테스트에서만 있습니다.
///
/// # Security
///
/// 앱과 다른 크레이트의 일반 의존에서 이 기능을 켜지 않습니다(`scripts/check.sh`가 확인).
#[cfg(any(test, feature = "test-params"))]
pub mod testing {
    use std::cell::Cell;

    use passvault_types::limits::NONCE_LEN;

    thread_local! {
        static NONCE: Cell<Option<[u8; NONCE_LEN]>> = const { Cell::new(None) };
    }

    /// `f` 안에서 이 스레드의 봉인(비밀 칸, 블롭, wrap, 옛 키, 본문)이 모두 `nonce`를 씁니다.
    /// 끝나면 앞의 값으로 되돌립니다.
    pub fn with_nonce<R>(nonce: [u8; NONCE_LEN], f: impl FnOnce() -> R) -> R {
        /// `f`가 패닉해도 앞의 값으로 되돌립니다.
        struct Restore(Option<[u8; NONCE_LEN]>);
        impl Drop for Restore {
            fn drop(&mut self) {
                NONCE.set(self.0);
            }
        }
        let _restore = Restore(NONCE.replace(Some(nonce)));
        f()
    }

    /// 지금 정해진 고정 nonce.
    pub(crate) fn fixed_nonce() -> Option<[u8; NONCE_LEN]> {
        NONCE.get()
    }
}
