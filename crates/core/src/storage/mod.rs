//! 볼트 폴더 저장. 설계와 장애 지점은 [`VaultDir`]
//! 문서에 있습니다.

mod fs;
mod snapshot;
#[cfg(test)]
mod tests;
#[cfg(windows)]
mod windows;

use std::path::{Path, PathBuf};

use passvault_types::body::CoreFields;
use passvault_types::{AppVersion, BlobId, KeyRef};
use sha2::{Digest, Sha256};

pub use snapshot::SnapshotId;

use crate::blob::BlobFile;
use crate::keys::VaultKeys;
use crate::legacy::LegacyKeys;
use crate::limits::{BLOB_HEADER_LEN, Limit, MAX_BLOB_FILE, MAX_DEVICE_FILE, MAX_VAULT_FILE};
use crate::settings::SignedSettings;
use crate::vault_file::{Unlocked, VaultFile, body_legacy_keys};
use crate::{CoreError, SecretBytes};

use self::fs::{
    check_dir, file_id, list_files, lstat, lstat_or_create_dir, read_checked, read_head,
    remove_all, remove_temp_files, restrict_dir, write_atomic,
};

/// 볼트 파일 이름.
const VAULT: &str = "vault.passvault";
/// 직전 볼트 파일 이름.
const BACKUP: &str = "vault.bak";
/// 보안 설정 파일 이름.
const DEVICE: &str = "device.json";
/// 블롭 폴더 이름.
const BLOBS: &str = "blobs";
/// 스냅샷 폴더 이름.
const SNAPSHOTS: &str = "snapshots";
/// 블롭 파일 확장자.
const BLOB_EXT: &str = ".enc";

/// 디스크의 `vault.passvault` 바이트를 가리키는 값(SHA-256).
///
/// 저장 함수([`VaultDir::save_vault`], [`VaultDir::save_rotated_vault`])는 앱이 기대하는 디스크 파일을
/// 이 값으로 받고, 디스크 파일이 다르면 `VaultFileChanged`로 멈춥니다. 앱은 잠금 해제·병합에 쓴 파일
/// 바이트의 [`VaultStamp::of`]나 지난 저장이 돌려준 값을 들고 있습니다.
///
/// # Security
///
/// 볼트 파일은 암호문이라 이 값은 비밀이 아닙니다. 판단이 아니라 같은 파일인지 확인에만 씁니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultStamp([u8; 32]);

impl VaultStamp {
    /// 파일 바이트의 값.
    pub fn of(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }
}

/// 볼트 폴더 하나. 볼트 폴더의 모든 읽기·쓰기는 이 타입으로 합니다.
///
/// ```text
/// <볼트 폴더>/                사용자 전용(0700, Windows는 소유자 전용 DACL)
/// ├─ vault.passvault          키 헤더 + 봉인한 본문
/// ├─ vault.bak                직전 vault.passvault (같은 키 세대만)
/// ├─ device.json              서명된 보안 설정
/// ├─ blobs/<blob_id>.enc      첨부 블롭
/// ├─ snapshots/<순번>-<key_id>.passvault   병합 전 스냅샷 (키 세대마다 최근 5개)
/// └─ vault.rejected-<16 hex>.passvault      다른 이름으로 남긴 파일(set_aside_vault)
/// ```
///
/// 볼트 폴더에 쓰는 코드는 이 타입뿐입니다. 파일 하나를 바꾸는 순서는
/// 언제나 무작위 이름의 임시 파일(`create_new`) → fsync → 이름 바꾸기 → 폴더 fsync입니다. 폴더
/// 경로는 앱이 정해 넘깁니다. 이 타입은 위치를 정하지 않습니다.
///
/// # 저장 순서와 꺼졌을 때
///
/// [`VaultDir::save_vault`]:
///
/// 1. 본문을 봉인하고 최소 앱 버전과 버리는 옛 키를 확인합니다. 디스크는 아직 그대로입니다.
/// 2. 디스크의 `vault.passvault`가 앱이 기대한 파일([`VaultStamp`])이고 이 볼트의 같은 키 세대
///    파일인지 확인합니다. 아니면 `VaultFileChanged`로 멈춥니다(디스크 그대로).
/// 3. 그 바이트를 `vault.bak`으로 씁니다(임시 파일 → fsync → 이름 바꾸기 → 폴더 fsync).
/// 4. 새 바이트를 `vault.passvault`로 씁니다(같은 순서).
/// 5. 다른 키 세대의 스냅샷과 넘는 스냅샷을 지웁니다.
///
/// 3의 이름 바꾸기 전에 꺼지면 `vault.passvault`와 `vault.bak`이 모두 그대로이고 임시 파일만 남습니다.
/// 3과 4 사이에 꺼지면 `vault.bak`과 `vault.passvault`가 같은 직전 파일입니다. 4의 이름 바꾸기 전에
/// 꺼지면 `vault.passvault`는 직전 파일, 뒤면 새 파일입니다. 어느 경우든 `vault.passvault`는 언제나
/// 온전한 파일 하나입니다(이름 바꾸기는 원자적). 남은 임시 파일은 다음 [`VaultDir::open`]이 지웁니다.
///
/// # 기대한 파일
///
/// 저장 함수는 앱이 기대하는 디스크 파일을 [`VaultStamp`]로 받습니다. 잠금 해제·병합에 쓴 파일의
/// [`VaultStamp::of`]이거나 지난 저장이 돌려준 값이고, 처음 만드는 볼트는 `None`(파일 없음)입니다.
/// 디스크 파일이 다르면 같은 볼트·같은 키 세대라도 `VaultFileChanged`입니다. 그래서 다른 기기에서 덮어
/// 복사한 파일은 병합으로 가고, 본문이 깨진 파일이 좋은 `.bak`을 덮지 않습니다. 확인과
/// 이름 바꾸기 사이에 바뀌는 경쟁은 남습니다. 한 볼트 폴더에는 앱 하나만 씁니다.
///
/// # `.bak`
///
/// 이름 바꾸기가 아니라 **복사**로 만듭니다. 2에서 읽은 바이트를 3에서 원자적으로 씁니다. 이름을
/// 바꾸면 `vault.passvault`가 없는 틈이 생기고, 하드 링크는 파일 시스템(FAT·exFAT)에 따라 없습니다.
/// 볼트 파일은 64MiB 이하라 복사 비용을 받아들입니다. `.bak`에는 같은 키 세대의 파일만 들어갑니다.
/// 키를 교체하면 [`VaultDir::save_rotated_vault`]가 `.bak`을 먼저 지웁니다.
///
/// # 키 교체와 블롭
///
/// 1. [`Unlocked::rotate`] 뒤 본문을 새 키 세대로 바꾸고 물러난 키를 `legacy_keys`에 넣습니다.
/// 2. [`VaultDir::save_rotated_vault`]로 새 볼트를 저장합니다. 블롭은 아직 옛 키 세대이고, 새 볼트의
///    `legacy_keys`에 있는 옛 키로 열립니다.
/// 3. [`VaultDir::reseal_blobs`]로 블롭을 하나씩 새 키 세대로 다시 봉인합니다. 디스크의 볼트가 지금 키
///    세대로 저장된 뒤에만 합니다. 중간에 꺼져도 남은 옛 키 세대 블롭은 옛 키로 열리므로, 잠금 해제
///    때마다 다시 불러 이어서 합니다. 열지 못한 블롭은 건너뛰고 끝까지 하며, 건너뛴 블롭을
///    [`ResealReport`]로 돌려줍니다.
/// 4. 모든 블롭이 새 키 세대가 되기 전에는 그 옛 키를 `legacy_keys`에서 버리지 않습니다. 저장 함수가
///    버리는 옛 키로 봉인된 블롭을 찾으면 `LegacyKeyInUse`로 쓰지 않습니다. 막는 블롭은
///    [`VaultDir::blobs_with_dropped_keys`]로 찾습니다. 앱은 건너뛴 블롭을 사용자에게 알리고, 참조가
///    없으면 지우거나 첨부를 잃었다고 표시한 뒤([`VaultDir::remove_blob`]) 옛 키를 버립니다.
///
/// 블롭을 볼트보다 먼저 바꿔 쓰면, 볼트 저장 전에 꺼지거나 저장이 거부될 때 옛 볼트가 새 키 세대
/// 블롭을 열지 못해 첨부를 잃습니다.
///
/// # 링크·권한과 그 한계
///
/// - [`VaultDir::open`]: 볼트 폴더가 링크·정션이거나 폴더가 아니면 `UnsafePath`. 없으면 사용자
///   전용으로 만듭니다(부모는 있어야 함). 있으면 권한을 사용자 전용으로 고칩니다(unix는 그룹·기타
///   비트가 있을 때 `0o700`으로, Windows는 볼트 폴더와 이미 있는 하위 폴더에 매번 소유자 전용 보호
///   DACL). 고칠 수 없으면(다른 사용자 소유) `Io(PermissionDenied)`입니다. 거부가 아니라 고치는
///   까닭은 그룹·기타 비트는 사용자가 실수로 연 경우가 대부분이기
///   때문입니다. Windows는 폴더를 재분석 지점을 따라가지 않고 열어 핸들로 DACL을 설정합니다.
/// - 각 연산은 먼저 볼트 폴더를 다시 확인합니다(링크 아님, unix는 열 때와 같은 장치·아이노드).
///   `blobs/`·`snapshots/`는 쓸 때마다 링크·폴더 여부를 보고, 새로 만들면 사용자 전용입니다.
/// - 읽는 파일마다 `lstat`으로 링크·일반 파일을 보고, 연 핸들의 `fstat`이 같은 파일인지(unix
///   장치·아이노드) 봅니다. Windows는 재분석 지점을 따라가지 않고 열어 핸들의 속성을 봅니다.
/// - 쓰는 파일은 `create_new` 임시 파일이라 링크를 따라가지 않고, 이름 바꾸기는 대상 링크 자체를
///   바꿉니다.
/// - **TOCTOU 한계**: 폴더는 경로로 다루고 `openat` 같은 폴더 핸들 기준 호출을 쓰지 않습니다(`std`에
///   없음). 확인과 사용 사이에 볼트 폴더나 `blobs/`·`snapshots/`를 링크로 바꿀 수 있는 쪽(같은
///   사용자 권한의 프로그램, 부모 폴더 쓰기 권한)은 쓰기를 다른 곳으로 돌릴 수 있습니다. 이 확인은
///   그 틈을 연산 하나 길이로 좁히고, 바뀐 것을 다음 연산에서 드러냅니다. 같은 사용자 권한의
///   악성코드는 막지 못하는 위협입니다.
/// - **남는 한계**: macOS 확장 ACL(`chmod +a`)로 다른 사용자에게 준 권한은 권한 비트만 보는 이
///   검사로 지우지 않습니다(앱 쪽 진단으로 넘김). 읽기는 `O_NONBLOCK` 없이 열므로 `lstat` 확인 뒤 이름이
///   FIFO로 바뀌면 여는 데서 멈춥니다(같은 사용자 권한의 서비스 거부, 내용 노출 없음). Windows의
///   `MoveFileExW`는 `\\?\` 접두를 붙이지 않아 `MAX_PATH`를 넘는 경로에서 `Io` 오류입니다(파일은
///   깨지지 않음). Windows는 새 폴더를 만든 뒤 DACL을 설정하기까지 부모의 상속 ACL이 잠깐 있습니다.
///
/// # 스냅샷
///
/// [`VaultDir::save_snapshot`]이 `snapshots/<순번 20자리>-<key_id>.passvault`로 씁니다. 순번은 폴더의
/// 가장 큰 순번 + 1입니다(시계를 쓰지 않음). 스냅샷을 쓸 때와 볼트를 저장할 때마다 지금 키 세대가
/// 아닌 스냅샷을 지우고, 지금 키 세대는 최근 [`MAX_SNAPSHOTS`](crate::limits::MAX_SNAPSHOTS)개만
/// 남깁니다. 옛 키 세대 스냅샷은 옛 비밀번호로 열리므로 `.bak`과 같이 키 교체 때 지웁니다. 지우기
/// 전에 남아 있던 옛 키 세대 스냅샷을 앱이 읽으면 [`Unlocked::reopen`]이 `OldKeyFromFile`입니다
/// (자동 병합하지 않음).
///
/// # Security
///
/// - 디스크에 쓰는 것은 봉인한 바이트뿐입니다(볼트 파일, 블롭 파일, 서명된 `device.json`).
/// - 오류에는 [`std::io::ErrorKind`]와 고정 위치 이름만 담고 경로, 파일 내용, OS 오류 번호를 담지
///   않습니다.
/// - 거부한 파일은 지우거나 고치지 않습니다. 다른 이름으로 남기는 것은
///   [`VaultDir::set_aside_vault`]입니다.
/// - 한 볼트 폴더에는 앱 하나만 씁니다. 동시에 쓰는 다른 프로세스는 막지 않습니다(앱의 단일 실행).
/// - 폴더 경로는 비밀이 아니지만 사용자 이름이 들어 있을 수 있어 `Debug`를 두지 않고 오류에도 넣지
///   않습니다.
pub struct VaultDir {
    root: PathBuf,
    /// 열 때 확인한 볼트 폴더의 정체(`fs::file_id`). 연산마다 같은지 다시 봅니다.
    identity: (u64, u64),
}

impl VaultDir {
    /// 볼트 폴더를 엽니다. 없으면 사용자 전용으로 만듭니다(부모 폴더는 있어야 하며, 없으면
    /// `Io(NotFound)`).
    ///
    /// - 링크·정션(재분석 지점)이거나 폴더가 아니면 `UnsafePath`.
    /// - 권한을 사용자 전용으로 맞춥니다(unix `0o700`, Windows 소유자 전용 보호 DACL). 바꿀 수
    ///   없으면 `Io(PermissionDenied)`.
    /// - 볼트 폴더, `blobs/`, `snapshots/`에 남은 임시 파일(`*.tmp-<16 hex>`)을 지웁니다. 이 모듈이
    ///   만든 이름 형식만 지웁니다.
    ///
    /// # Security
    ///
    /// 이미 있는 `blobs/`·`snapshots/`가 링크이면 `UnsafePath`입니다. 확인과 사용 사이의 한계는
    /// [`VaultDir`] 문서 "링크·권한과 그 한계"에 있습니다.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let root = path.as_ref().to_path_buf();
        let meta = lstat_or_create_dir(&root)?;
        check_dir(&meta)?;
        restrict_dir(&root, &meta)?;
        let dir = Self {
            identity: file_id(&meta),
            root,
        };
        for name in [BLOBS, SNAPSHOTS] {
            if let Some(sub) = dir.existing_dir(name)? {
                // unix는 existing_dir이 권한을 고칩니다. Windows는 이미 있는 하위 폴더에도 볼트
                // 폴더와 같은 보호 DACL을 다시 둡니다(옮겨 온 폴더의 명시 ACE).
                #[cfg(windows)]
                windows::restrict_to_owner(&sub)?;
                remove_temp_files(&sub)?;
            }
        }
        remove_temp_files(&dir.root)?;
        Ok(dir)
    }

    /// 볼트 폴더 경로(앱이 넘긴 그대로). 다른 이름으로 남긴 파일의 위치를 알릴 때 씁니다.
    pub fn path(&self) -> &Path {
        &self.root
    }

    /// `vault.passvault`의 바이트. 없으면 `None`입니다.
    ///
    /// 64MiB를 넘으면 내용을 읽기 전에 `TooLarge`, 링크이거나 일반 파일이 아니면 `UnsafePath`입니다.
    /// 해석과 잠금 해제는 [`VaultFile::parse`]로 하고, 다음 저장에 넘길 [`VaultStamp::of`]를 들고
    /// 있습니다.
    ///
    /// 없고 [`VaultDir::read_backup`]이 있으면 앱은 사용자에게 알리고 `.bak`으로 잠금을 해제합니다.
    /// 그 뒤 [`VaultDir::save_vault`](기대 `None`)는 `vault.passvault`를 새로 만들고 `.bak`을 그대로
    /// 둡니다. 해석이나 인증에 실패하면(깨짐) 앱은 `.bak`을 열어 보고, 저장 전에
    /// [`VaultDir::set_aside_vault`]로 깨진 파일을 다른 이름으로 남깁니다.
    pub fn read_vault(&self) -> Result<Option<Vec<u8>>, CoreError> {
        self.read_root(VAULT, MAX_VAULT_FILE)
    }

    /// `vault.bak`(직전 볼트 파일)의 바이트. 없으면 `None`. 상한과 검사는
    /// [`VaultDir::read_vault`]와 같습니다.
    pub fn read_backup(&self) -> Result<Option<Vec<u8>>, CoreError> {
        self.read_root(BACKUP, MAX_VAULT_FILE)
    }

    /// 본문을 봉인해 `vault.passvault`에 저장하고, 바꾸기 전 파일을 `vault.bak`으로 남깁니다.
    /// 쓴 파일의 [`VaultStamp`]를 돌려주므로 앱은 다음 저장에 이 값을 넘깁니다. 순서와
    /// 꺼졌을 때의 상태는 [`VaultDir`] 문서 "저장 순서와 꺼졌을 때"에 있습니다.
    ///
    /// 디스크에 쓰기 전에 다음을 확인하고, 실패하면 아무 파일도 바꾸지 않습니다.
    ///
    /// - [`Unlocked::seal_file`]의 확인과 오류(본문 47MiB `LimitExceeded`, 본문 공용 필드, 헤더
    ///   검증, 파일 64MiB `LimitExceeded(VaultFile)`).
    /// - **최소 앱 버전**: `body`의 `min_app_version`이
    ///   `max(unlocked.body의 min_app_version, app)` 이상이어야 합니다. 아니면 `AppVersionLowered`
    ///   입니다. 올리는 것은 본문을 만드는 쪽(`crdt`의 `raise_min_app_version`)이고, 이 함수는
    ///   빠뜨렸을 때 쓰지 않게 막습니다.
    /// - **기대한 파일**: 디스크의 `vault.passvault`가 `expected`와 같아야 합니다
    ///   (`None`이면 파일이 없어야 함). 다르면 `VaultFileChanged`입니다.
    /// - 디스크 파일이 이 볼트(`vault_id`)의 같은 키 세대이고 헤더 MAC이 `unlocked.keys`로 검증되어야
    ///   합니다. 아니면(깨짐, 크기 초과, 다른 볼트, 다른 키 세대) `VaultFileChanged`입니다. 키 교체 뒤
    ///   처음 저장은 [`VaultDir::save_rotated_vault`]입니다. 링크면 `UnsafePath`입니다.
    /// - **버리는 옛 키**: `body`의 `legacy_keys`가 `unlocked.body`에 있던 옛 키를
    ///   버리는데 그 키로 봉인된 블롭이 `blobs/`에 있으면 `LegacyKeyInUse`입니다.
    ///
    /// 저장한 뒤 앱은 `unlocked.body`를 `body`로 바꿔 둡니다.
    ///
    /// # Security
    ///
    /// `.bak`에는 직전 비밀번호 wrap이 남습니다(같은 키 세대). 비밀번호 유출이 의심되면 키 교체로
    /// 지웁니다. 기대한 파일 확인과 이름 바꾸기 사이에 다른 프로세스가 바꾸는
    /// 경쟁은 막지 않습니다(한 볼트 폴더에는 앱 하나만 씀).
    pub fn save_vault(
        &self,
        unlocked: &Unlocked,
        body: &SecretBytes,
        app: AppVersion,
        expected: Option<VaultStamp>,
    ) -> Result<VaultStamp, CoreError> {
        let bytes = seal_for_save(unlocked, body, app)?;
        self.check_root()?;
        let current = self.read_current(unlocked, expected, Generation::Same)?;
        self.check_dropped_legacy(unlocked, body)?;
        if let Some(current) = current {
            write_atomic(&self.root, BACKUP, &current)?;
        }
        write_atomic(&self.root, VAULT, &bytes)?;
        self.prune_snapshots(unlocked)?;
        Ok(VaultStamp::of(&bytes))
    }

    /// 키 교체([`Unlocked::rotate`]) 뒤 처음 저장합니다.
    /// 쓴 파일의 [`VaultStamp`]를 돌려줍니다. 이어서 [`VaultDir::reseal_blobs`]로 블롭을 옮깁니다
    /// ([`VaultDir`] 문서 "키 교체와 블롭").
    ///
    /// 순서: [`VaultDir::save_vault`]와 같은 확인 → `vault.bak` 지우기(폴더 fsync) → 새
    /// `vault.passvault` 쓰기(`.bak`을 만들지 않음) → 지금 키 세대가 아닌 스냅샷 지우기.
    ///
    /// 디스크의 `vault.passvault`는 `expected`와 같고, 이 볼트이며, 키 세대가 지금 헤더의
    /// `prev_key_ids`에 있거나(교체 전 파일) 지금 키 세대(헤더 MAC 검증)여야 합니다. 아니면
    /// `VaultFileChanged`입니다. 옛 키 세대 파일은 헤더 MAC을 검증할 키가 없어 볼트 ID와 key_id만
    /// 봅니다.
    ///
    /// # Security
    ///
    /// `.bak`을 먼저 지우므로, 중간에 꺼지면 남는 것은 교체 전 `vault.passvault`(교체가 저장되지
    /// 않음) 또는 새 `vault.passvault`이고 옛 키 세대 `.bak`은 남지 않습니다. unix는 지운 뒤 폴더를
    /// fsync합니다. Windows는 지우기를 따로 디스크에 쓰지 않고, 뒤의 `MOVEFILE_WRITE_THROUGH` 이름
    /// 바꾸기가 NTFS의 메타데이터 기록 순서로 함께 남기는 데 기댑니다(저널이 없는 FAT·exFAT는 보장하지
    /// 않음, 볼트 폴더는 `%LOCALAPPDATA%`). 스냅샷을 지우기 전에 꺼지면 옛 키 세대 스냅샷이 남고, 다음
    /// 저장([`VaultDir::save_vault`])이나 스냅샷이 지웁니다.
    pub fn save_rotated_vault(
        &self,
        unlocked: &Unlocked,
        body: &SecretBytes,
        app: AppVersion,
        expected: Option<VaultStamp>,
    ) -> Result<VaultStamp, CoreError> {
        let bytes = seal_for_save(unlocked, body, app)?;
        self.check_root()?;
        self.read_current(unlocked, expected, Generation::SameOrPrevious)?;
        self.check_dropped_legacy(unlocked, body)?;
        remove_all(&self.root, [BACKUP.to_owned()])?;
        write_atomic(&self.root, VAULT, &bytes)?;
        self.prune_snapshots(unlocked)?;
        Ok(VaultStamp::of(&bytes))
    }

    /// 옛 키 세대 블롭을 하나씩 지금 키 세대로 다시 봉인해 바꿉니다(키 교체의 블롭).
    /// 다시 봉인한 개수와 건너뛴 블롭을 돌려줍니다([`ResealReport`]). 이미 지금 키 세대인 블롭은 세지
    /// 않습니다.
    ///
    /// 먼저 디스크의 `vault.passvault`가 `expected`이고 이 볼트의 **지금 키 세대**(헤더 MAC 검증)인지
    /// 봅니다. 아니면(교체가 아직 저장되지 않음) `VaultFileChanged`이고 블롭을 바꾸지 않습니다. 옛 키는
    /// `unlocked.body`의 `legacy_keys`에서 엽니다.
    ///
    /// 블롭 하나에만 걸린 오류는 그 블롭을 건너뛰고 끝까지 진행합니다. 건너뛴 블롭은 그 오류와 함께
    /// [`ResealReport::skipped`]에 들고 파일은 그대로입니다.
    ///
    /// - 머리를 해석할 수 없음(`Malformed`, `LimitExceeded`), 블롭 파일 상한 초과(`TooLarge`), 링크나
    ///   일반 파일이 아님(`UnsafePath`). 어떤 키로도 열리지 않는 파일입니다.
    /// - 머리의 키 세대가 `legacy_keys`에 없음(`UnknownKey`, 다른 볼트나 옛 실행에서 남은 블롭).
    /// - 옛 키로 열지 못함(`SealAuth`, 깨진 블롭이나 이름을 바꾼 파일).
    ///
    /// 볼트 폴더 전체에 걸리는 오류(`Io`, `OutOfMemory`, `Rng`, 볼트 확인과 `legacy_keys` 해석 오류)는
    /// 거기서 멈추고 `Err`입니다(앞서 바꾼 블롭은 그대로).
    ///
    /// 블롭마다 원자적으로 바꾸므로 중간에 꺼져도 남은 블롭은 옛 키 세대 그대로이고, 저장된 볼트의
    /// `legacy_keys`로 열립니다. 앱은 키 교체 저장 뒤와 잠금 해제 때마다 불러 이어서 합니다.
    ///
    /// # Security
    ///
    /// 블롭 평문은 열고 다시 봉인하는 동안 [`SecretBytes`]에만 있습니다. 평문 길이는 파일 길이에서
    /// 구하고(옮기기만 하므로), 내용은 옛 키의 AEAD가 확인합니다. 건너뛴 블롭의 오류에는 블롭 ID와
    /// 오류 종류만 들고 파일 내용은 들지 않습니다(블롭 ID는 비밀이 아님).
    pub fn reseal_blobs(
        &self,
        unlocked: &Unlocked,
        expected: VaultStamp,
    ) -> Result<ResealReport, CoreError> {
        self.check_root()?;
        self.read_current(unlocked, Some(expected), Generation::Same)?;
        let current = unlocked.keys.key_ref();
        let Some(scan) = self.blob_keys()? else {
            return Ok(ResealReport::default());
        };
        let mut report = ResealReport {
            resealed: 0,
            skipped: scan.unreadable,
        };
        let stale: Vec<(BlobId, KeyRef)> = scan
            .sealed
            .into_iter()
            .filter(|(_, key)| *key != current)
            .collect();
        if !stale.is_empty() {
            let legacy = unlocked.legacy_keys()?;
            // 옛 키 세대마다 한 번만 엽니다. 열지 못한 결과도 기억해 같은 키 세대 블롭을 같은 이유로
            // 건너뜁니다.
            let mut opened: Vec<(KeyRef, Result<VaultKeys, CoreError>)> = Vec::new();
            for (id, head_key) in stale {
                // 열지 못한 키 세대의 블롭은 파일 전체를 읽지 않고 같은 이유로 건너뜁니다.
                let result = match opened.iter().find(|(k, _)| *k == head_key) {
                    Some((_, Err(e))) => Err(*e),
                    _ => reseal_one(&scan.dir, &id, unlocked, &legacy, &mut opened),
                };
                match result {
                    Ok(true) => report.resealed += 1,
                    Ok(false) => {}
                    Err(reason) if is_blob_fault(reason) => {
                        report.skipped.push(SkippedBlob { id, reason });
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        report.skipped.sort_unstable_by_key(|s| s.id);
        Ok(report)
    }

    /// 저장할 `body`가 `unlocked.body`의 `legacy_keys`에서 버리는 옛 키로 봉인된 블롭의 ID입니다(ID 순).
    /// 비어 있지 않으면 저장 함수([`VaultDir::save_vault`], [`VaultDir::save_rotated_vault`])가
    /// `LegacyKeyInUse`로 쓰지 않습니다. 버리는 키가 없으면 블롭을 읽지 않고 빈 목록입니다.
    ///
    /// 블롭 머리 56바이트만 읽습니다. 머리를 해석할 수 없는 파일(깨짐, 크기 초과, 링크)은 어떤 키로도
    /// 열리지 않으므로 넣지 않습니다. 그런 파일은 [`VaultDir::reseal_blobs`]의
    /// [`ResealReport::skipped`]에 나옵니다.
    ///
    /// 앱은 이 블롭을 사용자에게 알리고, 다시 봉인하거나([`VaultDir::reseal_blobs`]) 참조가 없으면
    /// 지운 뒤([`VaultDir::remove_blob`]) 옛 키를 버립니다.
    pub fn blobs_with_dropped_keys(
        &self,
        unlocked: &Unlocked,
        body: &SecretBytes,
    ) -> Result<Vec<BlobId>, CoreError> {
        self.check_root()?;
        self.dropped_key_blobs(unlocked, body)
    }

    /// `vault.passvault`를 지우지 않고 `vault.rejected-<16 hex>.passvault`로 이름을 바꿔 남깁니다.
    /// 남긴 파일의 경로를 돌려주고, 없었으면 `None`입니다.
    ///
    /// 앱 밖에서 바뀐 파일이 인증에 실패하거나 옛 키 세대일 때, 또는 깨진 `vault.passvault` 대신
    /// `.bak`으로 잠금을 해제한 뒤 저장하기 전에 부릅니다. 남긴 파일은 앱이 사용자에게 알리고
    /// "항목을 골라서 가져오기"로 보냅니다. 이 모듈은 남긴 파일을 지우지 않습니다.
    pub fn set_aside_vault(&self) -> Result<Option<PathBuf>, CoreError> {
        self.check_root()?;
        let Some(meta) = lstat(&self.root.join(VAULT))? else {
            return Ok(None);
        };
        if meta.is_dir() {
            return Err(CoreError::UnsafePath);
        }
        let aside = self
            .root
            .join(format!("vault.rejected-{}.passvault", fs::random_suffix()?));
        // 무작위 이름이라 있는 파일과 겹치지 않는다고 봅니다.
        fs::rename(&self.root.join(VAULT), &aside)?;
        fs::sync_dir(&self.root)?;
        Ok(Some(aside))
    }

    /// 병합 전 스냅샷을 씁니다. `body`를 `unlocked`의 키 세대로 봉인해 `snapshots/`에
    /// 새 순번으로 쓰고, 지금 키 세대가 아닌 스냅샷을 지우며 지금 키 세대는 최근
    /// [`MAX_SNAPSHOTS`](crate::limits::MAX_SNAPSHOTS)개만 남깁니다.
    ///
    /// 오류는 [`Unlocked::seal_file`]과 같고, 파일 연산 오류가 더해집니다. 최소 앱 버전은 보지
    /// 않습니다(병합 전 상태를 그대로 남김).
    pub fn save_snapshot(
        &self,
        unlocked: &Unlocked,
        body: &SecretBytes,
    ) -> Result<SnapshotId, CoreError> {
        let bytes = unlocked.seal_file(body)?;
        let dir = self.ensure_dir(SNAPSHOTS)?;
        let mut all = snapshot::list(&dir)?;
        let id = SnapshotId::new(snapshot::next_seq(&all)?, unlocked.keys.key_ref().key_id);
        write_atomic(&dir, &id.file_name(), &bytes)?;
        all.push(id);
        snapshot::prune(&dir, &all, id.key_id())?;
        Ok(id)
    }

    /// 스냅샷 목록(순번 오름차순). 이름 형식이 맞는 일반 파일만 셉니다.
    pub fn snapshots(&self) -> Result<Vec<SnapshotId>, CoreError> {
        self.existing_dir(SNAPSHOTS)?
            .map_or(Ok(Vec::new()), |dir| snapshot::list(&dir))
    }

    /// 스냅샷을 모두 지우고 지운 수를 돌려줍니다. 이름 형식이
    /// 맞는 일반 파일만 지웁니다. 지운 것이 있으면 폴더를 한 번 fsync합니다.
    ///
    /// 볼트 파일과 `vault.bak`이 없는 폴더에 백업을 통째로 복원하기 전, 사용자가 이전 볼트의 스냅샷을 지우기로
    /// 확인했을 때만 부릅니다. 볼트가 있으면 `VaultFileChanged`이고 아무것도 지우지 않습니다(열린 볼트의 병합 전
    /// 스냅샷을 지우지 않게).
    ///
    /// # Security
    ///
    /// 되돌릴 수 없는 삭제입니다. 스냅샷은 봉인된 옛 볼트 사본이라 평문이 나가지는 않습니다.
    pub fn remove_snapshots(&self) -> Result<usize, CoreError> {
        if self.read_vault()?.is_some() || self.read_backup()?.is_some() {
            return Err(CoreError::VaultFileChanged);
        }
        let Some(dir) = self.existing_dir(SNAPSHOTS)? else {
            return Ok(0);
        };
        let all = snapshot::list(&dir)?;
        remove_all(&dir, all.iter().map(SnapshotId::file_name))
    }

    /// 스냅샷 파일의 바이트. 없으면 `None`. 상한과 검사는 [`VaultDir::read_vault`]와 같습니다.
    pub fn read_snapshot(&self, id: &SnapshotId) -> Result<Option<Vec<u8>>, CoreError> {
        self.existing_dir(SNAPSHOTS)?.map_or(Ok(None), |dir| {
            read_checked(&dir.join(id.file_name()), MAX_VAULT_FILE)
        })
    }

    /// 블롭 파일을 `blobs/<id>.enc`에 씁니다. 같은 이름이 있으면 바꿉니다.
    ///
    /// 키 교체에서 블롭을 새 키 세대로 바꾸는 것은 [`VaultDir::save_rotated_vault`]가 성공한 뒤
    /// [`VaultDir::reseal_blobs`]로 합니다. 볼트보다 먼저 바꿔 쓰면 장애 때 첨부를 잃습니다.
    ///
    /// 경로는 `blobs/` + `id`의 소문자 16진수 32자리 + `.enc`로만 만듭니다. `BlobFile`은 만들 때
    /// 크기 상한(20MiB + 72)을 지키지만 쓰기 전에 다시 보고, 넘으면 `LimitExceeded(BlobPlaintext)`
    /// 입니다.
    pub fn write_blob(&self, id: &BlobId, file: &BlobFile) -> Result<(), CoreError> {
        if file.as_bytes().len() > MAX_BLOB_FILE {
            return Err(CoreError::LimitExceeded(Limit::BlobPlaintext));
        }
        write_atomic(&self.ensure_dir(BLOBS)?, &blob_name(id), file.as_bytes())
    }

    /// `blobs/<id>.enc`를 읽어 [`BlobFile::parse`]로 검사합니다. 없으면 `None`입니다.
    ///
    /// 20MiB + 72바이트를 넘으면 내용을 읽기 전에 `TooLarge`, 링크이거나 일반 파일이 아니면
    /// `UnsafePath`입니다. 여는 것은 본문 참조의 `blob_id`로 [`crate::VaultKeys::open_blob`]이
    /// 합니다(파일 이름이 아니라 참조의 ID가 AAD).
    pub fn read_blob(&self, id: &BlobId) -> Result<Option<BlobFile>, CoreError> {
        let Some(dir) = self.existing_dir(BLOBS)? else {
            return Ok(None);
        };
        read_checked(&dir.join(blob_name(id)), MAX_BLOB_FILE)?
            .map(BlobFile::parse)
            .transpose()
    }

    /// `blobs/<id>.enc`를 지웁니다. 없었으면 `false`입니다.
    ///
    /// 참조하지 않는 블롭 정리는 지금 본문, `.bak`, 남은 스냅샷 어느 것도 참조하지 않는 블롭만
    /// 지웁니다. 그 블롭을 참조하는 `.bak`이나 스냅샷으로 되돌릴 때 첨부가 없어지기 때문입니다(정리
    /// 정책은 앱 저장 흐름).
    pub fn remove_blob(&self, id: &BlobId) -> Result<bool, CoreError> {
        self.existing_dir(BLOBS)?
            .map_or(Ok(false), |dir| Ok(remove_all(&dir, [blob_name(id)])? > 0))
    }

    /// `blobs/`에 있는 블롭 ID(정렬). 이름이 정확히 소문자 16진수 32자리 + `.enc`인 일반 파일만
    /// 셉니다. 참조하지 않는 블롭을 찾을 때 씁니다([`VaultDir::remove_blob`]의 조건).
    pub fn blob_ids(&self) -> Result<Vec<BlobId>, CoreError> {
        self.existing_dir(BLOBS)?
            .map_or(Ok(Vec::new()), |dir| list_files(&dir, parse_blob_name))
    }

    /// `device.json`을 읽어 [`SignedSettings::parse`]로 해석합니다. 없으면 `None`입니다.
    ///
    /// 64KiB를 넘으면 내용을 읽기 전에 `TooLarge`, 링크이거나 일반 파일이 아니면 `UnsafePath`입니다.
    /// 확인은 [`Unlocked::verify_settings`]로 합니다.
    pub fn read_device(&self) -> Result<Option<SignedSettings>, CoreError> {
        self.read_root(DEVICE, MAX_DEVICE_FILE)?
            .map(|b| SignedSettings::parse(&b))
            .transpose()
    }

    /// `device.json`을 씁니다. [`SignedSettings::to_json`]의 오류(64KiB 초과
    /// `LimitExceeded(DeviceFile)`)이면 쓰지 않습니다.
    ///
    /// # Security
    ///
    /// 본문 기록을 먼저 [`VaultDir::save_vault`]로 저장한 뒤 이
    /// 함수를 부릅니다.
    pub fn write_device(&self, s: &SignedSettings) -> Result<(), CoreError> {
        let bytes = s.to_json()?;
        self.check_root()?;
        write_atomic(&self.root, DEVICE, &bytes)
    }

    /// 볼트 폴더가 열 때와 같은 폴더이고 링크가 아닌지 다시 봅니다.
    fn check_root(&self) -> Result<(), CoreError> {
        let meta = lstat(&self.root)?.ok_or(CoreError::Io(std::io::ErrorKind::NotFound))?;
        check_dir(&meta)?;
        if file_id(&meta) != self.identity {
            return Err(CoreError::UnsafePath);
        }
        Ok(())
    }

    /// 볼트 폴더의 파일을 읽습니다.
    fn read_root(&self, name: &str, limit: usize) -> Result<Option<Vec<u8>>, CoreError> {
        self.check_root()?;
        read_checked(&self.root.join(name), limit)
    }

    /// 볼트 폴더를 다시 확인한 뒤 있는 하위 폴더의 경로. 없으면 `None`입니다. 링크이거나 폴더가
    /// 아니면 `UnsafePath`이고, unix에서 권한이 넓으면 사용자 전용으로 고칩니다.
    fn existing_dir(&self, name: &str) -> Result<Option<PathBuf>, CoreError> {
        self.check_root()?;
        let path = self.root.join(name);
        let Some(meta) = lstat(&path)? else {
            return Ok(None);
        };
        Self::checked_subdir(path, &meta).map(Some)
    }

    /// [`VaultDir::existing_dir`]와 같되, 없으면 사용자 전용으로 만듭니다.
    fn ensure_dir(&self, name: &str) -> Result<PathBuf, CoreError> {
        self.check_root()?;
        let path = self.root.join(name);
        let meta = lstat_or_create_dir(&path)?;
        Self::checked_subdir(path, &meta)
    }

    /// 하위 폴더가 링크가 아닌 폴더인지 보고, unix에서 권한이 넓으면 고칩니다. Windows는 만들 때와
    /// [`VaultDir::open`]에서 보호 DACL을 둡니다(연산마다 다시 두지 않음).
    fn checked_subdir(path: PathBuf, meta: &std::fs::Metadata) -> Result<PathBuf, CoreError> {
        check_dir(meta)?;
        #[cfg(unix)]
        restrict_dir(&path, meta)?;
        Ok(path)
    }

    /// 디스크의 `vault.passvault`를 읽어 `expected`와 같고 `unlocked`의 볼트인지 확인합니다. 없으면
    /// `None`입니다(`expected`도 `None`이어야 함).
    fn read_current(
        &self,
        unlocked: &Unlocked,
        expected: Option<VaultStamp>,
        accept: Generation,
    ) -> Result<Option<Vec<u8>>, CoreError> {
        let current =
            read_checked(&self.root.join(VAULT), MAX_VAULT_FILE).map_err(|e| match e {
                CoreError::TooLarge { .. } => CoreError::VaultFileChanged,
                e => e,
            })?;
        if current.as_deref().map(VaultStamp::of) != expected
            || current
                .as_deref()
                .is_some_and(|b| !is_ours(unlocked, b, accept))
        {
            return Err(CoreError::VaultFileChanged);
        }
        Ok(current)
    }

    /// `blobs/` 폴더와 그 안 블롭의 머리의 키 세대. 머리 56바이트만 읽습니다. 폴더가 없으면
    /// `None`입니다. 머리를 읽거나 해석할 수 없는 파일은 `unreadable`에 따로 둡니다.
    fn blob_keys(&self) -> Result<Option<BlobScan>, CoreError> {
        let Some(dir) = self.existing_dir(BLOBS)? else {
            return Ok(None);
        };
        let mut sealed = Vec::new();
        let mut unreadable = Vec::new();
        for id in list_files(&dir, parse_blob_name)? {
            let path = dir.join(blob_name(&id));
            let head = read_head(&path, MAX_BLOB_FILE, BLOB_HEADER_LEN)
                .and_then(|h| h.map(|h| BlobFile::head_key_ref(&h)).transpose());
            match head {
                Ok(Some(key)) => sealed.push((id, key)),
                Ok(None) => {}
                Err(reason) if is_blob_fault(reason) => {
                    unreadable.push(SkippedBlob { id, reason });
                }
                Err(e) => return Err(e),
            }
        }
        Ok(Some(BlobScan {
            dir,
            sealed,
            unreadable,
        }))
    }

    /// [`VaultDir::blobs_with_dropped_keys`]에서 볼트 폴더 확인을 뺀 것.
    fn dropped_key_blobs(
        &self,
        unlocked: &Unlocked,
        body: &SecretBytes,
    ) -> Result<Vec<BlobId>, CoreError> {
        let kept = body_legacy_keys(body)?;
        let dropped: Vec<KeyRef> = unlocked
            .legacy_keys()?
            .as_slice()
            .iter()
            .map(|k| k.key)
            .filter(|k| kept.get(*k).is_none())
            .collect();
        if dropped.is_empty() {
            return Ok(Vec::new());
        }
        let Some(scan) = self.blob_keys()? else {
            return Ok(Vec::new());
        };
        Ok(scan
            .sealed
            .into_iter()
            .filter_map(|(id, key)| dropped.contains(&key).then_some(id))
            .collect())
    }

    /// `body`가 `unlocked.body`에 있던 옛 키를 `legacy_keys`에서 버리면, 그 키로 봉인된 블롭이
    /// `blobs/`에 없는지 봅니다. 있으면 `LegacyKeyInUse`입니다.
    fn check_dropped_legacy(
        &self,
        unlocked: &Unlocked,
        body: &SecretBytes,
    ) -> Result<(), CoreError> {
        if self.dropped_key_blobs(unlocked, body)?.is_empty() {
            Ok(())
        } else {
            Err(CoreError::LegacyKeyInUse)
        }
    }

    /// 지금 키 세대가 아닌 스냅샷과 넘는 스냅샷을 지웁니다. 스냅샷 폴더가 없으면 하지 않습니다.
    fn prune_snapshots(&self, unlocked: &Unlocked) -> Result<(), CoreError> {
        let Some(dir) = self.existing_dir(SNAPSHOTS)? else {
            return Ok(());
        };
        snapshot::prune(&dir, &snapshot::list(&dir)?, unlocked.keys.key_ref().key_id)
    }
}

/// [`VaultDir::reseal_blobs`]의 결과.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResealReport {
    /// 이번에 지금 키 세대로 다시 봉인한 블롭 수.
    pub resealed: usize,
    /// 열지 못해 건너뛴 블롭과 그 이유(블롭 ID 순). 파일은 그대로입니다.
    pub skipped: Vec<SkippedBlob>,
}

/// [`VaultDir::reseal_blobs`]가 건너뛴 블롭 하나.
///
/// # Security
///
/// 블롭 ID와 오류 종류만 담습니다. 블롭 ID는 비밀이 아닙니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SkippedBlob {
    /// 블롭 ID(`blobs/<id>.enc`).
    pub id: BlobId,
    /// 건너뛴 이유: `Malformed`·`LimitExceeded`(머리를 해석할 수 없음), `TooLarge`, `UnsafePath`,
    /// `UnknownKey`(`legacy_keys`에 없는 키 세대), `SealAuth`(옛 키로 열지 못함).
    pub reason: CoreError,
}

/// `blobs/`를 훑은 결과.
struct BlobScan {
    dir: PathBuf,
    /// 머리를 해석한 블롭과 그 키 세대.
    sealed: Vec<(BlobId, KeyRef)>,
    /// 머리를 읽거나 해석할 수 없는 파일.
    unreadable: Vec<SkippedBlob>,
}

/// 블롭 파일 하나에만 걸린 오류인지. 그 블롭을 건너뛰고 계속합니다. 아니면(`Io`, `OutOfMemory`,
/// `Rng` 등) 볼트 폴더나 기기의 문제라 멈춥니다.
fn is_blob_fault(e: CoreError) -> bool {
    matches!(
        e,
        CoreError::Malformed(_)
            | CoreError::LimitExceeded(_)
            | CoreError::TooLarge { .. }
            | CoreError::UnsafePath
            | CoreError::UnknownKey
            | CoreError::SealAuth
            | CoreError::BlobSize
    )
}

/// 옛 키 세대 블롭 하나를 지금 키 세대로 다시 봉인합니다. 그 사이에 없어졌거나 이미 지금 키
/// 세대이면 `false`입니다.
fn reseal_one(
    dir: &Path,
    id: &BlobId,
    unlocked: &Unlocked,
    legacy: &LegacyKeys,
    opened: &mut Vec<(KeyRef, Result<VaultKeys, CoreError>)>,
) -> Result<bool, CoreError> {
    let name = blob_name(id);
    let Some(bytes) = read_checked(&dir.join(&name), MAX_BLOB_FILE)? else {
        return Ok(false);
    };
    let file = BlobFile::parse(bytes)?;
    let key = file.key_ref();
    if key == unlocked.keys.key_ref() {
        return Ok(false);
    }
    let i = opened
        .iter()
        .position(|(k, _)| *k == key)
        .unwrap_or_else(|| {
            opened.push((key, legacy.open(&unlocked.keys, key)));
            opened.len() - 1
        });
    let old = opened[i].1.as_ref().map_err(|e| *e)?;
    let plain = old.open_blob(id, file.plain_len(), &file)?;
    write_atomic(dir, &name, unlocked.keys.seal_blob(id, &plain)?.as_bytes())?;
    Ok(true)
}

/// 디스크 파일이 이 볼트인지 볼 때 받는 키 세대.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Generation {
    /// 지금 키 세대만(헤더 MAC 검증).
    Same,
    /// 지금 키 세대 또는 지금 헤더의 `prev_key_ids`에 있는 옛 키 세대(키 교체 뒤 첫 저장).
    SameOrPrevious,
}

/// 저장할 바이트: 봉인([`Unlocked::seal_file`])과 최소 앱 버전 확인.
fn seal_for_save(
    unlocked: &Unlocked,
    body: &SecretBytes,
    app: AppVersion,
) -> Result<Vec<u8>, CoreError> {
    let bytes = unlocked.seal_file(body)?;
    let floor = unlocked
        .body
        .expose(CoreFields::parse)?
        .min_app_version
        .max(app);
    if body.expose(CoreFields::parse)?.min_app_version < floor {
        return Err(CoreError::AppVersionLowered { required: floor });
    }
    Ok(bytes)
}

/// `bytes`가 `unlocked` 볼트의 파일인지(`accept`의 키 세대).
fn is_ours(unlocked: &Unlocked, bytes: &[u8], accept: Generation) -> bool {
    let Ok(file) = VaultFile::parse_stored(bytes) else {
        return false;
    };
    if file.vault_id != *unlocked.keys.vault_id() {
        return false;
    }
    let theirs = file.header.key_ref();
    if theirs == unlocked.keys.key_ref() {
        return unlocked.keys.verify_header(&file.header).is_ok();
    }
    accept == Generation::SameOrPrevious
        && theirs.epoch < unlocked.keys.key_ref().epoch
        && unlocked.header.prev_key_ids.contains(&theirs.key_id)
}

/// 블롭 파일 이름: 소문자 16진수 32자리 + `.enc`.
fn blob_name(id: &BlobId) -> String {
    format!("{}{BLOB_EXT}", id.to_hex())
}

/// 블롭 파일 이름을 엄격하게 읽습니다. `BlobId::from_hex`는 `^[0-9a-f]{32}$`만 받습니다.
fn parse_blob_name(name: &str) -> Option<BlobId> {
    BlobId::from_hex(name.strip_suffix(BLOB_EXT)?).ok()
}
