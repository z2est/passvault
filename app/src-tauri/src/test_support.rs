//! 테스트 전용: 임시 폴더에 낮은 Argon2 설정(`INSECURE_TEST_COST`)으로 볼트를 만들고 엽니다. 실제 볼트
//! 폴더를 건드리지 않습니다. 키체인은 테스트 전용 서비스 이름이고, 서명하지 않은 테스트 바이너리라 쓰기는 실패해도
//! 됩니다.

use passvault_core::{KdfParams, MasterPassword, SecretString, VaultDir};

use crate::keychain::KdfStore;
use crate::setup::Pending;
use crate::state::Slot;
use crate::unlock::{OpenVault, unlock_with_password};

/// 테스트 볼트의 마스터 비밀번호.
pub(crate) const MASTER: &str = "correct-horse-battery-0001";

const STORE: KdfStore = KdfStore::with_service("com.passvault.passvault.test.vault");

pub(crate) fn secret(text: &str) -> SecretString {
    SecretString::copy_from(&mut text.to_owned())
}

/// 임시 폴더에 볼트를 만듭니다. 폴더는 돌려준 `TempDir`가 버려질 때 지워집니다.
pub(crate) fn created() -> (tempfile::TempDir, VaultDir) {
    let (tmp, dir, _) = created_with_words();
    (tmp, dir)
}

/// [`created`]와 같고 복구 키 24단어(공백으로 이음)도 돌려줍니다.
pub(crate) fn created_with_words() -> (tempfile::TempDir, VaultDir, String) {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, words) = created_at(&tmp.path().join("PassVault"));
    (tmp, dir, words)
}

/// `root`(없으면 만듦)에 볼트를 만들고 복구 키 24단어를 돌려줍니다. 지우는 것은 부른 쪽입니다.
pub(crate) fn created_at(root: &std::path::Path) -> (VaultDir, String) {
    let dir = VaultDir::open(root).unwrap();
    let mut pending = Pending::create(
        secret(MASTER),
        secret(MASTER),
        KdfParams::INSECURE_TEST_COST,
    )
    .unwrap();
    let words = pending.confirm_all_for_tests();
    pending.finish(&dir).unwrap();
    (dir, words)
}

/// 디스크의 볼트를 `password`로 엽니다. 열리지 않으면 그 오류입니다.
pub(crate) fn try_unlock(
    dir: &VaultDir,
    password: &str,
) -> Result<OpenVault, crate::commands::CommandError> {
    let master = MasterPassword::new(secret(password)).unwrap();
    match unlock_with_password(dir, STORE, master, None)? {
        (Slot::Open(open), _) => Ok(*open),
        _ => unreachable!("열리거나 오류여야 합니다"),
    }
}

/// 디스크의 볼트를 복구 키 `words`로 열 수 있는지(KDF 없음).
pub(crate) fn recovery_opens(dir: &VaultDir, words: &str) -> bool {
    crate::unlock::check_recovery(dir, secret(words)).is_ok()
}

/// 디스크의 볼트를 마스터 비밀번호로 엽니다(다시 열기).
pub(crate) fn unlock(dir: &VaultDir) -> OpenVault {
    let master = MasterPassword::new(secret(MASTER)).unwrap();
    let Ok((Slot::Open(open), _)) = unlock_with_password(dir, STORE, master, None) else {
        unreachable!("열려야 합니다")
    };
    *open
}
