//! 키 교체와, 잠금 해제한 뒤 받은 헤더·다시 읽은 파일을 받아들이는 흐름.

use std::cmp::Ordering;
use std::iter;

use passvault_types::{AppVersion, KeyId, KeyRef};

use super::{Unlocked, VaultFile, format, new_generation_header};
use crate::header::{HeaderChange, KeyHeader};
use crate::kdf::{KdfCost, KdfParams};
use crate::keys::VaultKeys;
use crate::limits::{Limit, MAX_LEGACY_KEYS, MAX_PREV_KEY_IDS};
use crate::rekey::Rekeyer;
use crate::{CoreError, MasterPassword, RecoveryPhrase};

impl Unlocked {
    /// 볼트 키 교체. 분실 대응, 복구 키 재발급, 유출 의심 비밀번호 변경이 모두 이
    /// 함수입니다. `pw`는 새 비밀번호이거나 다시 입력받은 현재 비밀번호입니다.
    ///
    /// `epoch` + 1, 새 `key_id`와 볼트 키, 새 복구 키와 복구 salt, 새 KDF salt, `generation` + 1,
    /// `prev_key_ids` = `[옛 key_id] ‖ 옛 prev_key_ids`의 앞 16개로 헤더를 만들고 `keys`와 `header`를
    /// 새 키 세대로 바꿉니다. 돌려준 [`Rekeyer`]로 앱이 이어서 합니다.
    /// 1. `crdt`의 `rekey`로 모든 비밀 칸을 다시 봉인하고 모든 도트 해시를 다시 계산합니다.
    /// 2. `rekey`가 꺼낸 옛 키들을 [`Rekeyer::reseal_legacy`]로, 물러난 키를
    ///    [`Rekeyer::retired_key`]로 봉인해 교체한 순간의 `clock`과 함께 `legacy_keys`에 넣습니다.
    /// 3. [`crate::VaultDir::save_rotated_vault`]로 저장합니다. 옛 키 세대의 `.bak`·스냅샷을 지웁니다.
    /// 4. 저장이 성공한 뒤 [`crate::VaultDir::reseal_blobs`]로 블롭을 같은 `blob_id`로 새 키 세대에
    ///    다시 봉인합니다. 블롭을 볼트보다 먼저 바꿔 쓰면, 저장 전에 꺼지거나 저장이 거부될 때
    ///    옛 볼트가 새 키 세대 블롭을 열지 못해 첨부를 잃습니다. 중간에 멈추면 잠금 해제 때마다 다시
    ///    불러 이어서 합니다. 열지 못한 블롭은 건너뛰고 [`crate::ResealReport`]로 알려 줍니다.
    /// 5. 모든 블롭이 새 키 세대가 되기 전에는 그 옛 키를 `legacy_keys`에서 버리지 않습니다(유예 종료
    ///    조건). 버리는 본문을 저장하면 `LegacyKeyInUse`이고, 막는 블롭은
    ///    [`crate::VaultDir::blobs_with_dropped_keys`]로 찾습니다.
    ///
    /// 먼저 `header`가 `keys`로 검증되는지 봅니다(`UnknownKey`·`HeaderAuth`). 비용이 허용 범위 밖이면
    /// Argon2 전에 `KdfOutOfRange`, `pw`에 미할당 글자가 있으면
    /// `Malformed("master_password.unassigned")`, 본문 `body`의 `legacy_keys`가 이미 4개면 넣을 자리가
    /// 없으므로 `LimitExceeded(LegacyKeys)`입니다. 실패하면 키와 헤더를 바꾸지 않습니다.
    ///
    /// # Security
    ///
    /// 돌려준 복구 키는 화면에 한 번 보이고 버립니다. 옛 복구 키와 옛 비밀번호는 새 키 세대를 열지
    /// 못합니다. 이미 내보낸 백업과 동기화 전 다른 기기 사본은 옛 키 세대 내용을 계속 엽니다.
    pub fn rotate(
        &mut self,
        pw: &MasterPassword,
        cost: KdfCost,
    ) -> Result<(Rekeyer, RecoveryPhrase), CoreError> {
        self.keys.verify_header(&self.header)?;
        let kdf = KdfParams::fresh(cost)?;
        pw.check_stable()?;
        if self.legacy_keys()?.as_slice().len() >= MAX_LEGACY_KEYS {
            return Err(CoreError::LimitExceeded(Limit::LegacyKeys));
        }
        let old = &self.header;
        let generation = old.generation.next()?;
        let key_ref = KeyRef {
            epoch: old.epoch.next()?,
            key_id: KeyId::random()?,
        };
        let prev_key_ids = iter::once(old.key_id)
            .chain(old.prev_key_ids.iter().copied())
            .take(MAX_PREV_KEY_IDS)
            .collect();
        let keys = VaultKeys::generate(*self.keys.vault_id(), key_ref)?;
        let (header, rk) = new_generation_header(&keys, generation, prev_key_ids, pw, kdf)?;
        let rekeyer = Rekeyer::new(&self.keys, &keys)?;
        self.keys = keys;
        self.header = header;
        Ok((rekeyer, rk))
    }

    /// 이미 잠금 해제된 상태에서 다시 읽은 볼트 파일(앱 밖 변경, 파일 전송, 백업 복원)을 엽니다.
    /// KDF를 돌리지 않습니다.
    ///
    /// - 다른 볼트면 `VaultMismatch`, 읽지 않는 포맷 버전이면 `UnsupportedFormat`.
    /// - 파일의 키 세대가 지금보다 옛것(`epoch`가 작음)이면 `OldKeyFromFile`입니다. 자동으로 병합하지
    ///   않고, 앱은 원래 파일을 다른 이름으로 남겨 "항목을 골라서 가져오기"로 보냅니다.
    /// - 그 밖의 다른 키 세대(다른 기기의 키 교체)는 `UnknownKey`입니다. 새 키를 받는 절차는 4단계
    ///   입니다.
    /// - 같은 키 세대면 헤더를 MAC으로 검증하고(`HeaderAuth`), 같은 키 세대 불변식을 확인한 뒤
    ///   (`HeaderInvariant`) 본문을 엽니다(`BodyAuth`, 본문 확인, `AppTooOld`).
    ///
    /// - 키 사본을 둘 보호 메모리를 잡지 못하면 `OutOfMemory`입니다.
    ///
    /// 결과는 파일의 헤더와 본문을 담은 새 잠금 해제 상태입니다(키는 같은 키 세대의 사본). 앱은 두
    /// 본문을 `crdt`로 병합하고, 헤더는 [`Unlocked::accept_header`]로 고릅니다. 이 값은 바꾸지
    /// 않습니다.
    pub fn reopen(&self, file: &VaultFile, app: AppVersion) -> Result<Unlocked, CoreError> {
        if file.vault_id != *self.keys.vault_id() {
            return Err(CoreError::VaultMismatch);
        }
        format::check_supported(file.format_version)?;
        let theirs = file.header.key_ref();
        if theirs != self.keys.key_ref() {
            return Err(if theirs.epoch < self.keys.key_ref().epoch {
                CoreError::OldKeyFromFile
            } else {
                CoreError::UnknownKey
            });
        }
        self.check_received_header(&file.header)?;
        file.open(self.keys.duplicate()?, app)
    }

    /// 같은 키 세대의 헤더를 받습니다(동기화, 다시 읽은 파일).
    ///
    /// 헤더를 MAC으로 검증하고(`UnknownKey`, `HeaderAuth`, 구조 오류) 같은 키 세대 불변식을
    /// 확인합니다(`HeaderInvariant`). 받은 헤더가 순서(`epoch`, `generation`, 다이제스트)에서
    /// 이기면 `header`를 바꾸고 이 기기에서 사라진 것([`KeyHeader::change_for_loser`])을 돌려주고,
    /// 지거나 같으면 그대로 두고 `HeaderChange::None`입니다.
    ///
    /// 본문 AAD는 같은 파일에 쓰는 헤더의 다이제스트이므로, 다음 [`Unlocked::seal_file`]은 고른
    /// 헤더로 본문을 봉인합니다.
    pub fn accept_header(&mut self, received: &KeyHeader) -> Result<HeaderChange, CoreError> {
        self.check_received_header(received)?;
        let vault_id = *self.keys.vault_id();
        if KeyHeader::order(&self.header, received, &vault_id) != Ordering::Less {
            return Ok(HeaderChange::None);
        }
        let change = KeyHeader::change_for_loser(&self.header, received);
        self.header = received.clone();
        Ok(change)
    }

    /// 받은 헤더를 믿기 전의 두 검사: MAC(`VaultKeys::verify_header`) 뒤 같은 키 세대 불변식
    /// (`KeyHeader::check_same_generation`). 헤더를 받아들이는 흐름은 모두 이 함수를 거칩니다.
    fn check_received_header(&self, received: &KeyHeader) -> Result<(), CoreError> {
        self.keys.verify_header(received)?;
        KeyHeader::check_same_generation(&self.header, received)
    }
}
