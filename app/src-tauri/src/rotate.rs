//! 볼트 키 교체: 복구 키 재발급과 "유출이 의심됩니다"를 켠 비밀번호 변경.
//!
//! 순서
//! 1. [`begin`]: 지금 비밀번호를 다시 확인하고(`Unlocked::verify_password`), 열린 볼트의 사본에서 `Unlocked::rotate`로
//!    새 키 세대와 새 복구 키를 만듭니다. 디스크에는 아직 아무것도 쓰지 않습니다(세 단어를
//!    확인한 뒤에야 씀). 열린 볼트는 그대로 옛 키 세대입니다.
//! 2. 24단어를 한 번 보여 주고 세 단어를 확인합니다(`setup::WordQuiz`).
//! 3. [`finish`]: 그때의 열린 본문을 crdt `rekey`로 새 키 세대로 바꾸고, 유예 중인 옛 키를 새 키로 다시 봉인해 넣고
//!    물러난 키를 `record_rotation`으로 기록한 뒤 `save_rotated_vault`로 저장합니다(`save::save_rotation`).
//! 4. 저장이 성공한 뒤 `reseal_blobs`로 첨부를 새 키 세대로 옮깁니다. 중간에 멈추면 잠금 해제 때마다 이어서 합니다
//!    ([`reseal`]). 볼트는 이미 새 키 세대이고 옛 블롭은 본문의 `legacy_keys`로 열립니다.
//!
//! 그만두면(`rotate_cancel`, 잠금) 새 키와 복구 키를 버리고 이전 복구 키가 그대로 유효합니다.
//!
//! # Security
//!
//! - 새 키 세대의 키, 변환기(`Rekeyer`, 두 키 세대의 키), 새 복구 키는 [`PendingRotation`]에만 있고 잠그면
//!   지워집니다(`EditSlot`). 단어는 한 번만 내줍니다.
//! - 옛 키 세대는 모든 블롭이 새 키 세대가 되고 정리 기준선이 `rotation_clock`을 덮을 때까지 본문의 `legacy_keys`에
//!   남습니다. 버리기 전 확인은 [`drop_ready`]입니다(블롭 머리만 믿지 않고 지금 키로 엶).
//!   혼자 쓰는 볼트는 확인이 참인 저장이 crdt `retire_legacy_solo`로 옛 키를 버립니다(`save::save`).

use std::collections::BTreeSet;

use passvault_core::{
    BlobId, CoreError, InstallId, KdfCost, KeyHeader, KeyRef, LegacyKey, MasterPassword, Rekeyer,
    SecretString, Unlocked, VaultDir, VaultStamp,
};
use passvault_crdt::VaultBody;
use serde::Serialize;

use crate::commands::CommandError;
use crate::edit;
use crate::save;
use crate::setup::{self, WordQuiz};
use crate::state::EditSlot;
use crate::unlock::OpenVault;

/// 옛 키 세대 블롭을 옮긴 상태(키 교체 뒤). 열린 볼트에 둡니다.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct BlobState {
    /// 옮기지 못하고 건너뛴 블롭(`ResealReport::skipped`). 그 블롭을 참조하는 첨부는 열리지 않습니다.
    pub(crate) unreadable: BTreeSet<BlobId>,
    /// 건너뛴 블롭 가운데 옛 키 버리기를 막는 것: 머리를 해석할 수 있고 그 키 세대가 본문의 옛 키인 블롭(옛 키로 열지
    /// 못함, `SealAuth`). core `blobs_with_dropped_keys`가 넣는 것과 같습니다. 머리를 해석할 수 없는 파일과
    /// 모르는 키 세대 블롭은 넣지 않습니다.
    pub(crate) blocking: BTreeSet<BlobId>,
    /// 옮기기가 멈춰(디스크 오류 등) 아직 옛 키 세대 블롭이 남았을 수 있습니다. 다음 잠금 해제가 이어서 합니다.
    pub(crate) left: bool,
}

/// 확인을 기다리는 키 교체. `Debug`가 없습니다. 버리면 새 키 세대의 키와 복구 키가 지워집니다.
pub(crate) struct PendingRotation {
    /// 새 키 세대의 잠금 해제 상태(새 키, 새 헤더). `body`는 시작할 때의 본문 JSON입니다.
    next: Unlocked,
    /// 옛 키 세대에서 새 키 세대로 옮기는 변환기.
    rekeyer: Rekeyer,
    /// 물러나는 키 세대.
    old: KeyRef,
    /// 시작할 때 열린 볼트의 헤더. 끝낼 때 헤더가 바뀌었으면(그 사이의 비밀번호 변경, 병합으로 받은 다른 기기의 헤더)
    /// 새 헤더의 비밀번호 wrap이 그 변경을 되돌리므로 교체를 버립니다.
    from: KeyHeader,
    /// 새 복구 키의 24단어와 세 단어 확인.
    quiz: WordQuiz,
}

impl PendingRotation {
    /// 24단어를 확인하는 절차입니다(`rotate_recovery_words`, `rotate_check_word`).
    pub(crate) fn quiz(&mut self) -> &mut WordQuiz {
        &mut self.quiz
    }
}

/// `rotate_finish`의 결과.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RotateResult {
    /// 첨부 옮기기가 멈춰 다음 잠금 해제 때 이어서 합니다.
    pub(crate) blobs_left: bool,
    /// 열지 못해 옮기지 못한 첨부 수.
    pub(crate) blobs_unreadable: usize,
}

/// 옛 키가 4개 남아 키 교체를 할 수 없는 까닭. 화면은 설정을 열 때 이
/// 값을 받아 미리 막고 안내를 고릅니다(`settings_get`). core `rotate`도 Argon2 전에 같은 판단으로 거부합니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Blocked {
    /// 여러 기기 볼트: 모든 기기를 동기화하면 옛 키가 정리됩니다.
    Sync,
    /// 혼자 쓰는 볼트: 옛 키는 첨부를 모두 옮기면 버리므로, 막혔다면 옮기지 못한 첨부가 있습니다.
    Attachments,
}

/// 옛 키 4개로 키 교체가 막혔으면 그 까닭입니다.
pub(crate) fn blocked(open: &OpenVault) -> Option<Blocked> {
    (open.body.legacy_keys().len() >= passvault_crdt::MAX_LEGACY_KEYS).then(|| {
        if solo(&open.body, open.install.known_id()) {
            Blocked::Attachments
        } else {
            Blocked::Sync
        }
    })
}

/// 본문에 남은 설치 흔적(`acks`, `clock`, `device_settings`)이 모두 이 설치 `me`인지(혼자 쓰는 볼트). crdt
/// `collect_solo`·`retire_legacy_solo`의 판정과 같고, crdt에 공개 판정 함수가 없어 앱에서는 이 함수 한 곳에 둡니다(테스트
/// `solo_matches_crdt_collect_solo`). 이 설치를 아직 모르면(`device.json`이 없거나 믿을 수 없어 첫
/// 저장이 새 설치 ID를 만듦) 흔적이 하나도 없을 때만 혼자입니다.
fn solo(body: &VaultBody, me: Option<InstallId>) -> bool {
    let mut installs = body
        .acks()
        .keys()
        .copied()
        .chain(body.clock().iter().map(|(install, _)| *install))
        .chain(body.device_settings().keys().copied());
    match me {
        Some(me) => installs.all(|install| install == me),
        None => installs.next().is_none(),
    }
}

/// 지금 비밀번호를 받아 다시 확인합니다(재인증). 1024바이트를 넘으면 `password_too_long`, 틀리면
/// `unlock_failed`입니다. Argon2를 돌립니다. 확인한 비밀번호를 돌려줍니다(복구 키 재발급이 새 wrap에 씀).
pub(crate) fn verify(
    open: &OpenVault,
    current: SecretString,
) -> Result<MasterPassword, CommandError> {
    let current = crate::unlock::master_password(current)?;
    open.unlocked
        .verify_password(&current)
        .map_err(|error| match error {
            CoreError::UnlockFailed => CommandError::UnlockFailed,
            _ => CommandError::UnlockError,
        })?;
    Ok(current)
}

/// 키 교체를 시작합니다. `new`가 없으면 복구 키 재발급이고 지금 비밀번호로 새 비밀번호 wrap을 만듭니다(새 KDF salt).
/// 있으면 "유출이 의심됩니다"를 켠 비밀번호 변경이고 새 비밀번호(두 칸)입니다. Argon2를 두 번 돌립니다(확인, 새 wrap).
///
/// 순서: 옛 키 4개(`rotate_blocked`, Argon2 전) → 새 비밀번호 규칙(`password_*`) → 지금 비밀번호(`unlock_failed`) →
/// 사본에서 `rotate`(미할당 글자 `password_unassigned`). 디스크에는 쓰지 않습니다.
///
/// # Errors
///
/// 위 오류, 사본을 만들거나 키를 만들지 못하면 `unlock_error`입니다.
pub(crate) fn begin(
    open: &OpenVault,
    current: SecretString,
    new: Option<(SecretString, SecretString)>,
    cost: KdfCost,
) -> Result<PendingRotation, CommandError> {
    if blocked(open).is_some() {
        return Err(CommandError::RotateBlocked);
    }
    let new = new
        .map(|(password, confirm)| setup::new_password(password, confirm))
        .transpose()?;
    let current = verify(open, current)?;
    let password = new.unwrap_or(current);
    let mut next = duplicate(&open.unlocked)?;
    let (rekeyer, phrase) = next.rotate(&password, cost).map_err(|error| match error {
        CoreError::LimitExceeded(passvault_core::limits::Limit::LegacyKeys) => {
            CommandError::RotateBlocked
        }
        other => setup::password_error(other),
    })?;
    Ok(PendingRotation {
        next,
        rekeyer,
        old: open.unlocked.keys.key_ref(),
        from: open.unlocked.header.clone(),
        quiz: WordQuiz::new(phrase, CommandError::RotateState, CommandError::UnlockError)?,
    })
}

/// 열린 볼트의 잠금 해제 상태를 하나 더 만듭니다(같은 키 세대의 키 사본, 같은 헤더와 본문). 공개 API로는 본문을
/// 봉인한 파일을 다시 여는 것(`reopen`, KDF 없음)이 유일한 길입니다.
fn duplicate(unlocked: &Unlocked) -> Result<Unlocked, CommandError> {
    let bytes = unlocked
        .seal_file(&unlocked.body)
        .map_err(|_| CommandError::UnlockError)?;
    save::reopen(unlocked, &bytes).ok_or(CommandError::UnlockError)
}

/// 세 단어를 확인했으면 키 교체를 저장하고 첨부를 옮깁니다. 저장이 실패하면 확인을 기다리는 교체를 그대로 두어 다시
/// 시도할 수 있고(다음 시도는 디스크를 먼저 따라잡음), 열린 볼트는 옛 키 세대 그대로입니다.
///
/// 설치 ID는 처음 쓸 때처럼 정하고(`record_rotation`의 도트), 본문은 그때의 열린 본문을 바꿉니다. 그래서 확인하는
/// 사이의 쓰기도 잃지 않습니다.
///
/// # Errors
///
/// 확인을 기다리는 교체가 없거나 단어를 다 확인하지 않았으면 `rotate_state`, 그 밖은 `save::save_rotation`과
/// 본문을 바꾸지 못했을 때의 `vault_unreadable`·`limit_exceeded`·`save_failed`입니다.
pub(crate) fn finish(
    dir: &VaultDir,
    open: &mut OpenVault,
    slot: &mut EditSlot,
) -> Result<RotateResult, CommandError> {
    if !slot
        .rotation
        .as_ref()
        .is_some_and(|pending| pending.quiz.confirmed())
    {
        return Err(CommandError::RotateState);
    }
    // 지난 시도가 이름 바꾸기 뒤 오류로 끝나 쓰였는지 모르면, 디스크가 이미 이 교체의 새 키 세대 파일인지 먼저 봅니다.
    // 그렇다면 교체는 끝났고 다시 쓰지 않습니다. 따라잡기(`ready`)는 그 파일을 병합하지 못합니다.
    let written = match (slot.unsure, slot.rotation.as_mut()) {
        (true, Some(pending)) => save::rotation_written(dir, open, &mut pending.next)?,
        _ => None,
    };
    let stamp = if let Some(stamp) = written {
        slot.unsure = false;
        stamp
    } else {
        let install = crate::commands::edit::ready(dir, open, slot)?;
        // 위에서 확인했고 `ready`는 교체를 건드리지 않습니다.
        let Some(pending) = slot.rotation.as_mut() else {
            return Err(CommandError::RotateState);
        };
        if open.unlocked.header != pending.from {
            slot.rotation = None;
            return Err(CommandError::RotateState);
        }
        let mut body = open.body.clone();
        rekey_body(&mut body, &mut pending.rekeyer, pending.old, install)?;
        save::save_rotation(dir, open, &mut pending.next, body)
            .inspect_err(|_| slot.unsure = true)?
    };
    // 저장했으므로 교체를 버립니다. `next`에는 옛 키 세대가 옮겨져 있고 여기서 지워집니다.
    slot.rotation = None;
    open.blobs = reseal(dir, &open.unlocked, &open.body, Some(stamp));
    save::cleanup(dir, open);
    // 혼자 쓰는 볼트는 첨부를 모두 옮겼으면 곧바로 한 번 더 저장해 옛 키를 버립니다(교체를 담은 저장의 다음
    // 저장). 교체를 거듭해도 옛 키가 쌓여 막히지 않습니다. 실패해도 교체는 끝났고 다음 저장이 다시 합니다.
    if drop_ready(dir, open) {
        let _ = crate::commands::edit::write(dir, open, slot, |_, _| Ok(()));
    }
    Ok(RotateResult {
        blobs_left: open.blobs.left,
        blobs_unreadable: open.blobs.unreadable.len(),
    })
}

/// 본문을 새 키 세대로 바꿉니다: 비밀 칸을 다시 봉인하고 도트 해시를 다시 계산한 뒤,
/// 아직 유예 중인 옛 키를 새 키로 다시 봉인해 넣고, 물러난 키 `old`를 `install`의 도트로 기록합니다.
fn rekey_body(
    body: &mut VaultBody,
    rekeyer: &mut Rekeyer,
    old: KeyRef,
    install: InstallId,
) -> Result<(), CommandError> {
    let carried = body
        .rekey(rekeyer)
        .map_err(|_| CommandError::VaultUnreadable)?;
    for (key_id, mut item) in carried {
        let sealed = LegacyKey::from_sealed(
            KeyRef {
                epoch: item.epoch,
                key_id,
            },
            &item.sealed,
        )
        .and_then(|key| rekeyer.reseal_legacy(&key))
        .and_then(|key| key.to_sealed())
        .map_err(|_| CommandError::VaultUnreadable)?;
        item.sealed = sealed;
        body.insert_legacy_key(key_id, item)
            .map_err(save::crdt_error)?;
    }
    let retired = rekeyer
        .retired_key()
        .and_then(|key| key.to_sealed())
        .map_err(|_| CommandError::SaveFailed)?;
    body.record_rotation(old.key_id, old.epoch, retired, install)
        .map_err(save::crdt_error)
}

/// 본문에 옛 키가 남아 있으면(키 교체 유예 중) 옛 키 세대 블롭을 지금 키 세대로 옮깁니다(core
/// `reseal_blobs`). 키 교체를 저장한 뒤와 잠금 해제 때마다 부릅니다. `expected`는 디스크의 지금 볼트 파일이고, 없으면
/// (`vault.bak`으로 엶) 옮기지 않고 다음으로 미룹니다. 옮기지 못한 블롭과 멈춘 것을 돌려줍니다.
pub(crate) fn reseal(
    dir: &VaultDir,
    unlocked: &Unlocked,
    body: &VaultBody,
    expected: Option<VaultStamp>,
) -> BlobState {
    if body.legacy_keys().is_empty() {
        return BlobState::default();
    }
    let Some(expected) = expected else {
        return BlobState {
            left: true,
            ..BlobState::default()
        };
    };
    match dir.reseal_blobs(unlocked, expected) {
        Ok(report) => BlobState {
            unreadable: report.skipped.iter().map(|skipped| skipped.id).collect(),
            blocking: report
                .skipped
                .iter()
                .filter(|skipped| blocks_retire(skipped.reason))
                .map(|skipped| skipped.id)
                .collect(),
            left: false,
        },
        Err(_) => BlobState {
            left: true,
            ..BlobState::default()
        },
    }
}

/// 건너뛴 까닭이 옛 키 버리기를 막는지([`BlobState::blocking`]). 머리를 해석할 수 없거나(깨짐, 크기 초과, 링크) 머리의
/// 키 세대가 본문의 옛 키가 아니면(`UnknownKey`) 버릴 옛 키로 봉인된 블롭이 아닙니다.
fn blocks_retire(reason: CoreError) -> bool {
    !matches!(
        reason,
        CoreError::Malformed(_)
            | CoreError::LimitExceeded(_)
            | CoreError::TooLarge { .. }
            | CoreError::UnsafePath
            | CoreError::UnknownKey
    )
}

impl BlobState {
    /// 디스크에서 사라진 블롭(블롭 정리가 지움)을 잊습니다. 블롭 목록을 읽지 못하면 그대로 둡니다.
    pub(crate) fn forget_missing(&mut self, dir: &VaultDir) {
        if self.unreadable.is_empty() {
            return;
        }
        let Ok(ids) = dir.blob_ids() else {
            return;
        };
        let present: BTreeSet<BlobId> = ids.into_iter().collect();
        self.unreadable.retain(|id| present.contains(id));
        self.blocking.retain(|id| present.contains(id));
    }
}

/// 옛 키를 `legacy_keys`에서 버려도 되는지. 첨부를
/// 모두 옮겼고(멈추지 않았고 버릴 옛 키로 봉인된 채 건너뛴 블롭이 디스크에 없음, [`BlobState::blocking`]), `device.json`이 지금 키 세대로 쓰여 있고, 지금 본문이 참조하는
/// 블롭이 모두 지금 키로 열려야 합니다. 블롭 머리의
/// 키 세대(인증 전 바이트)만 믿지 않고 `open_blob`으로 열어 봅니다. 참조가 없는 옛 블롭은 블롭 정리가 지웁니다.
///
/// 참이면 저장이 `collect_solo` 대신 `retire_legacy_solo`로 혼자 쓰는 볼트의 옛 키를 버립니다(`save::save`).
/// 혼자 쓰는 볼트에서만 참입니다. 여러 기기 볼트의 옛 키는 동기화 정리로 사라집니다.
pub(crate) fn drop_ready(dir: &VaultDir, open: &OpenVault) -> bool {
    // 여러 기기 볼트는 동기화 정리로 옛 키를 버립니다. 아래의 블롭 확인(모든 첨부를 엶)을 하지 않습니다.
    if !solo(&open.body, open.install.known_id())
        || open.blobs.left
        || !open.blobs.blocking.is_empty()
    {
        return false;
    }
    // 디스크의 device.json이 지금 키 세대로 쓰여 있어야 합니다(키 교체 저장이 다시 서명해 씀, 쓰지 못했으면 다음 저장).
    if !open.install.device_current(&open.unlocked.keys) {
        return false;
    }
    let mut referenced = BTreeSet::new();
    let Some(()) = edit::blob_files(&open.unlocked.keys, &open.body, &mut |id, size| {
        referenced.insert((id, size));
    }) else {
        return false;
    };
    referenced.iter().all(|(id, size)| {
        matches!(dir.read_blob(id), Ok(Some(file))
            if open.unlocked.keys.open_blob(id, *size, &file).is_ok())
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::Instant;

    use passvault_core::{KdfParams, SecretBytes};

    use super::*;
    use crate::attachment::StagedFile;
    use crate::commands::edit::save_entry;
    use crate::edit::{EntryEdit, KindName};
    use crate::save::{InstallState, install_id};
    use crate::test_support::{
        MASTER, created_with_words, recovery_opens, secret, try_unlock, unlock,
    };
    use crate::unlock::DeviceFile;

    const COST: KdfCost = KdfParams::INSECURE_TEST_COST;
    const NEW: &str = "staple-orbit-lantern-0002";

    /// 첨부 `bytes`를 가진 파일 항목을 저장하고 블롭 ID를 돌려줍니다.
    fn attach(dir: &VaultDir, open: &mut OpenVault, slot: &mut EditSlot, bytes: &[u8]) -> BlobId {
        let before = dir.blob_ids().unwrap();
        slot.staged = Some(StagedFile {
            name: "test-file-0001.txt".to_owned(),
            bytes: SecretBytes::copy_from(&mut bytes.to_vec()),
        });
        let edit = EntryEdit {
            id: None,
            kind: KindName::File,
            title: None,
            tags: None,
            username: None,
            url: None,
            password: None,
            notes: None,
            vars: None,
            env_paste: None,
            file: true,
        };
        save_entry(dir, open, slot, edit).unwrap();
        let after = dir.blob_ids().unwrap();
        *after.iter().find(|id| !before.contains(id)).unwrap()
    }

    /// 본문이 참조하는 첨부를 모두 지금 키로 열어 평문을 모읍니다.
    fn attachments(dir: &VaultDir, open: &OpenVault) -> Vec<Vec<u8>> {
        let mut files = Vec::new();
        edit::blob_files(&open.unlocked.keys, &open.body, &mut |id, size| {
            files.push((id, size));
        })
        .unwrap();
        let mut plain: Vec<Vec<u8>> = files
            .iter()
            .map(|(id, size)| {
                let file = dir.read_blob(id).unwrap().unwrap();
                open.unlocked
                    .keys
                    .open_blob(id, *size, &file)
                    .unwrap()
                    .expose(<[u8]>::to_vec)
            })
            .collect();
        plain.sort();
        plain
    }

    fn blob_key(dir: &VaultDir, id: &BlobId) -> KeyRef {
        dir.read_blob(id).unwrap().unwrap().key_ref()
    }

    /// 시작 → 24단어 → 세 단어 확인 → 저장을 합니다.
    fn rotate(
        dir: &VaultDir,
        open: &mut OpenVault,
        slot: &mut EditSlot,
        new: Option<&str>,
    ) -> Result<(RotateResult, String), CommandError> {
        let new = new.map(|pw| (secret(pw), secret(pw)));
        slot.rotation = Some(begin(open, secret(MASTER), new, COST)?);
        let words = slot
            .rotation
            .as_mut()
            .unwrap()
            .quiz()
            .confirm_all_for_tests();
        Ok((finish(dir, open, slot)?, words))
    }

    /// 복구 키 재발급: 같은 비밀번호와 새 복구 키로 열리고 옛 복구 키로는 열리지 않습니다. 첨부가 모두 새 키 세대로
    /// 옮겨져 열리고, 옛 키 세대의 `.bak`은 남지 않습니다.
    #[test]
    fn reissue_replaces_the_recovery_key_and_moves_attachments() {
        let (_tmp, dir, old_words) = created_with_words();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        let a = attach(&dir, &mut open, &mut slot, b"test-secret-0001");
        let b = attach(&dir, &mut open, &mut slot, b"test-secret-0002");
        let before = attachments(&dir, &open);
        let old_key = open.unlocked.keys.key_ref();

        let (result, words) = rotate(&dir, &mut open, &mut slot, None).unwrap();
        assert_eq!(
            result,
            RotateResult {
                blobs_left: false,
                blobs_unreadable: 0
            }
        );
        assert_ne!(open.unlocked.keys.key_ref(), old_key);
        assert_eq!(blob_key(&dir, &a), open.unlocked.keys.key_ref());
        assert_eq!(blob_key(&dir, &b), open.unlocked.keys.key_ref());
        // 옛 키 세대의 .bak은 지웠습니다. 옛 키를 버린 저장이 새 키 세대의 .bak을 남깁니다.
        if let Some(bak) = dir.read_backup().unwrap() {
            let file = crate::unlock::parse_file(&bak).unwrap();
            assert_eq!(file.header.key_ref(), open.unlocked.keys.key_ref());
        }
        // 혼자 쓰는 볼트라 첨부를 모두 옮긴 뒤 곧바로 옛 키를 버렸습니다.
        assert!(open.body.legacy_keys().is_empty());
        drop(open);

        assert!(recovery_opens(&dir, &words));
        assert!(!recovery_opens(&dir, &old_words));
        let open = unlock(&dir);
        assert_eq!(attachments(&dir, &open), before);
        assert_eq!(open.blobs, BlobState::default());
    }

    /// "유출이 의심됩니다": 새 비밀번호와 새 복구 키로만 열립니다.
    #[test]
    fn leaked_change_rotates_with_the_new_password() {
        let (_tmp, dir, old_words) = created_with_words();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        let (_, words) = rotate(&dir, &mut open, &mut slot, Some(NEW)).unwrap();
        drop(open);
        assert_eq!(
            try_unlock(&dir, MASTER).err(),
            Some(CommandError::UnlockFailed)
        );
        assert!(try_unlock(&dir, NEW).is_ok());
        assert!(recovery_opens(&dir, &words));
        assert!(!recovery_opens(&dir, &old_words));
    }

    /// 확인하기 전에는 디스크에 쓰지 않고, 그만두면 옛 키가 그대로입니다. 틀린 지금 비밀번호와 새 비밀번호 규칙은
    /// 시작하지 않습니다.
    #[test]
    fn nothing_is_written_before_the_words_are_confirmed() {
        let (_tmp, dir, old_words) = created_with_words();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        let vault = fs::read(dir.path().join("vault.passvault")).unwrap();
        assert_eq!(
            begin(&open, secret("wrong-password-0003"), None, COST).err(),
            Some(CommandError::UnlockFailed)
        );
        assert_eq!(
            begin(
                &open,
                secret(MASTER),
                Some((secret(NEW), secret("other-pass-0004"))),
                COST
            )
            .err(),
            Some(CommandError::PasswordMismatch)
        );
        assert_eq!(
            finish(&dir, &mut open, &mut slot).err(),
            Some(CommandError::RotateState)
        );
        slot.rotation = Some(begin(&open, secret(MASTER), None, COST).unwrap());
        assert_eq!(
            finish(&dir, &mut open, &mut slot).err(),
            Some(CommandError::RotateState)
        );
        let shown = slot.rotation.as_mut().unwrap().quiz().take_words().unwrap();
        drop(shown);
        assert_eq!(
            slot.rotation.as_mut().unwrap().quiz().take_words().err(),
            Some(CommandError::RotateState)
        );
        assert_eq!(
            finish(&dir, &mut open, &mut slot).err(),
            Some(CommandError::RotateState)
        );
        slot.rotation = None;
        assert_eq!(fs::read(dir.path().join("vault.passvault")).unwrap(), vault);
        drop(open);
        assert!(recovery_opens(&dir, &old_words));
    }

    /// 시작한 뒤 비밀번호를 바꿨으면 교체를 버립니다. 교체의 새 헤더는 시작할 때의 비밀번호로 만들어 그 변경을 조용히
    /// 되돌리기 때문입니다(security review 강화 제안).
    #[test]
    fn password_change_during_confirmation_drops_the_rotation() {
        let (_tmp, dir, _) = created_with_words();
        let mut open = unlock(&dir);
        let mut slot = EditSlot {
            rotation: Some(begin(&open, secret(MASTER), None, COST).unwrap()),
            ..EditSlot::default()
        };
        slot.rotation
            .as_mut()
            .unwrap()
            .quiz()
            .confirm_all_for_tests();
        crate::settings::change_password(
            &dir,
            &mut open,
            &mut slot,
            secret(MASTER),
            secret(NEW),
            secret(NEW),
            COST,
        )
        .unwrap();
        assert_eq!(
            finish(&dir, &mut open, &mut slot).err(),
            Some(CommandError::RotateState)
        );
        assert!(slot.rotation.is_none());
        drop(open);
        assert!(try_unlock(&dir, NEW).is_ok());
    }

    /// 확인하는 사이의 쓰기도 새 키 세대 본문에 남습니다(교체는 저장할 때의 열린 본문을 바꿈).
    #[test]
    fn writes_during_confirmation_are_kept() {
        let (_tmp, dir, _) = created_with_words();
        let mut open = unlock(&dir);
        let mut slot = EditSlot {
            rotation: Some(begin(&open, secret(MASTER), None, COST).unwrap()),
            ..EditSlot::default()
        };
        slot.rotation
            .as_mut()
            .unwrap()
            .quiz()
            .confirm_all_for_tests();
        let blob = attach(&dir, &mut open, &mut slot, b"test-secret-0003");
        finish(&dir, &mut open, &mut slot).unwrap();
        assert_eq!(blob_key(&dir, &blob), open.unlocked.keys.key_ref());
        drop(open);
        let open = unlock(&dir);
        assert_eq!(attachments(&dir, &open), [b"test-secret-0003".to_vec()]);
    }

    /// 키 교체를 저장했지만 첨부를 옮기기 전에 꺼진 것과 같게 합니다(`finish`에서 `reseal_blobs`와 그 뒤를 뺌).
    fn finish_without_moving(dir: &VaultDir, open: &mut OpenVault, slot: &mut EditSlot) {
        let install = crate::commands::edit::ready(dir, open, slot).unwrap();
        let mut pending = slot.rotation.take().unwrap();
        assert!(pending.quiz.confirmed());
        let mut body = open.body.clone();
        rekey_body(&mut body, &mut pending.rekeyer, pending.old, install).unwrap();
        save::save_rotation(dir, open, &mut pending.next, body).unwrap();
    }

    /// 첨부를 옮기다 멈춘 뒤(볼트는 이미 새 키 세대) 다시 열면 남은 블롭을 이어서 옮기고, 그다음 저장에서 옛 키를
    /// 버리며 삭제 기록 정리가 다시 돕니다(혼자 쓰는 볼트).
    #[test]
    fn interrupted_blob_move_continues_and_the_next_save_drops_the_old_key() {
        let (_tmp, dir, _) = created_with_words();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        let blob = attach(&dir, &mut open, &mut slot, b"test-secret-0001");
        slot.rotation = Some(begin(&open, secret(MASTER), None, COST).unwrap());
        slot.rotation
            .as_mut()
            .unwrap()
            .quiz()
            .confirm_all_for_tests();
        finish_without_moving(&dir, &mut open, &mut slot);
        assert_ne!(blob_key(&dir, &blob), open.unlocked.keys.key_ref());
        assert_eq!(open.body.legacy_keys().len(), 1);
        drop(open);

        let mut open = unlock(&dir);
        assert_eq!(blob_key(&dir, &blob), open.unlocked.keys.key_ref());
        assert_eq!(attachments(&dir, &open), [b"test-secret-0001".to_vec()]);
        assert!(drop_ready(&dir, &open));
        assert_eq!(open.body.legacy_keys().len(), 1);
        // 다음 저장(항목 하나 지우기)이 옛 키를 버립니다. 그다음 저장들에서 삭제 기록이 정리됩니다.
        let mut slot = EditSlot::default();
        let gone = *open.body.entries().next().unwrap().0;
        crate::commands::edit::delete_entry(&dir, &mut open, &mut slot, gone).unwrap();
        assert!(open.body.legacy_keys().is_empty());
        assert_eq!(open.body.tombstones().count(), 1);
        attach(&dir, &mut open, &mut slot, b"test-secret-0002");
        attach(&dir, &mut open, &mut slot, b"test-secret-0003");
        assert_eq!(open.body.tombstones().count(), 0);
        drop(open);
        let open = unlock(&dir);
        assert!(open.body.legacy_keys().is_empty());
        assert_eq!(attachments(&dir, &open).len(), 2);
    }

    /// 같은 실행에서 교체하고 옛 키를 버린 뒤 다시 열어도 `device.json`이 확인되어 같은 설치 ID입니다.
    #[test]
    fn dropping_in_the_same_run_keeps_the_install() {
        let (_tmp, dir, _) = created_with_words();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        attach(&dir, &mut open, &mut slot, b"test-secret-0001");
        let me = slot.install.unwrap();
        rotate(&dir, &mut open, &mut slot, None).unwrap();
        assert!(open.body.legacy_keys().is_empty());
        drop(open);
        let mut open = unlock(&dir);
        assert!(matches!(
            open.install,
            InstallState::Unresolved(DeviceFile::Verified(_))
        ));
        assert_eq!(install_id(&dir, &mut open).unwrap(), me);
        assert_eq!(
            open.body
                .clock()
                .iter()
                .map(|(i, _)| *i)
                .collect::<Vec<_>>(),
            [me]
        );
    }

    /// 버리려는 옛 키로 봉인된 블롭이 남았으면(참조 없는 옛 키 세대 블롭) 옛 키를 버리지 않은 본문으로 저장합니다
    /// (`blobs_with_dropped_keys`, core `LegacyKeyInUse`). 그 블롭이 사라지면 다음 저장이 버립니다.
    #[test]
    fn left_over_old_generation_blob_keeps_the_old_key() {
        let (_tmp, dir, _) = created_with_words();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        let blob = attach(&dir, &mut open, &mut slot, b"test-secret-0001");
        let old_blob = fs::read(dir.path().join("blobs").join(format!("{blob}.enc"))).unwrap();
        slot.rotation = Some(begin(&open, secret(MASTER), None, COST).unwrap());
        slot.rotation
            .as_mut()
            .unwrap()
            .quiz()
            .confirm_all_for_tests();
        finish_without_moving(&dir, &mut open, &mut slot);
        drop(open);
        let mut open = unlock(&dir);
        // 옮긴 뒤 같은 옛 키 세대 블롭이 참조 없이 하나 더 있습니다.
        let orphan = dir
            .path()
            .join("blobs")
            .join(format!("{}.enc", BlobId::random().unwrap()));
        fs::write(&orphan, &old_blob).unwrap();
        assert!(drop_ready(&dir, &open));
        let mut slot = EditSlot::default();
        attach(&dir, &mut open, &mut slot, b"test-secret-0002");
        assert_eq!(open.body.legacy_keys().len(), 1);
        // 블롭 정리가 참조 없는 블롭을 지웠으므로 다음 저장은 옛 키를 버립니다.
        assert!(!orphan.exists());
        attach(&dir, &mut open, &mut slot, b"test-secret-0003");
        assert!(open.body.legacy_keys().is_empty());
    }

    /// 열지 못하는 블롭은 건너뛰고 알립니다. 옛 키를 버릴 수 없습니다.
    #[test]
    fn unreadable_blob_is_skipped_and_blocks_dropping_the_old_key() {
        let (_tmp, dir, _) = created_with_words();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        let good = attach(&dir, &mut open, &mut slot, b"test-secret-0001");
        let bad = attach(&dir, &mut open, &mut slot, b"test-secret-0002");
        let path = dir.path().join("blobs").join(format!("{bad}.enc"));
        let mut bytes = fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::write(&path, &bytes).unwrap();
        let (result, _) = rotate(&dir, &mut open, &mut slot, None).unwrap();
        assert_eq!(result.blobs_unreadable, 1);
        assert!(open.blobs.unreadable.contains(&bad));
        assert_eq!(blob_key(&dir, &good), open.unlocked.keys.key_ref());
        assert!(!drop_ready(&dir, &open));
        drop(open);
        let open = unlock(&dir);
        assert_eq!(open.blobs.unreadable.iter().collect::<Vec<_>>(), [&bad]);
    }

    /// 혼자 쓰는 볼트는 교체마다 옛 키를 버리므로 다섯 번째 교체도 막히지 않습니다.
    #[test]
    fn solo_vault_is_not_blocked_after_four_rotations() {
        let (_tmp, dir, _) = created_with_words();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        attach(&dir, &mut open, &mut slot, b"test-secret-0001");
        for _ in 0..5 {
            assert_eq!(blocked(&open), None);
            rotate(&dir, &mut open, &mut slot, None).unwrap();
            assert!(open.body.legacy_keys().is_empty());
        }
        drop(open);
        let open = unlock(&dir);
        assert_eq!(attachments(&dir, &open), [b"test-secret-0001".to_vec()]);
    }

    /// 여러 기기 볼트는 옛 키가 4개면 Argon2 전에 거부하고 아무것도 바꾸지 않으며, 안내는 동기화입니다. 혼자
    /// 쓰는 볼트가 첨부를 옮기지 못해 막히면 안내는 첨부입니다.
    #[test]
    fn four_old_keys_block_with_the_reason() {
        let (_tmp, dir, _) = created_with_words();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        attach(&dir, &mut open, &mut slot, b"test-secret-0001");
        // 다른 기기의 설정 기록이 본문에 있으면 여러 기기 볼트입니다.
        let other = InstallId::random().unwrap();
        let record = open
            .unlocked
            .keys
            .sign_settings(&other, 1, &passvault_core::Settings::new())
            .unwrap()
            .record();
        let mut next = open.body.clone();
        next.record_settings(other, record).unwrap();
        save::save(&dir, &mut open, next).unwrap();
        for _ in 0..4 {
            assert_eq!(blocked(&open), None);
            rotate(&dir, &mut open, &mut slot, None).unwrap();
        }
        assert_eq!(blocked(&open), Some(Blocked::Sync));
        let vault = fs::read(dir.path().join("vault.passvault")).unwrap();
        assert_eq!(
            begin(&open, secret(MASTER), None, COST).err(),
            Some(CommandError::RotateBlocked)
        );
        assert_eq!(fs::read(dir.path().join("vault.passvault")).unwrap(), vault);
        drop(open);
        assert_eq!(blocked(&unlock(&dir)), Some(Blocked::Sync));

        // 혼자 쓰는 볼트에서 깨진 첨부 때문에 옛 키가 쌓인 경우.
        let (_tmp, dir, _) = created_with_words();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        let bad = attach(&dir, &mut open, &mut slot, b"test-secret-0002");
        let path = dir.path().join("blobs").join(format!("{bad}.enc"));
        let mut bytes = fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::write(&path, &bytes).unwrap();
        for _ in 0..4 {
            rotate(&dir, &mut open, &mut slot, None).unwrap();
        }
        assert_eq!(blocked(&open), Some(Blocked::Attachments));
    }

    /// 키 교체 뒤 `device.json`을 새 키로 다시 쓰고, 쓰지 못해 옛 키 세대 파일이 남았으면 다음 잠금 해제가 그 파일을
    /// 받아들인 뒤 첫 저장에서 새 키로 다시 서명합니다.
    #[test]
    fn device_file_is_signed_with_the_new_key() {
        let (_tmp, dir, _) = created_with_words();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        crate::settings::set(
            &dir,
            &mut open,
            &mut slot,
            crate::settings::SettingKey::AutoLock,
            300,
            None,
        )
        .unwrap();
        // 깨진 첨부가 있어 옛 키를 버리지 않습니다(옛 키 세대 device.json을 확인할 키가 남음).
        let bad = attach(&dir, &mut open, &mut slot, b"test-secret-0009");
        let blob_path = dir.path().join("blobs").join(format!("{bad}.enc"));
        let mut bytes = fs::read(&blob_path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::write(&blob_path, &bytes).unwrap();
        let path = dir.path().join("device.json");
        let old_file = fs::read(&path).unwrap();
        let before = dir.read_device().unwrap().unwrap();
        rotate(&dir, &mut open, &mut slot, None).unwrap();
        let after = dir.read_device().unwrap().unwrap();
        assert_eq!(after.key_ref(), open.unlocked.keys.key_ref());
        assert_eq!(after.record(), before.record());
        let new_key = open.unlocked.keys.key_ref();
        drop(open);

        fs::write(&path, &old_file).unwrap();
        let mut open = unlock(&dir);
        assert!(matches!(
            open.install,
            InstallState::Unresolved(DeviceFile::Verified(ref signed)) if signed.key_ref() != new_key
        ));
        assert_eq!(open.auto_lock_secs, 300);
        install_id(&dir, &mut open).unwrap();
        let mut slot = EditSlot::default();
        attach(&dir, &mut open, &mut slot, b"test-secret-0001");
        let resigned = dir.read_device().unwrap().unwrap();
        assert_eq!(resigned.key_ref(), new_key);
        assert_eq!(resigned.record(), before.record());
    }

    /// 다른 창이나 잠근 뒤에는 키 교체 명령을 받지 않고, 잠그면 확인을 기다리는 교체(새 키와 복구 키)를 버립니다.
    #[test]
    fn rotation_is_dropped_on_lock_and_refused_from_other_windows() {
        use crate::state::{AppState, Slot};

        let (tmp, dir, _) = created_with_words();
        let state = AppState::new(dir.path().to_path_buf());
        state.attach_window("main");
        let epoch = state.begin_unlock("main").unwrap();
        state
            .install(epoch, Slot::Open(Box::new(unlock(&dir))))
            .unwrap();
        state
            .edit("main", |open, slot| {
                slot.rotation = Some(begin(open, secret(MASTER), None, COST)?);
                Ok(())
            })
            .unwrap();
        assert_eq!(
            state.edit("main-1", |_, slot| Ok(slot.rotation.is_some())),
            Err(CommandError::VaultLocked)
        );
        assert_eq!(
            state.edit("main", |_, slot| Ok(slot.rotation.is_some())),
            Ok(true)
        );
        state.lock();
        state.attach_window("main-1");
        assert_eq!(
            state.edit("main-1", |_, slot| Ok(slot.rotation.is_some())),
            Err(CommandError::VaultLocked)
        );
        let epoch = state.begin_unlock("main-1").unwrap();
        state
            .install(epoch, Slot::Open(Box::new(unlock(&dir))))
            .unwrap();
        assert_eq!(
            state.edit("main-1", |_, slot| Ok(slot.rotation.is_some())),
            Ok(false)
        );
        drop(tmp);
    }

    /// 키 교체 비용: 항목 2만 개(로그인 19,995개: 공개 칸 셋, 태그 둘, 비밀 칸 하나, 파일 5개: 첨부 각 1MiB) 볼트에서 시작(재확인, 사본,
    /// `rotate`)과 저장(rekey, `save_rotated_vault`, `reseal_blobs`)을 잽니다.
    ///
    /// `cargo test --release -p passvault-app --lib rotate::tests::rotate_cost -- --ignored --nocapture`
    #[test]
    #[ignore = "측정용(최적화 빌드로 따로 돌림)"]
    #[allow(clippy::print_stdout, reason = "잰 시간을 출력함")]
    fn rotate_cost() {
        use passvault_core::EntryId;
        use passvault_crdt::{EntryKind, paths};

        let (_tmp, dir, _) = created_with_words();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        for n in 0..5u8 {
            attach(&dir, &mut open, &mut slot, &vec![n; 1 << 20]);
        }
        let install = slot.install.unwrap();
        let mut body = open.body.clone();
        let w = crate::edit::Writer {
            keys: &open.unlocked.keys,
            install,
            now: 1_765_152_000,
        };
        for n in 0..19_995 {
            let id = EntryId::random().unwrap();
            body.create_entry(
                id,
                EntryKind::Login,
                install,
                w.now,
                &w.keys.content_hasher(),
            )
            .unwrap();
            for (path, value) in [
                (paths::title(), format!("Example {n}")),
                (paths::username(), format!("dev{n}@example.com")),
                (paths::url(), format!("https://example.com/{n}")),
            ] {
                let dot = body.next_dot(install).unwrap();
                body.set_text(id, &path, dot, &value, w.now, &w.keys.content_hasher())
                    .unwrap();
            }
            for tag in ["work", "infra"] {
                body.add_tag(id, tag, install, w.now, &w.keys.content_hasher())
                    .unwrap();
            }
            let mut edit = EntryEdit::for_cost_test(id);
            crate::edit::apply(&w, &mut body, &mut edit, None).unwrap();
        }
        crate::save::save(&dir, &mut open, body).unwrap();
        println!(
            "볼트 파일 크기: {} 바이트",
            dir.read_vault().unwrap().unwrap().len()
        );
        for round in 0..3 {
            let t = Instant::now();
            slot.rotation = Some(begin(&open, secret(MASTER), None, COST).unwrap());
            let started = t.elapsed();
            slot.rotation
                .as_mut()
                .unwrap()
                .quiz()
                .confirm_all_for_tests();
            let t = Instant::now();
            let result = finish(&dir, &mut open, &mut slot).unwrap();
            println!(
                "회차 {round}: 시작 {started:?}(테스트 KDF), 저장과 첨부 옮기기 {:?}, {result:?}",
                t.elapsed()
            );
        }
    }

    /// 키 교체 저장이 이름 바꾸기 뒤 오류로 끝나고 다시 읽기마저 실패해 쓰였는지 모르는 경우, 다시 누르면 디스크가 이미 이
    /// 교체의 새 키 세대 파일임을 보고 교체를 마칩니다. 따라잡기가 그 파일을 병합하지 못해 늘 `vault_changed`가 되거나
    /// 남기지 않습니다.
    #[test]
    fn retry_after_unsure_rotation_adopts_the_written_file() {
        let (_tmp, dir, old_words) = created_with_words();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        let install = crate::commands::edit::ready(&dir, &mut open, &mut slot).unwrap();
        slot.rotation = Some(begin(&open, secret(MASTER), None, COST).unwrap());
        let words = slot
            .rotation
            .as_mut()
            .unwrap()
            .quiz()
            .confirm_all_for_tests();
        // 쓰였지만 열린 볼트는 모르는 교체: 같은 디스크 상태의 다른 열린 사본이 같은 새 키 세대로 씁니다.
        let mut twin = unlock(&dir);
        let pending = slot.rotation.as_mut().unwrap();
        let mut next = duplicate(&pending.next).unwrap();
        let mut body = open.body.clone();
        rekey_body(&mut body, &mut pending.rekeyer, pending.old, install).unwrap();
        save::save_rotation(&dir, &mut twin, &mut next, body).unwrap();
        slot.unsure = true;

        finish(&dir, &mut open, &mut slot).unwrap();
        assert!(slot.rotation.is_none() && !slot.unsure);
        assert_eq!(open.unlocked.keys.key_ref(), twin.unlocked.keys.key_ref());
        assert!(recovery_opens(&dir, &words));
        assert!(!recovery_opens(&dir, &old_words));
        assert!(
            open.file_change.is_none(),
            "이 앱이 쓴 파일은 앱 밖 변경이 아닙니다"
        );
    }

    /// 끝내기 저장이 실패하면 교체가 남고 열린 볼트는 옛 키 세대이며, 다시 누르면 저장합니다.
    #[cfg(unix)]
    #[test]
    fn failed_rotation_save_can_be_retried() {
        use std::os::unix::fs::PermissionsExt;

        let (_tmp, dir, old_words) = created_with_words();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        crate::commands::edit::ready(&dir, &mut open, &mut slot).unwrap();
        let old = open.unlocked.keys.key_ref();
        slot.rotation = Some(begin(&open, secret(MASTER), None, COST).unwrap());
        let words = slot
            .rotation
            .as_mut()
            .unwrap()
            .quiz()
            .confirm_all_for_tests();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).unwrap();
        let failed = finish(&dir, &mut open, &mut slot);
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        if failed.is_ok() {
            // 권한을 보지 않는 사용자(root)에서는 이 경우를 만들 수 없습니다.
            return;
        }
        assert_eq!(failed.err(), Some(CommandError::SaveFailed));
        assert!(slot.rotation.is_some());
        assert_eq!(open.unlocked.keys.key_ref(), old);
        assert!(recovery_opens(&dir, &old_words));

        finish(&dir, &mut open, &mut slot).unwrap();
        assert_ne!(open.unlocked.keys.key_ref(), old);
        assert!(recovery_opens(&dir, &words));
        assert!(!recovery_opens(&dir, &old_words));
    }

    /// 끝내기 전에 다른 기기가 비밀번호를 바꿔 저장했으면 첫 시도는 쓰지 않고(`vault_changed`), 다시 누르면 따라잡아 그
    /// 헤더를 받은 뒤 그 변경을 되돌리지 않도록 교체를 버립니다.
    #[test]
    fn header_changed_elsewhere_drops_the_rotation() {
        let (_tmp, dir, old_words) = created_with_words();
        let mut open = unlock(&dir);
        let mut slot = EditSlot {
            rotation: Some(begin(&open, secret(MASTER), None, COST).unwrap()),
            ..EditSlot::default()
        };
        slot.rotation
            .as_mut()
            .unwrap()
            .quiz()
            .confirm_all_for_tests();
        let mut theirs = unlock(&dir);
        let master = MasterPassword::new(secret(NEW)).unwrap();
        theirs.unlocked.change_password(&master, COST).unwrap();
        dir.save_vault(
            &theirs.unlocked,
            &theirs.unlocked.body,
            crate::APP_VERSION,
            theirs.expected,
        )
        .unwrap();
        let disk = fs::read(dir.path().join("vault.passvault")).unwrap();

        assert_eq!(
            finish(&dir, &mut open, &mut slot).err(),
            Some(CommandError::VaultChanged)
        );
        assert_eq!(fs::read(dir.path().join("vault.passvault")).unwrap(), disk);
        assert!(slot.unsure && slot.rotation.is_some());
        assert_eq!(
            finish(&dir, &mut open, &mut slot).err(),
            Some(CommandError::RotateState)
        );
        assert!(slot.rotation.is_none());
        assert!(try_unlock(&dir, NEW).is_ok());
        assert!(recovery_opens(&dir, &old_words));
    }

    /// 디스크에 다른 볼트(다른 키 세대) 파일이 생겼으면 교체를 쓰지 않고, 다시 눌러도 쓰거나 남기지 않습니다.
    #[test]
    fn foreign_file_blocks_rotation_without_writing() {
        let (_tmp, dir, _) = created_with_words();
        let mut open = unlock(&dir);
        let mut slot = EditSlot {
            rotation: Some(begin(&open, secret(MASTER), None, COST).unwrap()),
            ..EditSlot::default()
        };
        slot.rotation
            .as_mut()
            .unwrap()
            .quiz()
            .confirm_all_for_tests();
        let (_other_tmp, other, _) = created_with_words();
        let foreign = other.read_vault().unwrap().unwrap();
        fs::write(dir.path().join("vault.passvault"), &foreign).unwrap();
        for _ in 0..2 {
            assert_eq!(
                finish(&dir, &mut open, &mut slot).err(),
                Some(CommandError::VaultChanged)
            );
            assert_eq!(
                fs::read(dir.path().join("vault.passvault")).unwrap(),
                foreign
            );
            assert!(slot.rotation.is_some());
        }
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert!(
            !names
                .iter()
                .any(|name| name.to_string_lossy().starts_with("vault.rejected-"))
        );
    }

    /// 옛 키 버리기를 막는 건너뛴 블롭은 머리에 버릴 옛 키 세대가 적힌 것뿐이고(core `blobs_with_dropped_keys`), 블롭
    /// 정리가 지운 블롭은 잊습니다.
    #[test]
    fn only_dropped_key_blobs_block_and_removed_blobs_are_forgotten() {
        assert!(blocks_retire(CoreError::SealAuth));
        assert!(!blocks_retire(CoreError::Malformed("blob.head")));
        assert!(!blocks_retire(CoreError::UnknownKey));
        assert!(!blocks_retire(CoreError::UnsafePath));
        let (_tmp, dir, _) = created_with_words();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        let kept = attach(&dir, &mut open, &mut slot, b"test-secret-0001");
        let gone = BlobId::random().unwrap();
        let mut state = BlobState {
            unreadable: [kept, gone].into(),
            blocking: [kept, gone].into(),
            left: false,
        };
        state.forget_missing(&dir);
        assert_eq!(state.unreadable, [kept].into());
        assert_eq!(state.blocking, [kept].into());
    }

    /// 앱의 혼자 쓰는 볼트 판정([`solo`])이 crdt `collect_solo`의 판정과 같습니다. crdt에 공개 판정 함수가 없어(crates는 이
    /// 브랜치 밖) 앱 안 한 곳에 두고 이 테스트로 맞춥니다.
    #[test]
    fn solo_matches_crdt_collect_solo() {
        let (_tmp, dir, _) = created_with_words();
        let mut open = unlock(&dir);
        let me = install_id(&dir, &mut open).unwrap();
        let other = InstallId::random().unwrap();
        let hasher = open.unlocked.keys.content_hasher();
        for (writers, alone) in [
            (vec![me], true),
            (vec![me, other], false),
            (vec![other], false),
        ] {
            let mut body = open.body.clone();
            for install in writers {
                let id = passvault_core::EntryId::random().unwrap();
                body.create_entry(id, passvault_crdt::EntryKind::Note, install, 1, &hasher)
                    .unwrap();
                body.delete_entry(id, install, &hasher).unwrap();
            }
            let mut trial = body.clone();
            let collected = trial.collect_solo(me, body.clock()).unwrap();
            assert_eq!(solo(&body, Some(me)), alone);
            assert_eq!(
                collected, alone,
                "정리할 삭제 기록이 있으므로 혼자면 정리합니다"
            );
        }
    }
}
