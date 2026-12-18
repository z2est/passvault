//! 열린 볼트의 저장.
//!
//! 쓰기 명령(`vault_save_entry`, `vault_delete_entry`, `vault_resolve`)은 열린 본문의 사본을 고친 뒤 [`save`]로
//! 저장하고, 성공했을 때만 열린 볼트의 본문을 바꿉니다. 실패하면 열린 볼트는 그대로이고 화면은 편집 내용을 그대로
//! 둡니다(조용히 잃지 않음).
//!
//! - **저장 직전 확인**: `VaultDir::save_vault`에 지난번에 읽었거나 쓴 파일의 `VaultStamp`를 넘깁니다.
//!   디스크 파일이 다르면 core가 아무것도 바꾸지 않고 `VaultFileChanged`입니다.
//! - **바뀐 파일**([`merge_disk`]): 디스크 파일을 다시 읽어 이 볼트의 같은 키 세대로 열리면(`Unlocked::reopen`)
//!   또 하나의 기기 사본으로 보고 병합한 뒤(`VaultBody::merge`) 그 파일을 기대 값으로 한 번 더 저장합니다. 헤더는
//!   `accept_header`로 고릅니다(다른 기기에서 바꾼 비밀번호를 되돌리지 않음). 다른 볼트, 다른 키 세대, 인증 실패,
//!   기준선 이전 사본이면 병합하지 않고 `vault_changed`입니다.
//! - **이름 바꾸기 뒤 오류**: `save_vault`는 새 파일을 쓴 뒤의 단계(폴더
//!   fsync, 스냅샷 정리)가 실패해도 `Err`입니다. 그때 디스크 파일을 다시 읽어 우리가 쓰려던 본문과 같으면 저장한
//!   것으로 다루고 그 파일을 다음 기대 값으로 둡니다. 다르면(쓰지 못함) 오류입니다.
//! - **설치 ID와 설정 기록**([`install_id`]): 잠금 해제 때 확인한 `device.json`(`DeviceFile`)으로
//!   첫 저장 때 정합니다. 확인을 지난 파일만 그 설치 ID를 쓰고, 그 기록을 저장할 본문에 남깁니다(이미
//!   있으면 그대로). 되돌리기·충돌로 거부된 파일은 같은 설치 ID로 "거부 뒤 회복"(기본값, 카운터 `max + 1`)을 하고,
//!   없거나 믿을 수 없는 파일은 새 설치 ID와 기본값(카운터 1)이고 그 `device.json`을 본문보다 먼저 씁니다(쓰지 못하면
//!   `save_failed`). 읽지 못한 파일(I/O)은 덮어쓰지 않고 `save_failed`입니다. 그 밖의 순서는 본문 기록 → `save_vault`
//!   → `device.json`이고, `device.json`을 쓰지 못하면 다음 저장이 다시 씁니다.
//! - **혼자 쓰는 볼트의 정리**: 저장할 본문을 `VaultBody::collect_solo`로 정리합니다. 확인 벡터는 지난번에 읽었거나
//!   쓴 본문(`open.body`)의 `clock`이라 정리는 저장 한 번만큼 늦고, 디스크의 지난 파일과 `.bak`은 정리 뒤에도
//!   병합할 수 있습니다. 다른 설치의 흔적이 본문에 있으면 정리하지 않습니다.
//! - **블롭 정리**([`cleanup_blobs`]): 저장한 뒤 지금 본문, `.bak`, 남은 스냅샷 어느 것도 참조하지 않는 블롭만
//!   지웁니다. 셋 중 하나라도 열지 못하면 아무것도 지우지 않습니다. 볼트 폴더에 다른 이름으로
//!   남긴 파일(`vault.rejected-*`)이 하나라도 있으면 정리하지 않습니다.
//!
//! # Security
//!
//! 본문 JSON은 `SecretBytes`에만 두고(`to_json` 결과를 옮기며 지움), 첨부 평문도 `SecretBytes`입니다. 오류에는
//! 고정 코드만 담습니다.

use std::collections::BTreeSet;
use std::path::PathBuf;

use passvault_core::{
    BlobId, CoreError, HeaderChange, InstallId, KeyRef, SecretBytes, Settings, SignedSettings,
    Unlocked, VaultDir, VaultStamp,
};
use passvault_crdt::{CrdtError, VaultBody};
use serde::Serialize;

use crate::APP_VERSION;
use crate::commands::CommandError;
use crate::edit;
use crate::external::{self, Outcome};
use crate::rotate;
use crate::unlock::{DeviceFile, OpenVault, parse_file};

/// 열린 볼트의 이 설치. 잠금 해제 때 확인한 `device.json`으로 시작하고, 첫 저장 때 [`install_id`]가 정합니다.
pub(crate) enum InstallState {
    /// 아직 정하지 않았습니다. 잠금 해제 때 읽고 확인한 `device.json`입니다.
    Unresolved(DeviceFile),
    /// 정했습니다. 잠글 때까지 그대로입니다.
    Resolved(Install),
}

/// 정한 설치.
pub(crate) struct Install {
    id: InstallId,
    /// 이 설치의 지금 보안 설정(지금 키 세대로 서명). 설정을 바꿀 때 이 값에서 시작합니다.
    current: SignedSettings,
    /// `current`를 아직 `device.json`까지 쓰지 않았습니다. 그동안 저장마다 그 기록을 본문에 넣고, 저장한
    /// 뒤 `device.json`을 쓰면 거짓이 됩니다.
    unwritten: bool,
    /// 디스크의 `device.json`을 서명한 키 세대입니다(잠금 해제 때 확인한 파일, 이 실행에서 쓴 파일). 옛 키를 버리기 전
    /// 조건이 봅니다([`InstallState::device_current`]).
    disk_key: Option<KeyRef>,
}

impl InstallState {
    /// 이 설치의 ID를 이미 알면 그 값입니다(정했거나, 잠금 해제 때 확인을 지났거나 되돌리기로 거부된 `device.json`의 설치
    /// ID). 없거나 믿을 수 없어 첫 저장이 새 설치 ID를 만들 파일, 읽지 못한 파일은 `None`입니다.
    pub(crate) fn known_id(&self) -> Option<InstallId> {
        match self {
            Self::Resolved(install) => Some(install.id),
            Self::Unresolved(DeviceFile::Verified(signed) | DeviceFile::Rejected(signed)) => {
                Some(*signed.install_id())
            }
            Self::Unresolved(_) => None,
        }
    }

    /// 디스크의 `device.json`이 `keys`의 키 세대로 서명되어 있는지(잠금 해제 때 그렇게 확인했거나, 이 실행에서 그 키로
    /// 쓰기에 성공함). 다시 서명했지만 아직 쓰지 못한 서명은 세지 않습니다.
    /// 옛 키를 버리기 전 조건입니다(옛 키 세대 파일이 남은 채 버리면 다음 잠금 해제가 그 파일을 확인하지 못함).
    pub(crate) fn device_current(&self, keys: &passvault_core::VaultKeys) -> bool {
        match self {
            Self::Unresolved(DeviceFile::Verified(signed)) => signed.key_ref() == keys.key_ref(),
            Self::Unresolved(_) => false,
            Self::Resolved(install) => install.disk_key == Some(keys.key_ref()),
        }
    }
}

impl Install {
    /// 새 서명을 지금 설정으로 두고, 다음 저장이 기록하고 `device.json`을 쓰게 합니다.
    fn set(&mut self, signed: SignedSettings) {
        self.current = signed;
        self.unwritten = true;
    }

    /// 지금 설정 `settings`를 카운터 `counter`로 `keys`가 서명해 [`Install::set`]으로 둡니다.
    fn sign(
        &mut self,
        keys: &passvault_core::VaultKeys,
        counter: u64,
        settings: &Settings,
    ) -> Result<(), CommandError> {
        let signed = keys
            .sign_settings(&self.id, counter, settings)
            .map_err(save_error)?;
        self.set(signed);
        Ok(())
    }
}

/// 병합·기록 오류를 화면 코드로 바꿉니다. 상한이 아니면 디스크 파일과 맞출 수 없는 것(`vault_changed`)입니다.
fn merge_error(error: CrdtError) -> CommandError {
    match error {
        CrdtError::LimitExceeded(_) => CommandError::LimitExceeded,
        _ => CommandError::VaultChanged,
    }
}

/// 저장 결과(`vault_delete_entry`, `vault_resolve`가 그대로 돌려줌).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct Saved {
    /// 디스크 파일이 바뀌어 그 내용과 병합한 뒤 저장했습니다.
    pub(crate) merged: bool,
    /// 병합한 디스크 파일의 헤더가 이겨 바뀐 것(다른 기기의 비밀번호 변경 등). 화면에는 보내지 않고,
    /// 알림은 "앱 밖에서 바뀐 볼트 파일" 화면이 이 값으로 합니다. 병합하지 않았거나 내 헤더가 이겼으면 `None`
    /// 입니다.
    #[serde(skip)]
    pub(crate) header_change: Option<HeaderChange>,
}

/// 저장·봉인 오류를 화면 코드로 바꿉니다.
pub(crate) fn save_error(error: CoreError) -> CommandError {
    match error {
        CoreError::LimitExceeded(_) => CommandError::LimitExceeded,
        CoreError::UnsafePath => CommandError::VaultFolderUnsafe,
        _ => CommandError::SaveFailed,
    }
}

/// 본문을 만들거나 바꾸는 crdt 오류를 화면 코드로 바꿉니다. 상한이 아니면 `save_failed`입니다.
pub(crate) fn crdt_error(error: CrdtError) -> CommandError {
    match error {
        CrdtError::LimitExceeded(_) => CommandError::LimitExceeded,
        _ => CommandError::SaveFailed,
    }
}

/// 본문을 JSON으로 만들어 지우는 버퍼로 옮깁니다.
fn body_json(body: &VaultBody) -> Result<SecretBytes, CommandError> {
    let mut json = body.to_json().map_err(crdt_error)?;
    Ok(SecretBytes::copy_from(&mut json))
}

/// 볼트 파일 바이트를 이 볼트의 같은 키 세대로 엽니다(`Unlocked::reopen`, KDF 없음). 다시 읽은 볼트 파일, `.bak`,
/// 스냅샷이 씁니다. 열지 못하면 `None`입니다.
pub(crate) fn reopen(unlocked: &Unlocked, bytes: &[u8]) -> Option<Unlocked> {
    let file = parse_file(bytes).ok()?;
    unlocked.reopen(&file, APP_VERSION).ok()
}

/// `next`를 저장하고, 성공하면 열린 볼트의 본문·기대 값을 바꿉니다. 실패하면 열린 볼트는 그대로입니다.
///
/// # Errors
///
/// 디스크 파일이 병합할 수 없게 바뀌었으면 `vault_changed`, 상한을 넘으면 `limit_exceeded`, 볼트 폴더가 링크로
/// 바뀌었으면 `vault_folder_unsafe`, 그 밖은 `save_failed`입니다.
pub(crate) fn save(
    dir: &VaultDir,
    open: &mut OpenVault,
    next: VaultBody,
) -> Result<Saved, CommandError> {
    set_aside_broken(dir, open)?;
    let retire = !open.body.legacy_keys().is_empty() && rotate::drop_ready(dir, open);
    let attempt = if retire {
        match save_as(dir, open, next.clone(), true) {
            // 버린 옛 키로 봉인된 블롭이 남았습니다. 옛 키를 버리기 전 본문으로 저장합니다(core 마지막 안전장치).
            Err(Failed::LegacyKeyInUse) => save_as(dir, open, next, false),
            other => other,
        }
    } else {
        save_as(dir, open, next, false)
    };
    attempt.map_err(|failed| match failed {
        Failed::Command(error) => error,
        Failed::LegacyKeyInUse => CommandError::SaveFailed,
    })
}

/// 깨진 `vault.passvault` 대신 `vault.bak`으로 열었으면(`OpenVault::set_aside`) 첫 저장 전에 그 깨진 파일을 다른 이름으로
/// 남깁니다. 그 뒤 저장은 파일이 없기를 기대하고 `.bak`은 그대로 둡니다.
fn set_aside_broken(dir: &VaultDir, open: &mut OpenVault) -> Result<(), CommandError> {
    if let Some(broken) = open.set_aside {
        let _ = set_aside_if(dir, broken)?;
        open.set_aside = None;
    }
    Ok(())
}

/// 디스크의 `vault.passvault`가 아직 `broken`(잠금 해제 때 깨졌다고 본 파일)이면 `set_aside_vault`로 다른 이름으로 남깁니다.
/// 파일이 없으면 아무것도 하지 않고, 다른 파일로 바뀌었으면 남기지 않습니다(다음 저장이 바뀐 파일로 다룸).
///
/// 남겼으면 `Some`이고, 안은 남긴 파일의 경로입니다(읽은 뒤 이름을 바꾸기 전에 파일이 사라졌으면 `None`).
///
/// # Errors
///
/// 읽거나 이름을 바꾸지 못하면 [`save_error`]입니다.
pub(crate) fn set_aside_if(
    dir: &VaultDir,
    broken: VaultStamp,
) -> Result<Option<Option<PathBuf>>, CommandError> {
    match dir.read_vault() {
        Ok(Some(bytes)) if VaultStamp::of(&bytes) == broken => {
            Ok(Some(dir.set_aside_vault().map_err(save_error)?))
        }
        Ok(_) => Ok(None),
        // 64MiB를 넘어 읽지 못한 파일은 깨졌다고 본 파일과 비교할 수 없어 남기지 않습니다.
        Err(CoreError::TooLarge { .. }) => Ok(None),
        Err(error) => Err(save_error(error)),
    }
}

/// [`save`]의 한 번 시도가 실패한 까닭.
enum Failed {
    Command(CommandError),
    /// 옛 키를 버린 본문인데 그 옛 키로 봉인된 블롭이 남았습니다(`blobs_with_dropped_keys`, core `LegacyKeyInUse`).
    LegacyKeyInUse,
}

impl From<CommandError> for Failed {
    fn from(error: CommandError) -> Self {
        Self::Command(error)
    }
}

/// `retire`이면 혼자 쓰는 볼트의 옛 키를 버리는 본문으로(`retire_legacy_solo`), 아니면 보통 정리로 저장합니다.
fn save_as(
    dir: &VaultDir,
    open: &mut OpenVault,
    mut next: VaultBody,
    retire: bool,
) -> Result<Saved, Failed> {
    next.raise_min_app_version(APP_VERSION);
    prepare(open, &mut next, retire)?;
    let mut json = checked_json(dir, open, &next)?;
    let mut absorbed = Absorbed::default();
    // 병합으로 헤더를 바꿨으면, 두 번째 저장이 실패할 때 되돌릴 앞의 헤더입니다(실패하면 열린 볼트는 그대로).
    let mut previous_header = None;
    let mut expected = open.expected;
    let mut result = dir.save_vault(&open.unlocked, &json, APP_VERSION, expected);
    if result == Err(CoreError::VaultFileChanged) {
        let before = open.unlocked.header.clone();
        let disk = dir.read_vault().map_err(save_error)?;
        absorbed = match merge_disk(dir, open, &mut next, disk) {
            Ok(absorbed) => absorbed,
            Err(Disk::Rejected(outcome, _)) if outcome.holds() => {
                hold(open, outcome);
                return Err(Failed::Command(CommandError::VaultChanged));
            }
            Err(Disk::Rejected(outcome, stamp)) => {
                set_aside(dir, open, outcome, stamp)?;
                Absorbed::default()
            }
            Err(Disk::Error(error)) => return Err(error.into()),
        };
        expected = absorbed.expected;
        // 병합 뒤 다시 만들기가 실패해도 열린 볼트는 그대로여야 하므로 헤더를 되돌립니다.
        let rebuilt = prepare(open, &mut next, retire)
            .map_err(Failed::from)
            .and_then(|()| checked_json(dir, open, &next));
        match rebuilt {
            Ok(merged_json) => json = merged_json,
            Err(error) => {
                open.unlocked.header = before;
                return Err(error);
            }
        }
        previous_header = Some(before);
        result = dir.save_vault(&open.unlocked, &json, APP_VERSION, expected);
    }
    let written = match result {
        Ok(stamp) => Ok(stamp),
        Err(CoreError::VaultFileChanged) => Err(Failed::Command(CommandError::VaultChanged)),
        Err(CoreError::LegacyKeyInUse) => Err(Failed::LegacyKeyInUse),
        Err(error) => written_anyway(dir, &open.unlocked, &json, expected)
            .ok_or_else(|| Failed::Command(save_error(error))),
    };
    let stamp = match written {
        Ok(stamp) => stamp,
        Err(error) => {
            if let Some(header) = previous_header {
                open.unlocked.header = header;
            }
            return Err(error);
        }
    };
    open.unlocked.body = json;
    open.body = next;
    open.expected = Some(stamp);
    write_device(dir, open);
    if let Some(outcome) = absorbed.outcome() {
        external::note(open, outcome);
    }
    Ok(Saved {
        merged: absorbed.merged(),
        header_change: absorbed.header_change,
    })
}

/// 저장할 본문에 이 설치의 설정 기록을 넣고 혼자 쓰는 볼트를 정리합니다.
/// 확인 벡터는 지난번에 읽었거나 쓴 본문(`open.body`)의 `clock`입니다. 설치를 아직 정하지 않았으면(테스트의
/// 직접 저장) 아무것도 하지 않습니다.
///
/// 병합한 디스크 파일에 이 설치의 더 높은 기록이 있으면(같은 설치 ID로 쓴 다른 사본: 앱 둘, 설치 ID 복제)
/// `vault_changed`입니다. 낮은 카운터의 `device.json`을 쓰지 않습니다.
fn prepare(open: &OpenVault, next: &mut VaultBody, retire: bool) -> Result<(), CommandError> {
    let InstallState::Resolved(install) = &open.install else {
        return Ok(());
    };
    if install.unwritten {
        next.record_settings(install.id, install.current.record())
            .map_err(merge_error)?;
    }
    let saved = open.body.clock();
    if retire {
        next.retire_legacy_solo(install.id, saved)
    } else {
        next.collect_solo(install.id, saved)
    }
    .map_err(|_| CommandError::SaveFailed)?;
    Ok(())
}

/// 저장할 본문 JSON입니다. 열린 본문에 있던 옛 키를 버린 본문이면(옛 키가 실제로 줄었는지로 판단) 그
/// 옛 키로 봉인된 블롭이 없는지 먼저 봅니다(`blobs_with_dropped_keys`). 남았거나
/// 확인하지 못하면 `LegacyKeyInUse`이고 [`save`]가 옛 키를 버리지 않은 본문으로 다시 저장합니다.
fn checked_json(dir: &VaultDir, open: &OpenVault, next: &VaultBody) -> Result<SecretBytes, Failed> {
    let json = body_json(next)?;
    if next.legacy_keys().len() < open.body.legacy_keys().len()
        && !dir
            .blobs_with_dropped_keys(&open.unlocked, &json)
            .is_ok_and(|blobs| blobs.is_empty())
    {
        return Err(Failed::LegacyKeyInUse);
    }
    Ok(json)
}

/// 본문을 저장한 뒤 `device.json`을 씁니다. 쓰지 못하면 기록을 남겨 다음
/// 저장이 다시 씁니다. 그 사이 잠기거나 꺼지면 다음 잠금 해제가 되돌리기(새 설치면 파일 없음)로 보고 기본값을 씁니다.
fn write_device(dir: &VaultDir, open: &mut OpenVault) {
    if let InstallState::Resolved(install) = &mut open.install
        && install.unwritten
        && dir.write_device(&install.current).is_ok()
    {
        install.unwritten = false;
        install.disk_key = Some(install.current.key_ref());
    }
}

/// 저장이 실패한 뒤(이름 바꾸기 뒤 오류로 쓰였는지 판단하지 못했을 수 있음) 다음 쓰기 전에 부릅니다. 디스크 파일이
/// 지난번에 읽었거나 쓴 파일과 다르면 같은 볼트·키 세대일 때 열린 본문에 병합하고 그 파일을 기대 값으로 둡니다. 그래서
/// 다음 쓰기의 도트가 디스크에 이미 쓰인 도트 뒤에서 시작합니다(같은 도트에 다른 내용을 써 설치 ID 복제로 거부되지
/// 않음). 같으면 아무것도 하지 않습니다. 받아들일 수 없는 파일은 남기지 않고 `vault_changed`입니다([`merge_disk`]).
/// 이 볼트의 더 새 상태일 수 있는 파일이면 [`save_as`]처럼 알립니다(저장이 멈춘 동안 쓰기는 늘 이 길로 옴).
///
/// 병합으로 헤더를 받았는데 본문 JSON을 만들지 못하면 헤더를 되돌립니다. 받은 헤더의 변경(다른
/// 기기의 비밀번호 변경)은 버리지 않고 알림(`Outcome::MergedPassword`)으로 둡니다.
///
/// # Errors
///
/// [`merge_disk`]와 같습니다. 실패하면 열린 볼트는 그대로입니다.
pub(crate) fn catch_up(dir: &VaultDir, open: &mut OpenVault) -> Result<(), CommandError> {
    let Some(bytes) = dir.read_vault().map_err(save_error)? else {
        return Ok(());
    };
    if Some(VaultStamp::of(&bytes)) == open.expected {
        return Ok(());
    }
    let before = open.unlocked.header.clone();
    let mut body = open.body.clone();
    let absorbed = match merge_disk(dir, open, &mut body, Some(bytes)) {
        Ok(absorbed) => absorbed,
        Err(Disk::Rejected(outcome, _)) => {
            if outcome.holds() {
                hold(open, outcome);
            }
            return Err(CommandError::VaultChanged);
        }
        Err(Disk::Error(error)) => return Err(error),
    };
    open.unlocked.body = body_json(&body).inspect_err(|_| open.unlocked.header = before)?;
    open.body = body;
    open.expected = absorbed.expected;
    if let Some(outcome) = absorbed.outcome() {
        external::note(open, outcome);
    }
    Ok(())
}

/// `save_vault`가 `Err`인데 디스크 파일이 우리가 쓰려던 본문이면(이름 바꾸기 뒤의 단계가 실패함) 그 파일의
/// `VaultStamp`입니다. 기대한 옛 파일 그대로거나 열지 못하거나 본문이 다르면 `None`입니다. 풀어 낸 본문은 우리가 봉인한
/// JSON 그대로이므로 해석하지 않고 바이트로 비교합니다.
pub(crate) fn written_anyway(
    dir: &VaultDir,
    unlocked: &Unlocked,
    json: &SecretBytes,
    expected: Option<VaultStamp>,
) -> Option<VaultStamp> {
    let bytes = dir.read_vault().ok()??;
    let stamp = VaultStamp::of(&bytes);
    if Some(stamp) == expected {
        return None;
    }
    let disk = reopen(unlocked, &bytes)?;
    let same = disk.body.expose(|disk| json.expose(|ours| disk == ours));
    same.then_some(stamp)
}

/// 바뀐 디스크 파일을 받아들인 결과([`merge_disk`]).
#[derive(Default)]
struct Absorbed {
    /// 다음 저장이 기대할 디스크 파일. 병합했으면 그 파일이고, 파일이 없었거나 다른 이름으로 남겼으면 `None`입니다.
    expected: Option<VaultStamp>,
    /// 병합한 디스크 파일의 헤더가 이겨 바뀐 것.
    header_change: Option<HeaderChange>,
}

impl Absorbed {
    /// 병합했습니다(병합했을 때만 기대 값이 그 파일).
    fn merged(&self) -> bool {
        self.expected.is_some()
    }

    /// 병합했으면 저장이 성공한 뒤 둘 알림입니다.
    fn outcome(&self) -> Option<Outcome> {
        self.merged().then(|| {
            if self.header_change == Some(HeaderChange::PasswordReplaced) {
                Outcome::MergedPassword
            } else {
                Outcome::Merged
            }
        })
    }
}

/// 디스크 파일을 받아들이지 못한 까닭: 남기고 알릴 것(이 볼트의 내용으로 받아들일 수 없음, 그 파일의 `VaultStamp`)과
/// 그 밖의 오류.
enum Disk {
    Rejected(Outcome, VaultStamp),
    Error(CommandError),
}

impl From<CommandError> for Disk {
    fn from(error: CommandError) -> Self {
        Self::Error(error)
    }
}

/// 디스크 파일 바이트를 이 볼트의 같은 키 세대로 열고 본문을 해석합니다(KDF 없음). 받아들일 수 없는 파일(다른 볼트,
/// 옛 키 세대, 모르는 키 세대, 인증·해석 실패, 이 앱보다 새 버전)은 [`Disk::Rejected`]이고, 보호 메모리·난수처럼 파일과
/// 무관한 실패는 `save_failed`입니다.
fn open_disk(unlocked: &Unlocked, bytes: &[u8]) -> Result<(Unlocked, VaultBody), Outcome> {
    let file = parse_file(bytes).map_err(|_| Outcome::Unreadable)?;
    let theirs = unlocked
        .reopen(&file, APP_VERSION)
        .map_err(|error| match error {
            CoreError::VaultMismatch => Outcome::OtherVault,
            CoreError::OldKeyFromFile => Outcome::OldKey,
            CoreError::UnknownKey => Outcome::NewerKey,
            CoreError::AppTooOld { .. } => Outcome::AppTooOld,
            _ => Outcome::Unreadable,
        })?;
    let body = theirs
        .body
        .expose(VaultBody::from_json)
        .map_err(|_| Outcome::Unreadable)?;
    Ok((theirs, body))
}

/// 바뀐 디스크 파일 `disk`(다시 읽은 바이트, 없어졌으면 `None`)를 `next`에 병합하고, 다음 저장이 기대할 그 파일의 값과
/// 헤더가 바뀐 것을 돌려줍니다. 파일이 없어졌으면 병합할 것이 없고 기대 값은 `None`입니다(core: 파일이 없을
/// 때 `None`이면 씀).
///
/// - **병합 전 스냅샷**: 인증을 지난 파일과 병합한 뒤 받아들이기 전에, 지난번에 읽었거나 쓴 본문
///   (`unlocked.body`)을 `save_snapshot`으로 남깁니다. 남기지 못하면 `save_failed`이고 부른 쪽은 `next`를 버립니다.
/// - **헤더**는 `accept_header`로 고릅니다. 다른 기기가 바꾼 비밀번호(같은 키 세대, 높은 `generation`)를 이 저장이
///   되돌리지 않습니다. 다음 저장이 고른 헤더로 봉인해야 하므로 여기서 적용하고, 그 저장이 실패하면 부른 쪽이
///   되돌립니다.
/// - **받아들일 수 없는 파일**(다른 볼트, 옛 키 세대, 모르는 키 세대, 기준선 이전 사본, 인증·해석 실패, 이 앱보다 새
///   버전)은 [`Disk::Rejected`]이고 아무것도 바꾸지 않습니다. 남길지는 부른 쪽이 정합니다([`save_as`]는
///   [`set_aside`]로 남기되 이 볼트의 더 새 상태일 수 있는 파일(모르는 키 세대, 새 버전, `Outcome::holds`)은 남기지도
///   덮지도 않고 `vault_changed`, [`catch_up`]은 남기지 않음). 같은 설치 ID로 다르게 쓴 사본(복제, 옛 키 충돌)은 이 설치가 쓴
///   내용이 남은 파일일 수 있어 남기지 않고 `vault_changed`입니다.
///
/// # Errors
///
/// 위의 거부, 병합 결과가 상한을 넘으면 `limit_exceeded`, 보호 메모리·난수나 스냅샷 쓰기 실패는 `save_failed`입니다.
fn merge_disk(
    dir: &VaultDir,
    open: &mut OpenVault,
    next: &mut VaultBody,
    disk: Option<Vec<u8>>,
) -> Result<Absorbed, Disk> {
    let Some(bytes) = disk else {
        return Ok(Absorbed::default());
    };
    let stamp = VaultStamp::of(&bytes);
    let opened = open_disk(&open.unlocked, &bytes);
    drop(bytes);
    let (theirs, body) = opened.map_err(|outcome| Disk::Rejected(outcome, stamp))?;
    // 병합은 거부할 때 `next`를 바꾸지 않습니다(crdt `merge`).
    next.merge(&body).map_err(|error| match error {
        CrdtError::BeforeBaseline => Disk::Rejected(Outcome::Stale, stamp),
        other => Disk::Error(merge_error(other)),
    })?;
    dir.save_snapshot(&open.unlocked, &open.unlocked.body)
        .map_err(save_error)?;
    let change = open
        .unlocked
        .accept_header(&theirs.header)
        .map_err(|_| CommandError::VaultChanged)?;
    Ok(Absorbed {
        expected: Some(stamp),
        header_change: (change != HeaderChange::None).then_some(change),
    })
}

/// 받아들일 수 없는 디스크 파일(`stamp`)을 `set_aside_vault`로 다른 이름으로 남기고(지우거나 고치지 않음) 알림을 둡니다.
/// 다음 저장은 파일이 없기를 기대해 열린 볼트를 새 파일로 씁니다. 남긴 경로는
/// "항목 골라서 가져오기"(`restore_open_copy`)가 열도록 열린 볼트에 둡니다(`OpenVault::set_aside_copy`).
///
/// # Errors
///
/// 읽은 뒤 또 바뀌었으면 남기지 않고 `vault_changed`, 읽거나 이름을 바꾸지 못하면 [`save_error`]입니다.
fn set_aside(
    dir: &VaultDir,
    open: &mut OpenVault,
    outcome: Outcome,
    stamp: VaultStamp,
) -> Result<(), CommandError> {
    let Some(path) = set_aside_if(dir, stamp)? else {
        return Err(CommandError::VaultChanged);
    };
    open.set_aside_copy = path;
    external::note(open, outcome);
    open.expected = None;
    Ok(())
}

/// 이 볼트의 더 새 상태일 수 있는 디스크 파일(`Outcome::holds`)을 남기지도 덮지도 않고 알립니다. 그 파일이
/// 디스크에 있는 동안 저장마다 여기에 오므로, 같은 까닭을 이미 알렸으면 다시 알리지 않습니다(화면이 목록을 거듭 다시
/// 받지 않게).
fn hold(open: &mut OpenVault, outcome: Outcome) {
    if open.file_change.map(|change| change.outcome) != Some(outcome) {
        external::note(open, outcome);
    }
}

/// 이 설치의 ID입니다. 처음 부를 때 잠금 해제 때 확인한 `device.json`([`InstallState::Unresolved`])으로 정하고
/// 열린 볼트에 둡니다.
///
/// - 확인을 지난 파일: 그 설치 ID와 그 설정. 다음 저장이 파일의 기록을 본문에 남기고(이미 있으면 그대로) 파일을 다시
///   씁니다. 옛 키 세대로 확인을 지났으면 같은 카운터·설정을 지금 키로 다시 서명해 씁니다. 다이제스트는 키
///   세대와 무관하므로 본문 기록은 같습니다.
/// - 되돌리기·충돌로 거부된 파일(지금 키 세대 서명): 그 설치 ID로 "거부 뒤 회복"을 합니다. 기본값(빈 설정)을 카운터
///   `max(기록, 파일) + 1`로 서명해 다음 저장이 기록하고 `device.json`을 씁니다(본문 먼저).
/// - 없거나 믿을 수 없는 파일: 새 설치 ID와 기본값(카운터 1)의 `device.json`을 **여기서 먼저** 씁니다. 쓰지 못하면
///   `save_failed`이고 설치를 정하지 않습니다(본문에 새 설치 ID가 남지 않음). 본문에 기록이 없는 설치의 파일은 다음
///   잠금 해제에서 받아들여지므로 먼저 써도 되돌리기 감지를 잃지 않고, 저장 뒤 파일을 쓰기 전에 꺼져도 다음
///   실행이 같은 설치 ID를 씁니다.
/// - 읽지 못한 파일(I/O): 다시 읽습니다. 또 읽지 못하면 덮어쓰지 않고 `save_failed`입니다.
///
/// # Errors
///
/// `device.json`을 읽거나 쓰지 못하거나 난수·서명에 실패하면 `save_failed`, 볼트 폴더가 링크로 바뀌었으면
/// `vault_folder_unsafe`입니다.
pub(crate) fn install_id(dir: &VaultDir, open: &mut OpenVault) -> Result<InstallId, CommandError> {
    let device = match &mut open.install {
        InstallState::Resolved(install) => return Ok(install.id),
        InstallState::Unresolved(device) => device,
    };
    if matches!(device, DeviceFile::Unread) {
        *device = DeviceFile::read(dir, &open.unlocked, &open.body);
    }
    let keys = &open.unlocked.keys;
    let defaults = |id: &InstallId, counter| {
        keys.sign_settings(id, counter, &Settings::new())
            .map_err(save_error)
    };
    let (id, signed, disk_key) = match device {
        DeviceFile::Unread => return Err(CommandError::SaveFailed),
        DeviceFile::Verified(signed) if signed.key_ref() == keys.key_ref() => {
            (*signed.install_id(), signed.clone(), Some(signed.key_ref()))
        }
        DeviceFile::Verified(signed) => {
            let id = *signed.install_id();
            let resigned = keys
                .sign_settings(&id, signed.counter(), signed.settings())
                .map_err(save_error)?;
            (id, resigned, Some(signed.key_ref()))
        }
        DeviceFile::Rejected(signed) => {
            let id = *signed.install_id();
            let counter = SignedSettings::recovery_counter(
                Some(signed),
                open.body.device_settings().get(&id),
            )
            .map_err(save_error)?;
            // 거부된 파일의 서명은 확인을 지나지 않았으므로 "지금 키 세대로 쓰여 있음"으로 세지 않습니다. 새 서명을 실제로
            // 쓴 뒤에만 옛 키를 버릴 수 있습니다.
            (id, defaults(&id, counter)?, None)
        }
        DeviceFile::Missing | DeviceFile::Untrusted => {
            let id = InstallId::random().map_err(|_| CommandError::SaveFailed)?;
            let signed = defaults(&id, 1)?;
            dir.write_device(&signed).map_err(save_error)?;
            let disk_key = Some(signed.key_ref());
            (id, signed, disk_key)
        }
    };
    open.install = InstallState::Resolved(Install {
        id,
        current: signed,
        unwritten: true,
        disk_key,
    });
    Ok(id)
}

/// 정한 설치의 보안 설정을 `change`로 바꿔 카운터를 올려 서명하고, 다음 저장이 기록하고 `device.json`을 쓰게 둡니다.
/// 바꾸기 전 설정을 돌려줍니다. 저장이 실패하면 [`unstage_settings`]에 넘깁니다.
/// 카운터는 `max(지금 서명, 본문의 이 설치 기록) + 1`입니다. 모르는 키(다른 단계가 더한 키)는 그대로 둡니다.
///
/// # Errors
///
/// 설치를 아직 정하지 않았거나(먼저 [`install_id`]) 카운터·서명에 실패하면 `save_failed`입니다.
pub(crate) fn stage_settings(
    open: &mut OpenVault,
    change: impl FnOnce(&mut Settings) -> Result<(), CoreError>,
) -> Result<Settings, CommandError> {
    let InstallState::Resolved(install) = &mut open.install else {
        return Err(CommandError::SaveFailed);
    };
    let record = open
        .body
        .device_settings()
        .get(&install.id)
        .map_or(0, |record| record.counter);
    let counter = install
        .current
        .counter()
        .max(record)
        .checked_add(1)
        .ok_or(CommandError::SaveFailed)?;
    let previous = install.current.settings().clone();
    let mut settings = previous.clone();
    change(&mut settings).map_err(|_| CommandError::SaveFailed)?;
    install.sign(&open.unlocked.keys, counter, &settings)?;
    Ok(previous)
}

/// 저장이 실패한 설정 변경을 되돌립니다. 바꾸기 전 설정 `previous`를 카운터를 하나 더 올려 다시 서명합니다. 실패한
/// 저장이 실제로는 디스크에 쓰였더라도(이름 바꾸기 뒤 오류) 다음 저장의 기록이 그보다 높아 낮은 카운터로 되돌아가지
/// 않습니다(`SettingsStale` 없음). 서명에 실패하면 바꾼 서명을 그대로 둡니다(다음 저장이 그 설정을 씀).
pub(crate) fn unstage_settings(open: &mut OpenVault, previous: &Settings) {
    let InstallState::Resolved(install) = &mut open.install else {
        return;
    };
    if let Some(counter) = install.current.counter().checked_add(1) {
        let _ = install.sign(&open.unlocked.keys, counter, previous);
    }
}

/// 키 교체([`Unlocked::rotate`]) 뒤 첫 저장입니다. `next`는 새 키 세대의 잠금 해제
/// 상태(새 키와 헤더, `body`는 교체 전 본문)이고 `body`는 새 키 세대로 바꾼 본문(crdt `rekey`, `record_rotation`)
/// 입니다. `save_rotated_vault`로 쓰고(옛 키 세대의 `.bak`·스냅샷을 지움), 성공하면 열린 볼트를 새 키 세대로 바꿉니다.
/// 열린 볼트에 있던 옛 키 세대는 `next`로 옮겨지고 호출한 쪽이 버리면 지워집니다. 실패하면 열린 볼트는 그대로입니다.
///
/// 이 설치의 보안 설정은 같은 카운터·설정을 새 키로 다시 서명해 저장 뒤 `device.json`을 씁니다(다이제스트가 키
/// 세대와 무관하므로 본문 기록은 그대로). 쓰지 못하면 다음 잠금 해제가 옛 키 세대 파일을 확인한 뒤
/// 첫 저장에서 다시 서명합니다([`install_id`]).
///
/// # Errors
///
/// 디스크 파일이 기대와 다르면 `vault_changed`(병합하지 않음), 상한이면 `limit_exceeded`, 볼트 폴더가 링크면
/// `vault_folder_unsafe`, 그 밖은 `save_failed`입니다.
pub(crate) fn save_rotation(
    dir: &VaultDir,
    open: &mut OpenVault,
    next: &mut Unlocked,
    mut body: VaultBody,
) -> Result<VaultStamp, CommandError> {
    set_aside_broken(dir, open)?;
    body.raise_min_app_version(APP_VERSION);
    // 교체를 담은 저장은 옛 키를 버리지 않습니다(블롭을 아직 옮기지 않음). 버리기는 그다음 저장입니다.
    prepare(open, &mut body, false)?;
    let resigned = resign_for(open, next)?;
    let json = body_json(&body)?;
    let stamp = match dir.save_rotated_vault(next, &json, APP_VERSION, open.expected) {
        Ok(stamp) => stamp,
        Err(CoreError::VaultFileChanged) => return Err(CommandError::VaultChanged),
        Err(error) => {
            written_anyway(dir, next, &json, open.expected).ok_or_else(|| save_error(error))?
        }
    };
    adopt_rotation(dir, open, next, json, body, stamp, resigned);
    Ok(stamp)
}

/// 이 설치의 보안 설정을 같은 카운터·설정으로 새 키 세대 `next`가 다시 서명한 것입니다(설치를 아직 정하지 않았으면
/// `None`).
fn resign_for(open: &OpenVault, next: &Unlocked) -> Result<Option<SignedSettings>, CommandError> {
    match &open.install {
        InstallState::Resolved(install) => next
            .keys
            .sign_settings(
                &install.id,
                install.current.counter(),
                install.current.settings(),
            )
            .map(Some)
            .map_err(save_error),
        InstallState::Unresolved(_) => Ok(None),
    }
}

/// 디스크에 쓴 키 교체를 열린 볼트에 들입니다: 새 키 세대로 바꾸고(옛 키 세대는 `next`로 옮겨짐) 본문·기대 값을 두고,
/// 다시 서명한 보안 설정의 `device.json`을 씁니다.
fn adopt_rotation(
    dir: &VaultDir,
    open: &mut OpenVault,
    next: &mut Unlocked,
    json: SecretBytes,
    body: VaultBody,
    stamp: VaultStamp,
    resigned: Option<SignedSettings>,
) {
    std::mem::swap(&mut open.unlocked, next);
    open.unlocked.body = json;
    open.body = body;
    open.expected = Some(stamp);
    if let (InstallState::Resolved(install), Some(signed)) = (&mut open.install, resigned) {
        install.set(signed);
    }
    write_device(dir, open);
}

/// 판단하지 못한 채 실패한 키 교체 저장(이름 바꾸기 뒤 오류에 다시 읽기마저 실패함) 뒤, 디스크 파일이 이미 그 교체의 새
/// 키 세대 파일이면 교체를 마칩니다. 새 키 세대의 키는 `next`(확인을 기다리는 교체)에만 있으므로, 그
/// 키로 열리는 파일은 이 교체의 저장이 쓴 파일입니다. 마쳤으면 그 파일의 `VaultStamp`이고, 아니면(파일이 옛 키 세대
/// 그대로이거나 없거나 열지 못함) `None`이고 열린 볼트는 그대로입니다.
///
/// # Errors
///
/// 다시 서명하지 못하면 [`save_error`]입니다.
pub(crate) fn rotation_written(
    dir: &VaultDir,
    open: &mut OpenVault,
    next: &mut Unlocked,
) -> Result<Option<VaultStamp>, CommandError> {
    let Ok(Some(bytes)) = dir.read_vault() else {
        return Ok(None);
    };
    let stamp = VaultStamp::of(&bytes);
    if Some(stamp) == open.expected {
        return Ok(None);
    }
    let Some(mut disk) = reopen(next, &bytes) else {
        return Ok(None);
    };
    drop(bytes);
    let Ok(body) = disk.body.expose(VaultBody::from_json) else {
        return Ok(None);
    };
    let resigned = resign_for(open, next)?;
    let json = std::mem::replace(&mut disk.body, SecretBytes::zeroed(0));
    adopt_rotation(dir, open, next, json, body, stamp, resigned);
    Ok(Some(stamp))
}

/// 첨부 평문을 새 블롭 ID로 봉인해 `blobs/`에 씁니다. 본문보다 먼저 씁니다(본문이 없는 블롭을 가리키지 않게). 저장이
/// 실패하면 이 블롭은 참조가 없어 다음 저장 뒤 [`cleanup_blobs`]가 지웁니다.
pub(crate) fn write_blob(
    dir: &VaultDir,
    open: &OpenVault,
    plain: &SecretBytes,
) -> Result<BlobId, CommandError> {
    let id = BlobId::random().map_err(|_| CommandError::SaveFailed)?;
    let file = open
        .unlocked
        .keys
        .seal_blob(&id, plain)
        .map_err(save_error)?;
    dir.write_blob(&id, &file).map_err(save_error)?;
    Ok(id)
}

/// 저장한 뒤 참조가 없는 블롭을 지우고([`cleanup_blobs`]), 지운 블롭은 열 수 없는 첨부 목록에서도 잊습니다.
/// 정리 실패는 저장 결과와 무관합니다.
pub(crate) fn cleanup(dir: &VaultDir, open: &mut OpenVault) {
    if cleanup_blobs(dir, open).is_some_and(|removed| removed > 0) {
        open.blobs.forget_missing(dir);
    }
}

/// 다른 파일(`.bak`, 스냅샷)의 본문이 참조하는 블롭을 `into`에 더합니다. 열지 못하면 `None`입니다.
fn file_refs(open: &OpenVault, bytes: &[u8], into: &mut BTreeSet<BlobId>) -> Option<()> {
    let reopened = reopen(&open.unlocked, bytes)?;
    let body = reopened.body.expose(VaultBody::from_json).ok()?;
    edit::blob_refs(&reopened.keys, &body, into)
}

/// 어느 것도 참조하지 않는 블롭을 지우고 지운 수를 돌려줍니다. 지금 본문이 모든 블롭을
/// 참조하면 바로 끝납니다(대부분의 저장). 아니면 `.bak`과 남은 스냅샷의 파일 칸도 모두 열어 참조를 모으고, 하나라도
/// 열지 못하면(옛 키 세대 스냅샷, 깨진 `.bak`) 아무것도 지우지 않고 `None`입니다. 저장이 성공한 뒤 부르고, 실패해도
/// 저장 결과에 영향을 주지 않습니다.
///
/// 디스크의 지금 볼트 파일도 봅니다. 저장한 뒤 다른 기기의 볼트 폴더를 복사해 오는 중이면 `blobs/`가
/// `vault.passvault`보다 먼저 올 수 있습니다. 디스크 파일이 이 저장이 쓴 파일이 아니면 그 파일의 참조도 더하고, 열지
/// 못하거나 없어졌으면(아직 복사 중, 다른 볼트) 아무것도 지우지 않습니다. 그 파일은 감시나 다음 저장이 병합하거나
/// 남깁니다.
///
/// 볼트 폴더에 다른 이름으로 남긴 파일(`vault.rejected-*`, `set_aside_vault`)이 하나라도 있으면 아무것도 지우지 않고
/// `None`입니다. 남긴 파일은 다른 볼트·옛 키 세대처럼 대개 열 수 없고, 그 첨부는 함께 복사된 `blobs/`에만
/// 있으며, "항목을 골라서 가져오기"가 그 파일을 열 때 필요합니다. 앱은 남긴 파일을 지우지 않으므로, 정리는
/// 사용자가 남긴 파일을 모두 옮기거나 지운 뒤의 저장에서 다시 합니다.
///
/// 지운 블롭을 다시 참조하는 저장은 없습니다. 저장은 새 첨부마다 새 블롭 ID를 쓰기 때문입니다.
pub(crate) fn cleanup_blobs(dir: &VaultDir, open: &OpenVault) -> Option<usize> {
    let ids = dir.blob_ids().ok()?;
    let mut referenced = BTreeSet::new();
    edit::blob_refs(&open.unlocked.keys, &open.body, &mut referenced)?;
    if ids.iter().all(|id| referenced.contains(id)) {
        return Some(0);
    }
    if has_set_aside(dir)? {
        return None;
    }
    match dir.read_vault().ok()? {
        Some(disk) if Some(VaultStamp::of(&disk)) != open.expected => {
            file_refs(open, &disk, &mut referenced)?;
        }
        Some(_) => {}
        None => return None,
    }
    if let Some(bak) = dir.read_backup().ok()? {
        file_refs(open, &bak, &mut referenced)?;
    }
    for snapshot in dir.snapshots().ok()? {
        if let Some(bytes) = dir.read_snapshot(&snapshot).ok()? {
            file_refs(open, &bytes, &mut referenced)?;
        }
    }
    let mut removed = 0;
    for id in ids.iter().filter(|id| !referenced.contains(id)) {
        if dir.remove_blob(id).ok()? {
            removed += 1;
        }
    }
    Some(removed)
}

/// 볼트 폴더에 다른 이름으로 남긴 파일(`vault.rejected-<…>.passvault`)이 있는지 봅니다. 폴더를 읽지 못하면 `None`입니다
/// (부른 쪽은 아무것도 지우지 않음). 이름만 보고 내용은 읽지 않습니다.
fn has_set_aside(dir: &VaultDir) -> Option<bool> {
    for entry in std::fs::read_dir(dir.path()).ok()? {
        let name = entry.ok()?.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("vault.rejected-") && name.ends_with(".passvault") {
            return Some(true);
        }
    }
    Some(false)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::Instant;

    use passvault_core::{EntryId, SettingValue};
    use passvault_crdt::{EntryKind, paths};

    use super::*;
    use crate::edit::Writer;
    use crate::test_support::{created, unlock};
    use crate::unlock::{AUTO_LOCK_KEY, DEFAULT_AUTO_LOCK_SECS};

    const NOW: u64 = 1_765_152_000;

    /// 열린 본문 사본에 `me`로 항목 하나를 만든 본문.
    fn with_entry(open: &OpenVault, me: InstallId, id: EntryId) -> VaultBody {
        let mut next = open.body.clone();
        let hasher = open.unlocked.keys.content_hasher();
        next.create_entry(id, EntryKind::Login, me, NOW, &hasher)
            .unwrap();
        next
    }

    /// 열린 본문 사본에서 항목 `id`의 제목을 고친 본문.
    fn retitled(open: &OpenVault, me: InstallId, id: EntryId, title: &str) -> VaultBody {
        let mut next = open.body.clone();
        let dot = next.next_dot(me).unwrap();
        let hasher = open.unlocked.keys.content_hasher();
        next.set_text(id, &paths::title(), dot, title, NOW, &hasher)
            .unwrap();
        next
    }

    /// 잠금 해제 때 `device.json`이 확인을 지났는지.
    fn verified(open: &OpenVault) -> bool {
        matches!(
            open.install,
            InstallState::Unresolved(DeviceFile::Verified(_))
        )
    }

    fn device_path(dir: &VaultDir) -> std::path::PathBuf {
        dir.path().join("device.json")
    }

    fn vault_path(dir: &VaultDir) -> std::path::PathBuf {
        dir.path().join("vault.passvault")
    }

    /// 새 설치는 `device.json`을 본문보다 먼저 씁니다. 그래서 본문을 저장하지 못하거나 저장 뒤 끝나도 다음 실행이 같은
    /// 설치 ID를 쓰고, 혼자 쓰는 볼트의 정리가 멈추지 않습니다.
    #[test]
    fn new_install_writes_the_device_file_before_the_body() {
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        assert!(matches!(
            open.install,
            InstallState::Unresolved(DeviceFile::Missing)
        ));
        let me = install_id(&dir, &mut open).unwrap();
        let signed = dir.read_device().unwrap().unwrap();
        assert_eq!((signed.install_id(), signed.counter()), (&me, 1));
        assert_eq!(signed.settings(), &Settings::new());

        // 본문을 저장하지 못해도(볼트 파일 자리가 폴더로 바뀜) 본문에는 아무것도 남지 않습니다.
        let good = fs::read(vault_path(&dir)).unwrap();
        fs::remove_file(vault_path(&dir)).unwrap();
        fs::create_dir(vault_path(&dir)).unwrap();
        let next = with_entry(&open, me, EntryId::random().unwrap());
        assert_eq!(
            save(&dir, &mut open, next),
            Err(CommandError::VaultFolderUnsafe)
        );
        assert!(open.body.device_settings().is_empty());
        fs::remove_dir(vault_path(&dir)).unwrap();
        fs::write(vault_path(&dir), &good).unwrap();

        // 본문을 저장한 뒤 다시 쓰기 전에 끝난 것과 같습니다: 다시 열면 같은 설치 ID입니다.
        let gone = EntryId::random().unwrap();
        let next = with_entry(&open, me, gone);
        save(&dir, &mut open, next).unwrap();
        assert_eq!(open.body.device_settings().get(&me), Some(&signed.record()));
        drop(open);
        let mut open = unlock(&dir);
        assert!(verified(&open));
        assert_eq!(install_id(&dir, &mut open).unwrap(), me);
        assert_eq!(dir.read_device().unwrap().unwrap(), signed);

        // 설치가 하나뿐이라 정리가 계속됩니다.
        let mut next = open.body.clone();
        next.delete_entry(gone, me, &open.unlocked.keys.content_hasher())
            .unwrap();
        save(&dir, &mut open, next).unwrap();
        let next = with_entry(&open, me, EntryId::random().unwrap());
        save(&dir, &mut open, next).unwrap();
        assert_eq!(open.body.tombstones().count(), 0);
        assert_eq!(
            open.body
                .clock()
                .iter()
                .map(|(i, _)| *i)
                .collect::<Vec<_>>(),
            [me]
        );
    }

    /// 새 설치의 `device.json`을 쓰지 못하면 그 쓰기는 `save_failed`이고 설치를 정하지 않습니다(본문에 새 설치 ID가
    /// 남지 않음).
    #[cfg(unix)]
    #[test]
    fn new_install_fails_when_the_device_file_cannot_be_written() {
        use std::os::unix::fs::PermissionsExt;

        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let mode = |m| fs::set_permissions(dir.path(), fs::Permissions::from_mode(m));
        mode(0o500).unwrap();
        if fs::write(dir.path().join("probe"), b"").is_ok() {
            // 권한을 보지 않는 사용자(root)에서는 이 경우를 만들 수 없습니다.
            mode(0o700).unwrap();
            return;
        }
        let failed = install_id(&dir, &mut open);
        mode(0o700).unwrap();
        assert_eq!(failed, Err(CommandError::SaveFailed));
        assert!(matches!(
            open.install,
            InstallState::Unresolved(DeviceFile::Missing)
        ));
        assert!(dir.read_device().unwrap().is_none());
        let me = install_id(&dir, &mut open).unwrap();
        assert_eq!(dir.read_device().unwrap().unwrap().install_id(), &me);
    }

    /// 옛 키 세대로 확인을 지난 `device.json`은 첫 저장 뒤 같은 카운터·설정을 지금 키로 다시 서명해 씁니다.
    #[test]
    fn old_generation_device_file_is_signed_again_with_the_current_key() {
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let me = install_id(&dir, &mut open).unwrap();
        let next = with_entry(&open, me, EntryId::random().unwrap());
        save(&dir, &mut open, next).unwrap();
        let before = dir.read_device().unwrap().unwrap();

        // 키 교체: 본문을 새 키로 바꾸고 물러난 키를 기록한 뒤 `save_rotated_vault`로 씁니다.
        let old = open.unlocked.keys.key_ref();
        let master = passvault_core::MasterPassword::new(crate::test_support::secret(
            crate::test_support::MASTER,
        ))
        .unwrap();
        let (mut rekeyer, _recovery) = open
            .unlocked
            .rotate(&master, passvault_core::KdfParams::INSECURE_TEST_COST)
            .unwrap();
        let mut body = open.body.clone();
        assert!(body.rekey(&mut rekeyer).unwrap().is_empty());
        let retired = rekeyer.retired_key().unwrap().to_sealed().unwrap();
        body.record_rotation(old.key_id, old.epoch, retired, me)
            .unwrap();
        let json = body_json(&body).unwrap();
        dir.save_rotated_vault(&open.unlocked, &json, APP_VERSION, open.expected)
            .unwrap();

        let mut open = unlock(&dir);
        assert!(verified(&open));
        assert_ne!(before.key_ref(), open.unlocked.keys.key_ref());
        assert_eq!(install_id(&dir, &mut open).unwrap(), me);
        let next = with_entry(&open, me, EntryId::random().unwrap());
        save(&dir, &mut open, next).unwrap();
        let after = dir.read_device().unwrap().unwrap();
        assert_eq!(after.key_ref(), open.unlocked.keys.key_ref());
        assert_eq!(
            (after.install_id(), after.counter(), after.settings()),
            (&me, before.counter(), before.settings())
        );
        assert_eq!(after.record(), before.record());
        assert!(verified(&unlock(&dir)));
    }

    /// 키 없이 고친 `device.json`의 설치 ID는 쓰지 않고 새 설치 ID로 바꿔 씁니다.
    #[test]
    fn untrusted_device_file_is_replaced_with_a_new_install() {
        let (_tmp, dir) = created();
        let open = unlock(&dir);
        let stranger = InstallId::random().unwrap();
        let signed = open
            .unlocked
            .keys
            .sign_settings(&stranger, 1, &Settings::new())
            .unwrap();
        dir.write_device(&signed).unwrap();
        let text = fs::read_to_string(device_path(&dir)).unwrap();
        let forged = text.replace("\"settings_counter\":1", "\"settings_counter\":2");
        assert_ne!(forged, text);
        fs::write(device_path(&dir), forged).unwrap();

        let mut open = unlock(&dir);
        assert!(matches!(
            open.install,
            InstallState::Unresolved(DeviceFile::Untrusted)
        ));
        let me = install_id(&dir, &mut open).unwrap();
        assert_ne!(me, stranger);
        let next = with_entry(&open, me, EntryId::random().unwrap());
        save(&dir, &mut open, next).unwrap();
        assert_eq!(dir.read_device().unwrap().unwrap().install_id(), &me);
        assert!(verified(&unlock(&dir)));
    }

    /// 같은 설치의 옛 `device.json`으로 되돌리면 잠금 해제가 거부하고(기본값), 첫 저장이 그 설치 ID로 "거부 뒤 회복"을
    /// 합니다: 기본값을 카운터 `max + 1`로 기록하고 `device.json`을 씁니다.
    #[test]
    fn rolled_back_device_file_keeps_the_install_and_recovers() {
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let me = install_id(&dir, &mut open).unwrap();
        let next = with_entry(&open, me, EntryId::random().unwrap());
        save(&dir, &mut open, next).unwrap();
        let old = fs::read(device_path(&dir)).unwrap();

        // 설정을 바꿈: 카운터 2를 본문에 기록해 저장한 뒤 device.json을 씁니다.
        let mut settings = Settings::new();
        settings
            .insert(AUTO_LOCK_KEY, SettingValue::Uint(300))
            .unwrap();
        let changed = open.unlocked.keys.sign_settings(&me, 2, &settings).unwrap();
        let mut next = open.body.clone();
        next.record_settings(me, changed.record()).unwrap();
        save(&dir, &mut open, next).unwrap();
        dir.write_device(&changed).unwrap();
        assert_eq!(unlock(&dir).auto_lock_secs, 300);

        fs::write(device_path(&dir), &old).unwrap();
        let mut open = unlock(&dir);
        assert!(matches!(
            open.install,
            InstallState::Unresolved(DeviceFile::Rejected(_))
        ));
        assert_eq!(open.auto_lock_secs, DEFAULT_AUTO_LOCK_SECS);
        assert_eq!(install_id(&dir, &mut open).unwrap(), me);
        // 거부된 파일의 서명은 "지금 키 세대로 쓰여 있음"으로 세지 않고, 새 서명을 쓴 뒤에만 셉니다.
        assert!(!open.install.device_current(&open.unlocked.keys));
        let next = with_entry(&open, me, EntryId::random().unwrap());
        save(&dir, &mut open, next).unwrap();
        assert!(open.install.device_current(&open.unlocked.keys));
        let signed = dir.read_device().unwrap().unwrap();
        assert_eq!((signed.install_id(), signed.counter()), (&me, 3));
        assert_eq!(signed.settings(), &Settings::new());
        assert_eq!(open.body.device_settings().get(&me), Some(&signed.record()));
        assert!(verified(&unlock(&dir)));
    }

    /// 병합한 디스크 파일에 이 설치의 더 높은 기록이 있으면(같은 설치 ID로 쓴 다른 사본) 쓰지 않고 `vault_changed`이며,
    /// 병합으로 받은 헤더도 되돌립니다(열린 볼트는 그대로).
    #[test]
    fn higher_record_on_disk_refuses_and_keeps_header() {
        let (_tmp, dir) = created();
        let mut ours = unlock(&dir);
        let me = install_id(&dir, &mut ours).unwrap();
        let original = ours.unlocked.header.clone();
        let body = ours.body.clone();
        let device = dir.read_device().unwrap().unwrap();

        // 같은 설치 ID로 쓴 다른 사본: 비밀번호를 바꾸고 이 설치의 기록을 카운터 5로 저장했습니다.
        let mut theirs = unlock(&dir);
        let master = passvault_core::MasterPassword::new(crate::test_support::secret(
            "test-new-master-0002",
        ))
        .unwrap();
        theirs
            .unlocked
            .change_password(&master, passvault_core::KdfParams::INSECURE_TEST_COST)
            .unwrap();
        let signed = theirs
            .unlocked
            .keys
            .sign_settings(&me, 5, &Settings::new())
            .unwrap();
        let mut next = theirs.body.clone();
        next.record_settings(me, signed.record()).unwrap();
        let json = body_json(&next).unwrap();
        dir.save_vault(&theirs.unlocked, &json, APP_VERSION, theirs.expected)
            .unwrap();

        let next = with_entry(&ours, me, EntryId::random().unwrap());
        assert_eq!(save(&dir, &mut ours, next), Err(CommandError::VaultChanged));
        assert_eq!(ours.unlocked.header, original);
        assert!(ours.body == body);
        // 낮은 카운터의 device.json을 다시 쓰지 않습니다(첫 쓰기 전에 쓴 카운터 1 파일 그대로).
        assert_eq!(dir.read_device().unwrap().unwrap(), device);
    }

    /// 읽지 못한(I/O) `device.json`은 덮어쓰지 않고, 새 설치 ID를 만들지 않습니다.
    #[cfg(unix)]
    #[test]
    fn unreadable_device_file_is_not_overwritten() {
        use std::os::unix::fs::PermissionsExt;

        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let me = install_id(&dir, &mut open).unwrap();
        let next = with_entry(&open, me, EntryId::random().unwrap());
        save(&dir, &mut open, next).unwrap();
        let bytes = fs::read(device_path(&dir)).unwrap();
        let mode = |m| fs::set_permissions(device_path(&dir), fs::Permissions::from_mode(m));
        mode(0o000).unwrap();
        if fs::File::open(device_path(&dir)).is_ok() {
            // 권한을 보지 않는 사용자(root)에서는 이 경우를 만들 수 없습니다.
            mode(0o600).unwrap();
            return;
        }
        let mut open = unlock(&dir);
        assert!(matches!(
            open.install,
            InstallState::Unresolved(DeviceFile::Unread)
        ));
        assert_eq!(install_id(&dir, &mut open), Err(CommandError::SaveFailed));
        assert!(matches!(open.install, InstallState::Unresolved(_)));
        mode(0o600).unwrap();
        assert_eq!(fs::read(device_path(&dir)).unwrap(), bytes);
        // 다시 읽을 수 있으면 그 파일의 설치 ID입니다.
        assert_eq!(install_id(&dir, &mut open).unwrap(), me);
        assert!(matches!(open.install, InstallState::Resolved(_)));
    }

    /// 혼자 쓰는 볼트는 저장할 때 정리되고(저장 한 번 늦게), 직전 저장(`.bak`)은 병합할 수 있으며, 정리 전 백업을
    /// 되돌리면 병합하지 않고 `vault_changed`입니다.
    #[test]
    fn solo_vault_collects_deleted_entries_on_save() {
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let me = install_id(&dir, &mut open).unwrap();
        let (gone, kept) = (EntryId::random().unwrap(), EntryId::random().unwrap());
        let next = with_entry(&open, me, gone);
        save(&dir, &mut open, next).unwrap();
        let before_delete = fs::read(vault_path(&dir)).unwrap();

        let mut next = open.body.clone();
        next.delete_entry(gone, me, &open.unlocked.keys.content_hasher())
            .unwrap();
        save(&dir, &mut open, next).unwrap();
        assert_eq!(open.body.tombstones().count(), 1);
        let next = with_entry(&open, me, kept);
        save(&dir, &mut open, next).unwrap();
        assert_eq!(open.body.tombstones().count(), 0);
        assert_eq!(open.body.all_entries().count(), 1);
        assert_eq!(open.body.acks().keys().collect::<Vec<_>>(), [&me]);
        assert!(!open.body.gc_baseline().is_empty());

        // 직전 저장(.bak)은 기준선을 덮습니다.
        let bak = dir.read_backup().unwrap().unwrap();
        let previous = reopen(&open.unlocked, &bak).unwrap();
        let previous = previous.body.expose(VaultBody::from_json).unwrap();
        let mut merged = open.body.clone();
        merged.merge(&previous).unwrap();
        assert!(merged == open.body);

        // 정리 전 백업을 되돌리면 병합하지 않고 그 파일을 다른 이름으로 남긴 뒤 열린 볼트로 씁니다(오래된 사본).
        fs::write(vault_path(&dir), &before_delete).unwrap();
        let added = EntryId::random().unwrap();
        let next = with_entry(&open, me, added);
        let saved = save(&dir, &mut open, next).unwrap();
        assert!(!saved.merged);
        assert_eq!(
            open.file_change.map(|change| change.outcome),
            Some(Outcome::Stale)
        );
        assert!(open.body.entry(&added).is_some() && open.body.entry(&gone).is_none());
        let aside = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.to_string_lossy().contains("vault.rejected-"))
            .unwrap();
        assert_eq!(fs::read(aside).unwrap(), before_delete);
    }

    /// 저장 비용: 항목 2만 개(공개 칸 셋, 태그 둘, 비밀 칸 하나) 볼트에서 본문 사본, JSON,
    /// `save_vault`, 다시 해석, 대량 삭제, 혼자 쓰는 볼트의 정리(`collect_solo`)를 잽니다.
    ///
    /// `cargo test --release -p passvault-app --lib save::tests::save_cost -- --ignored --nocapture`
    #[test]
    #[ignore = "측정용(최적화 빌드로 따로 돌림)"]
    #[allow(clippy::print_stdout, reason = "잰 시간을 출력함")]
    fn save_cost() {
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let install = install_id(&dir, &mut open).unwrap();
        let mut body = open.body.clone();
        let mut ids = Vec::new();
        let started = Instant::now();
        let w = Writer {
            keys: &open.unlocked.keys,
            install,
            now: NOW,
        };
        for n in 0..20_000 {
            let id = EntryId::random().unwrap();
            body.create_entry(
                id,
                EntryKind::Login,
                w.install,
                w.now,
                &w.keys.content_hasher(),
            )
            .unwrap();
            for (path, value) in [
                (paths::title(), format!("Example {n}")),
                (paths::username(), format!("dev{n}@example.com")),
                (paths::url(), format!("https://example.com/{n}")),
            ] {
                let dot = body.next_dot(w.install).unwrap();
                body.set_text(id, &path, dot, &value, w.now, &w.keys.content_hasher())
                    .unwrap();
            }
            for tag in ["work", "infra"] {
                body.add_tag(id, tag, w.install, w.now, &w.keys.content_hasher())
                    .unwrap();
            }
            let mut edit = crate::edit::EntryEdit::for_cost_test(id);
            crate::edit::apply(&w, &mut body, &mut edit, None).unwrap();
            ids.push(id);
        }
        println!("만들기(2만 개, 봉인 포함): {:?}", started.elapsed());
        let t = Instant::now();
        save(&dir, &mut open, body).unwrap();
        println!("첫 저장(save 전체): {:?}", t.elapsed());
        let size = dir.read_vault().unwrap().unwrap().len();
        println!("볼트 파일 크기: {size} 바이트");

        for round in 0..3 {
            let t = Instant::now();
            let next = open.body.clone();
            let cloned = t.elapsed();
            let t = Instant::now();
            let json = body_json(&next).unwrap();
            let to_json = t.elapsed();
            let t = Instant::now();
            let stamp = dir
                .save_vault(&open.unlocked, &json, APP_VERSION, open.expected)
                .unwrap();
            let save_vault = t.elapsed();
            open.expected = Some(stamp);
            let t = Instant::now();
            let parsed = json.expose(VaultBody::from_json).unwrap();
            let from_json = t.elapsed();
            drop(parsed);
            println!(
                "회차 {round}: 사본 {cloned:?}, to_json {to_json:?}, save_vault {save_vault:?}, from_json {from_json:?}"
            );
        }
        // 항목 하나 고친 저장 한 번(명령과 같은 길: 사본 → 쓰기 → save).
        for (round, id) in ids.iter().take(3).enumerate() {
            let t = Instant::now();
            let next = retitled(&open, install, *id, "Changed");
            save(&dir, &mut open, next).unwrap();
            println!("항목 하나 고친 저장 {round}: {:?}", t.elapsed());
        }
        // 대량 삭제: 지울 때마다 removed_count가 전체를 돕니다.
        let mut next = open.body.clone();
        {
            let w = Writer {
                keys: &open.unlocked.keys,
                install,
                now: NOW,
            };
            for count in [100usize, 1_000, 5_000] {
                let mut trial = next.clone();
                let t = Instant::now();
                for id in ids.iter().skip(100).take(count) {
                    crate::edit::delete(&w, &mut trial, *id).unwrap();
                }
                println!("삭제 {count}개(본문만): {:?}", t.elapsed());
                if count == 5_000 {
                    next = trial;
                }
            }
        }
        let t = Instant::now();
        save(&dir, &mut open, next).unwrap();
        println!("삭제 5000개 뒤 저장: {:?}", t.elapsed());

        // 혼자 쓰는 볼트의 정리(collect_solo): 삭제 기록 5,000개를 정리하는 경우와 정리할 것이 없는 경우.
        let saved = open.body.clock().clone();
        let mut trial = open.body.clone();
        let t = Instant::now();
        let collected = trial.collect_solo(install, &saved).unwrap();
        println!(
            "정리(삭제 기록 {}개): {:?}, 정리함 {collected}",
            open.body.tombstones().count(),
            t.elapsed()
        );
        let t = Instant::now();
        let collected = trial.collect_solo(install, &saved).unwrap();
        println!(
            "정리할 것이 없는 정리: {:?}, 정리함 {collected}",
            t.elapsed()
        );
        let t = Instant::now();
        let next = retitled(&open, install, ids[0], "Again");
        save(&dir, &mut open, next).unwrap();
        println!(
            "삭제 기록을 정리하는 다음 저장: {:?}, 남은 삭제 기록 {}",
            t.elapsed(),
            open.body.tombstones().count()
        );
        let t = Instant::now();
        let next = retitled(&open, install, ids[1], "Again 2");
        save(&dir, &mut open, next).unwrap();
        println!("정리 뒤 항목 하나 고친 저장: {:?}", t.elapsed());
    }
}
