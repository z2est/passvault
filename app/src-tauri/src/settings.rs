//! 설정 화면: 보안 설정(자동 잠금, 클립보드 비우기
//! 시간, 브라우저 확장 연결과 확장 복사 확인)과 마스터 비밀번호 변경.
//!
//! - **보안 설정**: 고를 수 있는 값은 정해진 목록뿐입니다. 지금보다 길게(약하게) 바꾸면 마스터 비밀번호를 다시
//!   확인합니다(`Unlocked::verify_password`). 쓰는 순서는 본문 기록 → `save_vault` →
//!   `device.json`이고 저장 경로(`save::stage_settings`, `commands::edit::write`)를 씁니다.
//! - **비밀번호 변경**: 지금 비밀번호를 확인한 뒤 `Unlocked::change_password`(같은 키 세대, 새 KDF salt)로 헤더를
//!   바꾸고 저장합니다. "유출이 의심됩니다"를 켠 변경은 키 교체(`crate::rotate`)입니다.
//!
//! # Security
//!
//! 비밀번호는 `SecretString`·`MasterPassword`에만 담고 오류·로그에 남기지 않습니다. 재확인과 새 비밀번호 wrap은
//! Argon2라 블로킹 스레드에서 돌고, 그동안 열린 볼트는 세션 밖에 있어(`AppState::edit`) 잠금이 기다리지 않습니다.
//! 재확인은 무거운 KDF 확인을 하지 않습니다. `Unlocked`의 헤더는 볼트 키 MAC으로 검증된 것만 들어오므로 키 없이
//! 파일만 바꾼 쪽이 비용을 올릴 수 없습니다(`Unlocked::verify_password`).

use passvault_core::{CoreError, KdfCost, SecretString, SettingValue, VaultDir};
use serde::{Deserialize, Serialize};

use crate::commands::CommandError;
use crate::commands::edit::{ready, write};
use crate::ext::Registration;
use crate::rotate;
use crate::save;
use crate::setup;
use crate::state::EditSlot;
use crate::unlock::{
    AUTO_LOCK_KEY, CLIPBOARD_CLEAR_KEY, EXTENSION_CONNECTION_KEY, EXTENSION_COPY_CONFIRM_KEY,
    OpenVault,
};

/// 자동 잠금으로 고를 수 있는 값(초): 1·5·10(기본)·15·30분, 1·4시간.
pub(crate) const AUTO_LOCK_CHOICES: [u64; 7] = [60, 300, 600, 900, 1_800, 3_600, 14_400];

/// 클립보드 비우기로 고를 수 있는 값(초): 10·20·30(기본)초, 1·2·5분.
pub(crate) const CLIPBOARD_CHOICES: [u64; 6] = [10, 20, 30, 60, 120, 300];

/// 바꿀 보안 설정.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SettingKey {
    /// 자동 잠금 시간(`auto_lock_seconds`).
    AutoLock,
    /// 클립보드 비우기 시간(`clipboard_clear_seconds`).
    ClipboardClear,
    /// "브라우저 확장 연결"(`extension_connection`). 켜기가 약하게 바꾸기입니다.
    ExtensionConnection,
    /// "확장에서 복사할 때 앱에서 확인"(`extension_copy_confirm`). 끄기가 약하게 바꾸기입니다.
    ExtensionCopyConfirm,
}

/// 바꿀 값. 시간 키는 초, 확장 키는 켜짐 여부입니다(`enabled`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SettingInput {
    /// 시간(초). 고를 수 있는 목록 안의 값이어야 합니다.
    Seconds(u64),
    /// 켜짐 여부.
    Enabled(bool),
}

impl From<u64> for SettingInput {
    fn from(seconds: u64) -> Self {
        Self::Seconds(seconds)
    }
}

impl From<bool> for SettingInput {
    fn from(enabled: bool) -> Self {
        Self::Enabled(enabled)
    }
}

impl SettingKey {
    fn name(self) -> &'static str {
        match self {
            Self::AutoLock => AUTO_LOCK_KEY,
            Self::ClipboardClear => CLIPBOARD_CLEAR_KEY,
            Self::ExtensionConnection => EXTENSION_CONNECTION_KEY,
            Self::ExtensionCopyConfirm => EXTENSION_COPY_CONFIRM_KEY,
        }
    }

    /// 이번 실행의 값과 새 값을 저장할 값으로 바꿉니다. 새 값이 약하게 바꾸는 것이면 둘째 값이 참입니다. 키와 값의
    /// 종류가 맞지 않거나 목록에 없는 시간이면 `None`입니다.
    fn compare(self, open: &OpenVault, input: SettingInput) -> Option<(SettingValue, bool, bool)> {
        let (current, choices) = match self {
            Self::AutoLock => (open.auto_lock_secs, &AUTO_LOCK_CHOICES[..]),
            Self::ClipboardClear => (open.clipboard_clear_secs, &CLIPBOARD_CHOICES[..]),
            Self::ExtensionConnection | Self::ExtensionCopyConfirm => {
                let SettingInput::Enabled(enabled) = input else {
                    return None;
                };
                let (current, weaker) = if self == Self::ExtensionConnection {
                    (open.extension_connection, enabled)
                } else {
                    (open.extension_copy_confirm, !enabled)
                };
                return Some((SettingValue::Bool(enabled), enabled == current, weaker));
            }
        };
        let SettingInput::Seconds(seconds) = input else {
            return None;
        };
        choices.contains(&seconds).then_some((
            SettingValue::Uint(seconds),
            seconds == current,
            seconds > current,
        ))
    }

    /// 저장한 뒤 이번 실행의 값을 바꿉니다.
    fn assign(self, open: &mut OpenVault, value: SettingValue) {
        match (self, value) {
            (Self::AutoLock, SettingValue::Uint(secs)) => open.auto_lock_secs = secs,
            (Self::ClipboardClear, SettingValue::Uint(secs)) => open.clipboard_clear_secs = secs,
            (Self::ExtensionConnection, SettingValue::Bool(on)) => open.extension_connection = on,
            (Self::ExtensionCopyConfirm, SettingValue::Bool(on)) => {
                open.extension_copy_confirm = on;
            }
            _ => {}
        }
    }
}

/// 설정 화면이 받는 값.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SettingsView {
    /// 지금 쓰는 자동 잠금 시간(초). 목록에 없는 값일 수 있습니다(파일에 범위 안의 다른 값).
    pub(crate) auto_lock_secs: u64,
    /// 지금 쓰는 클립보드 비우기 시간(초).
    pub(crate) clipboard_clear_secs: u64,
    /// 옛 키가 4개 남아 키 교체(복구 키 재발급, "유출이 의심됩니다")를 할 수 없으면 그 까닭입니다(`desktop-reissue-blocked`).
    /// 여러 기기 볼트는 `sync`(동기화 안내), 혼자 쓰는 볼트는 `attachments`(옮기지 못한 첨부)입니다. 막히지 않았으면 `null`.
    pub(crate) rotate_blocked: Option<rotate::Blocked>,
    /// "브라우저 확장 연결".
    pub(crate) extension_connection: bool,
    /// "확장에서 복사할 때 앱에서 확인".
    pub(crate) extension_copy_confirm: bool,
    /// 호스트 등록 상태. 등록을 본 명령(`settings_get`, 연결을 켠 `settings_set`)만 채우고 그 밖은 `null`입니다.
    pub(crate) extension_registration: Option<Registration>,
    /// OS 알림을 보낼 수 있는지. 거짓이면 설정 묶음에 "알림이 꺼져 있습니다" 줄을 둡니다. 등록 상태와
    /// 같이 그것을 본 명령만 채웁니다.
    pub(crate) extension_notifications: Option<bool>,
}

/// 열린 볼트의 설정 값입니다. 등록 상태는 비워 둡니다(부른 쪽이 세션 밖에서 봄).
pub(crate) fn view(open: &OpenVault) -> SettingsView {
    SettingsView {
        auto_lock_secs: open.auto_lock_secs,
        clipboard_clear_secs: open.clipboard_clear_secs,
        rotate_blocked: rotate::blocked(open),
        extension_connection: open.extension_connection,
        extension_copy_confirm: open.extension_copy_confirm,
        extension_registration: None,
        extension_notifications: None,
    }
}

/// 보안 설정 하나를 바꿔 저장합니다. 지금과 같으면 쓰지 않습니다. 약하게 바꾸면(시간을 길게, 확장 연결 켜기, 확장 복사
/// 확인 끄기) `password`로 마스터 비밀번호를 다시 확인하고, 확인한 뒤에만 씁니다. 저장이 실패하면 이번 실행의 값은
/// 그대로입니다.
///
/// # Errors
///
/// 목록에 없는 값, 키와 맞지 않는 값의 종류, 약하게 바꾸는데 비밀번호가 없으면 `invalid_argument`, 비밀번호가 틀리면
/// `unlock_failed`, 너무 길면 `password_too_long`, 저장 오류는 `commands::edit::write`와 같습니다(`save_failed`,
/// `vault_changed`, `limit_exceeded`, `vault_folder_unsafe`).
pub(crate) fn set(
    dir: &VaultDir,
    open: &mut OpenVault,
    slot: &mut EditSlot,
    key: SettingKey,
    input: impl Into<SettingInput>,
    password: Option<SecretString>,
) -> Result<SettingsView, CommandError> {
    let (value, same, weaker) = key
        .compare(open, input.into())
        .ok_or(CommandError::InvalidArgument)?;
    if same {
        return Ok(view(open));
    }
    if weaker {
        let password = password.ok_or(CommandError::InvalidArgument)?;
        rotate::verify(open, password)?;
    }
    ready(dir, open, slot)?;
    let previous = save::stage_settings(open, |settings| settings.insert(key.name(), value))?;
    if let Err(error) = write(dir, open, slot, |_, _| Ok(())) {
        save::unstage_settings(open, &previous);
        return Err(error);
    }
    key.assign(open, value);
    Ok(view(open))
}

/// 마스터 비밀번호를 바꿉니다(키는 그대로). 새 비밀번호 규칙은 처음 설정과
/// 같습니다(`setup::new_password`). 저장이 실패하면 헤더를 되돌려 열린 볼트는 옛 비밀번호 그대로입니다. 병합한 디스크
/// 파일의 헤더(다른 기기의 비밀번호 변경)가 이겨 이 변경이 남지 않았으면 `vault_changed`입니다.
///
/// # Errors
///
/// 새 비밀번호 규칙 `password_*`, 지금 비밀번호가 틀리면 `unlock_failed`, 저장 오류는 [`set`]과 같습니다.
pub(crate) fn change_password(
    dir: &VaultDir,
    open: &mut OpenVault,
    slot: &mut EditSlot,
    current: SecretString,
    password: SecretString,
    confirm: SecretString,
    cost: KdfCost,
) -> Result<(), CommandError> {
    let new = setup::new_password(password, confirm)?;
    rotate::verify(open, current)?;
    let before = open.unlocked.header.clone();
    open.unlocked
        .change_password(&new, cost)
        .map_err(|error| match error {
            CoreError::Malformed("master_password.unassigned") => CommandError::PasswordUnassigned,
            _ => CommandError::SaveFailed,
        })?;
    drop(new);
    let ours = open.unlocked.header.clone();
    if let Err(error) = write(dir, open, slot, |_, _| Ok(())) {
        open.unlocked.header = before;
        return Err(error);
    }
    if open.unlocked.header == ours {
        Ok(())
    } else {
        Err(CommandError::VaultChanged)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use passvault_core::KdfParams;

    use super::*;
    use crate::commands::edit::save_entry;
    use crate::edit::{EntryEdit, KindName};
    use crate::test_support::{
        MASTER, created, created_with_words, recovery_opens, secret, try_unlock, unlock,
    };
    use crate::unlock::{DEFAULT_AUTO_LOCK_SECS, DEFAULT_CLIPBOARD_CLEAR_SECS};

    const COST: KdfCost = KdfParams::INSECURE_TEST_COST;
    const NEW: &str = "staple-orbit-lantern-0002";

    fn note(title: &str) -> EntryEdit {
        EntryEdit {
            id: None,
            kind: KindName::Note,
            title: Some(title.to_owned()),
            tags: None,
            username: None,
            url: None,
            password: None,
            notes: None,
            vars: None,
            env_paste: None,
            file: false,
        }
    }

    fn device_counter(dir: &VaultDir) -> Option<u64> {
        dir.read_device().unwrap().map(|signed| signed.counter())
    }

    /// 화면의 고르는 목록(`app/src/lib/ipc.ts`)이 이 목록과 같습니다(어긋나면 화면이 고른 값을 `invalid_argument`로 거부).
    #[test]
    fn screen_choices_match() {
        let ts = include_str!("../../src/lib/ipc.ts");
        for (name, choices) in [
            ("AUTO_LOCK_CHOICES", &AUTO_LOCK_CHOICES[..]),
            ("CLIPBOARD_CHOICES", &CLIPBOARD_CHOICES[..]),
        ] {
            let list: Vec<String> = choices.iter().map(u64::to_string).collect();
            let line = format!("export const {name} = [{}] as const;", list.join(", "));
            assert!(ts.lines().any(|l| l == line), "{line}");
        }
    }

    /// 짧게(강하게) 바꾸는 설정은 비밀번호 없이 쓰고, 다시 열면 같습니다. 같은 값은 쓰지 않습니다.
    #[test]
    fn stronger_settings_are_saved_and_reopened() {
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        assert_eq!(
            set(
                &dir,
                &mut open,
                &mut slot,
                SettingKey::AutoLock,
                DEFAULT_AUTO_LOCK_SECS,
                None
            ),
            Ok(view(&open))
        );
        assert_eq!(device_counter(&dir), None);
        let shown = set(&dir, &mut open, &mut slot, SettingKey::AutoLock, 300, None).unwrap();
        assert_eq!(shown.auto_lock_secs, 300);
        let shown = set(
            &dir,
            &mut open,
            &mut slot,
            SettingKey::ClipboardClear,
            10,
            None,
        )
        .unwrap();
        assert_eq!(shown.clipboard_clear_secs, 10);
        assert_eq!(open.clipboard_clear_secs, 10);
        // 새 설치(카운터 1) → 자동 잠금(2) → 클립보드(3).
        assert_eq!(device_counter(&dir), Some(3));
        drop(open);
        let open = unlock(&dir);
        assert_eq!((open.auto_lock_secs, open.clipboard_clear_secs), (300, 10));
    }

    /// 목록에 없는 값은 받지 않습니다.
    #[test]
    fn values_outside_the_list_are_rejected() {
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        for (key, secs) in [
            (SettingKey::AutoLock, 420),
            (SettingKey::AutoLock, 86_400),
            (SettingKey::AutoLock, 0),
            (SettingKey::ClipboardClear, 0),
            (SettingKey::ClipboardClear, 45),
        ] {
            assert_eq!(
                set(&dir, &mut open, &mut slot, key, secs, Some(secret(MASTER))),
                Err(CommandError::InvalidArgument),
                "{key:?} {secs}"
            );
        }
        assert_eq!(device_counter(&dir), None);
    }

    /// 길게(약하게) 바꾸는 변경은 비밀번호 없이 쓰지 않고, 틀린 비밀번호는 거부합니다.
    #[test]
    fn weaker_settings_need_the_master_password() {
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        for (key, secs) in [
            (SettingKey::AutoLock, 1_800),
            (SettingKey::ClipboardClear, 120),
        ] {
            assert_eq!(
                set(&dir, &mut open, &mut slot, key, secs, None),
                Err(CommandError::InvalidArgument)
            );
            assert_eq!(
                set(
                    &dir,
                    &mut open,
                    &mut slot,
                    key,
                    secs,
                    Some(secret("wrong-password-0003"))
                ),
                Err(CommandError::UnlockFailed)
            );
            assert_eq!(
                set(
                    &dir,
                    &mut open,
                    &mut slot,
                    key,
                    secs,
                    Some(secret(&"x".repeat(1_025)))
                ),
                Err(CommandError::PasswordTooLong)
            );
        }
        assert_eq!(device_counter(&dir), None);
        assert_eq!(
            (open.auto_lock_secs, open.clipboard_clear_secs),
            (DEFAULT_AUTO_LOCK_SECS, DEFAULT_CLIPBOARD_CLEAR_SECS)
        );
        set(
            &dir,
            &mut open,
            &mut slot,
            SettingKey::AutoLock,
            1_800,
            Some(secret(MASTER)),
        )
        .unwrap();
        set(
            &dir,
            &mut open,
            &mut slot,
            SettingKey::ClipboardClear,
            120,
            Some(secret(MASTER)),
        )
        .unwrap();
        drop(open);
        let open = unlock(&dir);
        assert_eq!(
            (open.auto_lock_secs, open.clipboard_clear_secs),
            (1_800, 120)
        );
    }

    /// 옛 `device.json`으로 되돌리면 거부하고 기본값을 쓰며, 첫 쓰기가 회복합니다. 지우면 기본값입니다.
    #[test]
    fn rolled_back_or_removed_device_file_falls_back_to_defaults() {
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        set(
            &dir,
            &mut open,
            &mut slot,
            SettingKey::AutoLock,
            1_800,
            Some(secret(MASTER)),
        )
        .unwrap();
        let path = dir.path().join("device.json");
        let older = fs::read(&path).unwrap();
        set(
            &dir,
            &mut open,
            &mut slot,
            SettingKey::AutoLock,
            3_600,
            Some(secret(MASTER)),
        )
        .unwrap();
        drop(open);

        fs::write(&path, &older).unwrap();
        let mut open = unlock(&dir);
        assert_eq!(open.auto_lock_secs, DEFAULT_AUTO_LOCK_SECS);
        assert!(matches!(
            open.install,
            crate::save::InstallState::Unresolved(crate::unlock::DeviceFile::Rejected(_))
        ));
        // 첫 쓰기가 기본값을 더 높은 카운터로 다시 씁니다. 다음 잠금 해제는 거부하지 않습니다.
        let mut slot = EditSlot::default();
        save_entry(&dir, &mut open, &mut slot, note("Example")).unwrap();
        drop(open);
        let open = unlock(&dir);
        assert!(matches!(
            open.install,
            crate::save::InstallState::Unresolved(crate::unlock::DeviceFile::Verified(_))
        ));
        assert_eq!(open.auto_lock_secs, DEFAULT_AUTO_LOCK_SECS);
        drop(open);

        fs::remove_file(&path).unwrap();
        let open = unlock(&dir);
        assert_eq!(
            (open.auto_lock_secs, open.clipboard_clear_secs),
            (DEFAULT_AUTO_LOCK_SECS, DEFAULT_CLIPBOARD_CLEAR_SECS)
        );
    }

    /// 확장 연결 켜기와 확장 복사 확인 끄기는 약하게 바꾸기라 비밀번호를 다시 받고, 반대쪽은 받지 않습니다. 저장한 값은
    /// 다시 열어도 같습니다. 키와 맞지 않는 값의 종류는 거부합니다.
    #[test]
    fn extension_settings_follow_the_weaker_rule() {
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        let mut set_flag = |open: &mut OpenVault, key, on: bool, password: Option<&str>| {
            set(&dir, open, &mut slot, key, on, password.map(secret))
        };
        assert!(!open.extension_connection && !open.extension_copy_confirm);
        assert_eq!(
            set_flag(&mut open, SettingKey::ExtensionConnection, true, None),
            Err(CommandError::InvalidArgument)
        );
        assert_eq!(
            set_flag(
                &mut open,
                SettingKey::ExtensionConnection,
                true,
                Some("wrong-password-0003")
            ),
            Err(CommandError::UnlockFailed)
        );
        let shown = set_flag(
            &mut open,
            SettingKey::ExtensionConnection,
            true,
            Some(MASTER),
        )
        .unwrap();
        assert!(shown.extension_connection);
        // 확인 켜기는 강하게 바꾸기, 끄기는 약하게 바꾸기입니다.
        assert!(
            set_flag(&mut open, SettingKey::ExtensionCopyConfirm, true, None)
                .unwrap()
                .extension_copy_confirm
        );
        assert_eq!(
            set_flag(&mut open, SettingKey::ExtensionCopyConfirm, false, None),
            Err(CommandError::InvalidArgument)
        );
        assert_eq!(
            set(
                &dir,
                &mut open,
                &mut slot,
                SettingKey::ExtensionConnection,
                30,
                None
            ),
            Err(CommandError::InvalidArgument)
        );
        assert_eq!(
            set(&dir, &mut open, &mut slot, SettingKey::AutoLock, true, None),
            Err(CommandError::InvalidArgument)
        );
        drop(open);
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        assert!(open.extension_connection && open.extension_copy_confirm);
        // 연결 끄기는 비밀번호 없이 됩니다.
        assert!(
            !set(
                &dir,
                &mut open,
                &mut slot,
                SettingKey::ExtensionConnection,
                false,
                None
            )
            .unwrap()
            .extension_connection
        );
    }

    /// 저장하지 못한 설정은 이번 실행에도 쓰이지 않고, 다음 저장이 그 설정을 남기지 않습니다.
    #[test]
    fn failed_save_keeps_the_previous_setting() {
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        set(&dir, &mut open, &mut slot, SettingKey::AutoLock, 300, None).unwrap();
        let vault = dir.path().join("vault.passvault");
        let good = fs::read(&vault).unwrap();
        // 볼트 파일 자리를 폴더로 바꿔 저장을 실패시킵니다(받아들일 수 없는 파일은 남기고 쓰므로 깨진 파일로는 실패하지 않음).
        fs::remove_file(&vault).unwrap();
        fs::create_dir(&vault).unwrap();
        assert_eq!(
            set(&dir, &mut open, &mut slot, SettingKey::AutoLock, 60, None),
            Err(CommandError::VaultFolderUnsafe)
        );
        assert_eq!(open.auto_lock_secs, 300);
        fs::remove_dir(&vault).unwrap();
        fs::write(&vault, &good).unwrap();
        save_entry(&dir, &mut open, &mut slot, note("Example")).unwrap();
        drop(open);
        assert_eq!(unlock(&dir).auto_lock_secs, 300);
    }

    /// 비밀번호를 바꾸면 새 비밀번호로만 열리고 복구 키는 그대로입니다. 틀린 지금 비밀번호와 새 비밀번호 규칙은
    /// 거부하고 아무것도 바꾸지 않습니다.
    #[test]
    fn change_password_keeps_the_recovery_key() {
        let (_tmp, dir, words) = created_with_words();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        let before = fs::read(dir.path().join("vault.passvault")).unwrap();
        let change =
            |open: &mut OpenVault, slot: &mut EditSlot, current: &str, a: &str, b: &str| {
                change_password(
                    &dir,
                    open,
                    slot,
                    secret(current),
                    secret(a),
                    secret(b),
                    COST,
                )
            };
        assert_eq!(
            change(&mut open, &mut slot, "wrong-password-0003", NEW, NEW),
            Err(CommandError::UnlockFailed)
        );
        assert_eq!(
            change(
                &mut open,
                &mut slot,
                MASTER,
                NEW,
                "staple-orbit-lantern-0004"
            ),
            Err(CommandError::PasswordMismatch)
        );
        assert_eq!(
            change(&mut open, &mut slot, MASTER, "short", "short"),
            Err(CommandError::PasswordWeak)
        );
        assert_eq!(
            change(
                &mut open,
                &mut slot,
                MASTER,
                "staple-orbit-\u{0378}-0002",
                "staple-orbit-\u{0378}-0002"
            ),
            Err(CommandError::PasswordUnassigned)
        );
        assert_eq!(
            fs::read(dir.path().join("vault.passvault")).unwrap(),
            before
        );

        change(&mut open, &mut slot, MASTER, NEW, NEW).unwrap();
        assert_eq!(
            open.unlocked
                .verify_password(&passvault_core::MasterPassword::new(secret(NEW)).unwrap()),
            Ok(())
        );
        drop(open);
        assert_eq!(
            try_unlock(&dir, MASTER).err(),
            Some(CommandError::UnlockFailed)
        );
        let open = try_unlock(&dir, NEW).unwrap();
        assert!(recovery_opens(&dir, &words));
        // 볼트 키는 그대로라 내용도 그대로입니다.
        assert!(open.body.entries().next().is_none());
    }

    /// 저장하지 못한 비밀번호 변경은 열린 볼트의 헤더를 되돌립니다(옛 비밀번호 그대로).
    #[test]
    fn failed_password_change_keeps_the_old_password() {
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        let header = open.unlocked.header.clone();
        let vault = dir.path().join("vault.passvault");
        let good = fs::read(&vault).unwrap();
        // 볼트 파일 자리를 폴더로 바꿔 저장을 실패시킵니다(받아들일 수 없는 파일은 남기고 쓰므로 깨진 파일로는 실패하지 않음).
        fs::remove_file(&vault).unwrap();
        fs::create_dir(&vault).unwrap();
        assert_eq!(
            change_password(
                &dir,
                &mut open,
                &mut slot,
                secret(MASTER),
                secret(NEW),
                secret(NEW),
                COST
            ),
            Err(CommandError::VaultFolderUnsafe)
        );
        assert!(open.unlocked.header == header);
        fs::remove_dir(&vault).unwrap();
        fs::write(&vault, &good).unwrap();
        drop(open);
        assert!(try_unlock(&dir, MASTER).is_ok());
    }
}
