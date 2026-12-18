//! 잠금 해제 상태 [`Unlocked`]: 파일 쓰기와 헤더를 다시 쓰는 작업.

use passvault_types::{AppVersion, InstallId};

use super::{VaultFile, body, format};
use crate::header::KeyHeader;
use crate::kdf::{KdfCost, KdfParams};
use crate::keys::VaultKeys;
use crate::legacy::LegacyKeys;
use crate::settings::{Settings, SettingsRecord, SettingsReject, SignedSettings};
use crate::{CoreError, MasterPassword, RecoveryPhrase, SecretBytes};

/// 잠금 해제 결과.
///
/// `body`는 잠금을 해제할 때 연 본문 JSON입니다. 앱은
/// `crdt`로 해석하고, 바꾼 본문을 [`Unlocked::seal_file`]로 봉인해 저장한 뒤 이 필드를 그 본문으로
/// 바꿔 둡니다. 키 교체([`Unlocked::rotate`])의 `legacy_keys` 확인은 이 필드를 봅니다.
///
/// # Security
///
/// - 이 값을 버리면(잠금) 키와 본문이 `Drop`에서 지워집니다. `Debug`, `Clone`, `Serialize`가
///   없습니다.
/// - 필드는 공개지만 [`Unlocked::seal_file`]은 쓰기 전에 `header`를 `keys`로 다시 검증하므로,
///   서로 맞지 않는 키와 헤더로 파일을 만들지 않습니다.
pub struct Unlocked {
    /// 지금 키 세대의 볼트 키와 파생 키.
    pub keys: VaultKeys,
    /// 검증된 키 헤더.
    pub header: KeyHeader,
    /// 열린 본문 JSON.
    pub body: SecretBytes,
}

impl Unlocked {
    /// 본문을 봉인하고 현재 포맷 버전의 파일 바이트를 만듭니다.
    ///
    /// 봉인하기 전에 본문이 다시 열리는지 확인합니다: 47MiB를 넘으면
    /// `LimitExceeded(Shared(BodyPlaintext))`, `min_app_version`·`device_settings`·`legacy_keys`가
    /// 잠금 해제의 해석을 통과하지 못하면 그 오류입니다. `header`가 `keys`로 검증되지 않으면
    /// `UnknownKey`·`HeaderAuth`이고, 결과 파일이 64MiB를 넘으면 `LimitExceeded(VaultFile)`입니다.
    /// 어느 경우든 바이트를 돌려주지 않으므로 앱은 파일을 쓰지 않습니다.
    ///
    /// # Security
    ///
    /// 저장할 때마다 새 nonce로 봉인합니다. AAD는 볼트 ID, 키 세대, 포맷 버전, 같은 파일에 쓰는 헤더의
    /// 다이제스트입니다.
    pub fn seal_file(&self, body: &SecretBytes) -> Result<Vec<u8>, CoreError> {
        body::check(body, None)?;
        self.keys.verify_header(&self.header)?;
        let digest = self.header.digest(self.keys.vault_id());
        let (nonce, ct) = self
            .keys
            .seal_body(format::CURRENT_VERSION, &digest, body)?;
        format::write(self.keys.vault_id(), &self.header, &nonce, &ct)
    }

    /// 일반 비밀번호 변경: 같은 키 세대, `generation` + 1, 새 KDF salt로 비밀번호
    /// wrap을 새로 만들고 복구 wrap은 그대로 둡니다. 파일은 이어서 [`Unlocked::seal_file`]로 씁니다.
    ///
    /// 먼저 `header`가 `keys`로 검증되는지 봅니다(`UnknownKey`·`HeaderAuth`). 비용이 허용 범위 밖이면
    /// Argon2 전에 `KdfOutOfRange`, 새 비밀번호에 이 판의 Unicode에서 미할당인 글자가 있으면
    /// `Malformed("master_password.unassigned")`입니다. 실패하면 헤더를 바꾸지 않습니다.
    ///
    /// # Security
    ///
    /// 볼트 키를 바꾸지 않으므로 옛 비밀번호 wrap이 든 `.bak`, 스냅샷, 백업, 동기화 전 다른 기기
    /// 사본은 옛 비밀번호로 지금 볼트를 계속 엽니다. 유출이 의심되면
    /// [`Unlocked::rotate`]를 씁니다.
    pub fn change_password(
        &mut self,
        new_pw: &MasterPassword,
        cost: KdfCost,
    ) -> Result<(), CoreError> {
        self.keys.verify_header(&self.header)?;
        let kdf = KdfParams::fresh(cost)?;
        new_pw.check_stable()?;
        self.header = self.rewrap_password(new_pw, kdf)?;
        Ok(())
    }

    /// 열린 볼트에서 마스터 비밀번호를 다시 확인합니다. 보안 설정을 약하게
    /// 바꾸기 전, 비밀번호 변경과 키 교체 전에 앱이 부릅니다. 상태를 바꾸지 않습니다.
    ///
    /// 순서: `header`를 `keys`로 검증(`UnknownKey`·`HeaderAuth`, Argon2 전) → 지금 헤더의 KDF로 비밀번호 KEK
    /// (Argon2) → `wrapped_by_password` 풀기(`UnlockFailed`) → 푼 볼트 키로 헤더 MAC 검증(`HeaderAuth`) → 푼
    /// 볼트 키와 키 세대가 `keys`와 같은지 상수 시간으로 비교(다르면 `UnlockFailed`). 틀린 비밀번호와 wrap
    /// 변조를 구분하지 않습니다(잠금 해제와 같음).
    ///
    /// 무거운 KDF 확인([`super::KdfGate`])은 하지 않습니다. 헤더는 이 볼트 키의 MAC으로 검증된 것만
    /// `Unlocked`에 들어오므로(잠금 해제, [`Unlocked::accept_header`], 이 기기의 비밀번호 변경), 키 없이
    /// 파일만 바꾼 쪽이 KDF 비용을 올릴 수 없습니다. KDF 범위는 헤더를 해석할 때
    /// 이미 확인했습니다.
    ///
    /// # Security
    ///
    /// 푼 키는 비교 뒤 `Drop`에서 지워집니다. 비교는 `subtle`로 상수 시간입니다.
    pub fn verify_password(&self, pw: &MasterPassword) -> Result<(), CoreError> {
        self.keys.verify_header(&self.header)?;
        let opened = self.header.open_with_password(self.keys.vault_id(), pw)?;
        let same_key = opened.vault_key().expose(|theirs| {
            self.keys
                .vault_key()
                .expose(|ours| subtle::ConstantTimeEq::ct_eq(&theirs[..], &ours[..]))
        });
        if bool::from(same_key) && opened.key_ref() == self.keys.key_ref() {
            Ok(())
        } else {
            Err(CoreError::UnlockFailed)
        }
    }

    /// 복구 키로 비밀번호를 다시 정합니다: 복구 키로 잠금을 해제하고 같은 키 세대에서
    /// `generation` + 1, 새 비밀번호 wrap을 만듭니다. 복구 wrap은 그대로입니다.
    ///
    /// 순서: 비용 범위(`KdfOutOfRange`)와 새 비밀번호 글자 확인 → 복구 키 잠금 해제(오류는
    /// [`VaultFile::unlock_with_recovery`]와 같음, `AppTooOld` 포함) → 새 비밀번호 wrap(Argon2).
    /// 복구 KEK는 Argon2를 쓰지 않고 새 KDF는 사용자가 고른 비용이라 [`super::KdfGate`] 확인은 하지
    /// 않습니다.
    pub fn reset_password_with_recovery(
        file: &VaultFile,
        rk: &RecoveryPhrase,
        new_pw: &MasterPassword,
        cost: KdfCost,
        app: AppVersion,
    ) -> Result<Self, CoreError> {
        let kdf = KdfParams::fresh(cost)?;
        new_pw.check_stable()?;
        format::check_supported(file.format_version)?;
        let keys = file.header.open_with_recovery(&file.vault_id, rk)?;
        let mut unlocked = file.open(keys, app)?;
        unlocked.header = unlocked.rewrap_password(new_pw, kdf)?;
        Ok(unlocked)
    }

    /// 같은 키 세대에서 비밀번호 wrap만 새로 만든 헤더(`generation` + 1).
    fn rewrap_password(&self, pw: &MasterPassword, kdf: KdfParams) -> Result<KeyHeader, CoreError> {
        let h = &self.header;
        let generation = h.generation.next()?;
        let wrapped_by_password = self.keys.wrap_password(pw, &kdf)?;
        KeyHeader::new_signed(
            &self.keys,
            generation,
            h.prev_key_ids.clone(),
            kdf,
            h.recovery_salt,
            wrapped_by_password,
            h.wrapped_by_recovery,
        )
    }

    /// 본문 `body`의 `legacy_keys`. 옛 키 세대의 `device.json` 확인과 키 교체 변환이
    /// 씁니다. 여는 것은 [`LegacyKeys::open`]으로 지금 키 세대의 `keys`가 합니다.
    pub fn legacy_keys(&self) -> Result<LegacyKeys, CoreError> {
        body::legacy_keys(&self.body)
    }

    /// 읽은 `device.json`을 확인합니다.
    ///
    /// 지금 키 세대로 서명된 파일은 이 키 세대로 확인합니다. 옛 키 세대로 서명된
    /// 파일은 본문의 `legacy_keys`에서 그 키를 열어 확인합니다. 그 키가 없으면(유예 종료, 모르는 키
    /// 세대) `SettingsRejected(KeyGeneration)`입니다. 옛 키 세대 파일은 기록이 있으면 카운터와
    /// 다이제스트가 모두 기록과 같을 때만 받고, 기록보다 높은 카운터는 `KeyGeneration`입니다(물러난
    /// 키를 가진 쪽이 새로 서명한 파일). 기록이 없어도 `KeyGeneration`입니다. 옛 키 세대로
    /// 통과하면 앱은 지금 키로 다시 서명해 씁니다(`s.key_ref()`가 `keys.key_ref()`와 다름).
    ///
    /// 실패하면 앱은 가장 안전한 기본값을 쓰고 알린 뒤, [`SignedSettings::recovery_counter`]의
    /// 카운터로 기본값을 서명해 본문 기록을 먼저 저장하고 `device.json`을 씁니다.
    pub fn verify_settings(
        &self,
        install: &InstallId,
        s: &SignedSettings,
        rec: Option<&SettingsRecord>,
    ) -> Result<Settings, CoreError> {
        if s.vault_id() != self.keys.vault_id() {
            return Err(CoreError::SettingsRejected(SettingsReject::VaultMismatch));
        }
        if s.key_ref() == self.keys.key_ref() {
            return self.keys.verify_settings(install, s, rec);
        }
        let old = match self.legacy_keys()?.open(&self.keys, s.key_ref()) {
            Err(CoreError::UnknownKey) => {
                return Err(CoreError::SettingsRejected(SettingsReject::KeyGeneration));
            }
            other => other?,
        };
        let settings = old.verify_settings(install, s, rec)?;
        // 옛 키 세대는 기록된 설정만 보증합니다. 이 기기가 쓴 옛 키 세대 파일은 본문 기록을 먼저
        // 저장한 뒤 썼으므로 기록이 있고 카운터가 기록 이하이며, 낮거나 같은 카운터의 다른 설정은
        // 위에서 Rollback·Conflict입니다. 기록이 없거나 기록보다 높으면 물러난 키로 새로 서명한
        // 파일입니다.
        if rec.is_none_or(|rec| s.counter() > rec.counter) {
            return Err(CoreError::SettingsRejected(SettingsReject::KeyGeneration));
        }
        Ok(settings)
    }
}
