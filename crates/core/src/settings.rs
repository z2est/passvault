//! `device.json`의 보안 설정 HMAC과 되돌리기 감지.
//!
//! ```json
//! { "install_id": "<hex>", "vault_id": "<hex>", "epoch": 1, "key_id": "<hex>",
//!   "settings_counter": 3, "settings": { … }, "settings_mac": "<base64 32바이트>" }
//! ```
//!
//! 파일 읽기·쓰기는 볼트 폴더 저장([`crate::VaultDir::read_device`], [`crate::VaultDir::write_device`])이
//! 합니다. 이 모듈은 바이트를 받고 바이트를 냅니다.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

use hmac::Mac;
use passvault_types::canon::Value;
use passvault_types::limits::{HASH_LEN, MAX_SAFE_INTEGER, check_counter};
use passvault_types::{Epoch, InstallId, KeyId, KeyRef, VaultId};
use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Serialize, Serializer};
use sha2::{Digest, Sha256};

pub use passvault_types::body::SettingsRecord;

use crate::CoreError;
use crate::crypto::hmac_key32;
use crate::json::{ObjectOnly, Text, deserialize_b64_exact, serialize_b64};
use crate::keys::{Purpose, VaultKeys};
use crate::limits::{Limit, MAC_LEN, MAX_DEVICE_FILE};

/// `settings_mac` 입력의 첫 원소.
const MAC_LABEL: &str = "passvault/v1/settings-mac";
/// `settings_digest` 입력의 첫 원소.
const DIGEST_LABEL: &str = "passvault/v1/settings-digest";

/// 보안 설정 값 하나. 초 단위 정수이거나 켬·끔입니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SettingValue {
    /// 0 ~ `2^53 - 1` 정수(JSON 정수, `canon` UINT).
    Uint(u64),
    /// 켬·끔(JSON true·false, `canon` BOOL).
    Bool(bool),
}

impl SettingValue {
    fn to_canon(self) -> Value<'static> {
        match self {
            Self::Uint(n) => Value::Uint(n),
            Self::Bool(b) => Value::Bool(b),
        }
    }
}

/// 이 설치의 보안 설정 전체(클립보드 삭제 시간, 확장 연결, 확장 복사 확인).
///
/// 파일에 있는 키는 아는 키든 모르는 키든 모두 담아 MAC과
/// 다이제스트에 넣습니다. 키 순서는 UTF-8 바이트 순서이고 `canon` MAP과 같습니다.
///
/// # Security
///
/// 설정은 비밀이 아닙니다. 가장 안전한 기본값은 앱이 정해 넘깁니다(`core`는 키 이름을 모릅니다).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings {
    values: BTreeMap<String, SettingValue>,
}

impl Settings {
    /// 빈 설정.
    pub fn new() -> Self {
        Self::default()
    }

    /// 값을 넣거나 바꿉니다. 정수가 `2^53 - 1`을 넘으면 `LimitExceeded`입니다.
    pub fn insert(&mut self, key: &str, value: SettingValue) -> Result<(), CoreError> {
        check_value(value)?;
        self.values.insert(key.to_owned(), value);
        Ok(())
    }

    /// 키의 값.
    pub fn get(&self, key: &str) -> Option<SettingValue> {
        self.values.get(key).copied()
    }

    /// 키 순서로 모든 값을 돌려줍니다.
    pub fn iter(&self) -> impl Iterator<Item = (&str, SettingValue)> {
        self.values.iter().map(|(k, v)| (k.as_str(), *v))
    }

    /// `canon` MAP.
    fn to_canon(&self) -> Value<'_> {
        Value::Map(
            self.values
                .iter()
                .map(|(k, v)| (k.as_str(), v.to_canon()))
                .collect(),
        )
    }
}

fn check_value(value: SettingValue) -> Result<(), CoreError> {
    match value {
        SettingValue::Uint(n) if n > MAX_SAFE_INTEGER => Err(CoreError::LimitExceeded(
            Limit::Shared(passvault_types::limits::Limit::SafeInteger),
        )),
        _ => Ok(()),
    }
}

/// 설정을 받아들이지 않은 이유. 어느 경우든 앱은 가장 안전한
/// 기본값을 쓰고 알린 뒤 [`SignedSettings::recovery_counter`]로 상태를 다시 맞춥니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SettingsReject {
    /// 1번: `device.json`의 `vault_id`가 이 볼트가 아닙니다.
    VaultMismatch,
    /// 2번: 이 키 세대와 `legacy_keys`의 옛 키 세대 어느 것으로도 검증할 수 없는 키 세대입니다.
    /// 3번: 옛 키 세대 파일인데 본문에 이 설치의 기록이 없거나 카운터가 기록보다 높습니다(물러난 키로
    /// 새로 서명한 파일).
    KeyGeneration,
    /// 2번: `settings_mac`이 맞지 않습니다(설정 값·카운터·설치 ID 변조 포함).
    Authentication,
    /// 3번: 파일 카운터가 본문 기록보다 낮습니다(같은 설치의 옛 `device.json`으로 되돌리기).
    Rollback,
    /// 3번: 카운터가 같은데 다이제스트가 다릅니다(변조 또는 설치 ID 복제).
    Conflict,
}

/// 서명된 보안 설정, 곧 `device.json`의 내용.
///
/// 만드는 길은 [`VaultKeys::sign_settings`]와 [`SignedSettings::parse`]뿐입니다. 파일에서 읽은
/// 값은 [`crate::Unlocked::verify_settings`]로 확인하기 전에는 믿지 않습니다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSettings {
    install_id: InstallId,
    vault_id: VaultId,
    key: KeyRef,
    counter: u64,
    settings: Settings,
    mac: [u8; MAC_LEN],
}

impl SignedSettings {
    /// `device.json` 바이트를 해석합니다.
    ///
    /// 64KiB를 넘으면 `TooLarge`, 알 수 없는 필드, 중복 키(구조체와 `settings` 맵 모두), 실수·음수·
    /// `2^53 - 1` 초과 정수, 정수·불이 아닌 설정 값, ID·base64 형식 오류는 `Malformed("device")`입니다.
    /// 범위 밖 `epoch`·`settings_counter`도 `Malformed("device")`입니다.
    ///
    /// # Security
    ///
    /// 오류에 파일 내용이나 `serde_json`의 오류 문구를 담지 않습니다.
    pub fn parse(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() > MAX_DEVICE_FILE {
            return Err(CoreError::TooLarge {
                limit: MAX_DEVICE_FILE as u64,
            });
        }
        let ObjectOnly(json): ObjectOnly<DeviceJson> =
            serde_json::from_slice(bytes).map_err(|_| CoreError::Malformed("device"))?;
        Ok(Self {
            install_id: json.install_id,
            vault_id: json.vault_id,
            key: KeyRef {
                epoch: json.epoch,
                key_id: json.key_id,
            },
            counter: json.settings_counter,
            settings: json.settings.0,
            mac: json.settings_mac,
        })
    }

    /// `device.json` 바이트. 64KiB를 넘으면 `LimitExceeded(DeviceFile)`이고
    /// 만들지 않습니다(다시 읽을 수 없는 파일을 만들지 않음).
    pub fn to_json(&self) -> Result<Vec<u8>, CoreError> {
        let out = serde_json::to_vec(&DeviceOut {
            install_id: &self.install_id,
            vault_id: &self.vault_id,
            epoch: self.key.epoch,
            key_id: &self.key.key_id,
            settings_counter: self.counter,
            settings: SettingsOut(&self.settings),
            settings_mac: &self.mac,
        })
        .map_err(|_| CoreError::Malformed("device"))?;
        if out.len() > MAX_DEVICE_FILE {
            return Err(CoreError::LimitExceeded(Limit::DeviceFile));
        }
        Ok(out)
    }

    /// 설치 ID.
    pub fn install_id(&self) -> &InstallId {
        &self.install_id
    }

    /// 볼트 ID.
    pub fn vault_id(&self) -> &VaultId {
        &self.vault_id
    }

    /// 서명한 키 세대.
    pub fn key_ref(&self) -> KeyRef {
        self.key
    }

    /// 설정 카운터.
    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// 설정. 검증하기 전에는 믿지 않습니다.
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// 볼트 본문에 남길 이 설치의 기록 `(settings_counter, settings_digest)`.
    ///
    /// 다이제스트는 키 세대와 무관하므로 키 교체 때 다시 계산하지 않습니다.
    pub fn record(&self) -> SettingsRecord {
        SettingsRecord {
            counter: self.counter,
            digest: settings_digest(&self.install_id, self.counter, &self.settings),
        }
    }

    /// 거부 뒤 회복에 쓸 카운터 `max(기록 카운터, 파일 카운터) + 1`.
    ///
    /// `file`은 읽은 `device.json`(읽지 못했으면 `None`), `rec`는 본문의 이 설치 기록입니다.
    /// 앱은 이 카운터로 기본값을 서명해 본문 기록을 먼저 저장하고 `device.json`을 씁니다. 결과가
    /// `2^53 - 1`을 넘으면 `LimitExceeded`입니다.
    pub fn recovery_counter(
        file: Option<&Self>,
        rec: Option<&SettingsRecord>,
    ) -> Result<u64, CoreError> {
        let highest = file
            .map(|f| f.counter)
            .into_iter()
            .chain(rec.map(|r| r.counter))
            .max()
            .unwrap_or(0);
        Ok(check_counter(highest.saturating_add(1))?)
    }
}

/// `settings_digest = SHA256(canon(LIST[TEXT "passvault/v1/settings-digest", BYTES install_id,
/// UINT settings_counter, MAP settings]))`.
fn settings_digest(install: &InstallId, counter: u64, settings: &Settings) -> [u8; HASH_LEN] {
    let input = Value::List(vec![
        Value::Text(DIGEST_LABEL),
        Value::Bytes(install.as_bytes()),
        Value::Uint(counter),
        settings.to_canon(),
    ])
    .encode()
    // 64KiB 파일에서 읽었거나 앱이 만든 설정이라 길이·개수가 2^32 - 1에 닿지 않습니다.
    .unwrap_or_default();
    Sha256::digest(&input).into()
}

impl VaultKeys {
    /// 이 설치의 보안 설정에 서명합니다. 키 세대는 이 묶음의 것입니다.
    ///
    /// `counter`가 1 ~ `2^53 - 1` 밖이면 `LimitExceeded`입니다. 바꿀 때 순서는 카운터를 1 올리고,
    /// 본문 기록([`SignedSettings::record`])을 먼저 저장한 뒤 `device.json`을 쓰는 것입니다.
    pub fn sign_settings(
        &self,
        install: &InstallId,
        counter: u64,
        s: &Settings,
    ) -> Result<SignedSettings, CoreError> {
        check_counter(counter)?;
        let mac = self.settings_mac(install, counter, s)?;
        Ok(SignedSettings {
            install_id: *install,
            vault_id: *self.vault_id(),
            key: self.key_ref(),
            counter,
            settings: s.clone(),
            mac: mac.finalize().into_bytes().into(),
        })
    }

    /// 읽은 `device.json`을 이 키 세대로 확인합니다.
    ///
    /// `install`은 이 설치의 ID, `rec`는 본문의 이 설치 기록입니다. 순서와 결과:
    /// 1. `vault_id`가 다르면 `SettingsRejected(VaultMismatch)`.
    /// 2. 파일의 키 세대가 이 묶음이 아니면 `SettingsRejected(KeyGeneration)`(옛 키 세대는
    ///    [`crate::Unlocked::verify_settings`]가 `legacy_keys`로 봅니다). `install`로 계산한 MAC이
    ///    맞지 않으면 `SettingsRejected(Authentication)`.
    /// 3. 기록이 없으면 받아들입니다. 파일 카운터가 기록보다 낮으면 `SettingsRejected(Rollback)`,
    ///    같은데 다이제스트가 다르면 `SettingsRejected(Conflict)`, 높으면 받아들입니다(호출한 쪽이
    ///    기록을 올림).
    ///
    /// # Security
    ///
    /// MAC은 상수 시간으로 비교합니다. 다른 설치의 `device.json`을 통째로 복사한 것과, 볼트 파일과
    /// 함께 같은 시점의 사본으로 되돌린 것은 막지 못합니다.
    ///
    /// 크레이트 안에서만 부릅니다. 앱은 [`crate::Unlocked::verify_settings`]를 씁니다. 옛 키 세대
    /// 묶음([`crate::LegacyKeys::open`]의 결과)으로 부르면 옛 키 세대 파일의 기록 규칙을
    /// 건너뛰므로, 그 규칙을 함께 보는 `Unlocked::verify_settings`만 이 함수를 그렇게 부릅니다.
    pub(crate) fn verify_settings(
        &self,
        install: &InstallId,
        s: &SignedSettings,
        rec: Option<&SettingsRecord>,
    ) -> Result<Settings, CoreError> {
        let reject = |r| Err(CoreError::SettingsRejected(r));
        if s.vault_id != *self.vault_id() {
            return reject(SettingsReject::VaultMismatch);
        }
        if s.key != self.key_ref() {
            return reject(SettingsReject::KeyGeneration);
        }
        let mac = self.settings_mac(install, s.counter, &s.settings)?;
        if mac.verify_slice(&s.mac).is_err() {
            return reject(SettingsReject::Authentication);
        }
        if let Some(rec) = rec {
            if s.counter < rec.counter {
                return reject(SettingsReject::Rollback);
            }
            if s.counter == rec.counter
                && settings_digest(install, s.counter, &s.settings) != rec.digest
            {
                return reject(SettingsReject::Conflict);
            }
        }
        Ok(s.settings.clone())
    }

    /// 이 키 세대의 `settings_mac` 입력을 넣은 HMAC 상태.
    fn settings_mac(
        &self,
        install: &InstallId,
        counter: u64,
        s: &Settings,
    ) -> Result<hmac::Hmac<Sha256>, CoreError> {
        let key = self.key_ref();
        let input = Value::List(vec![
            Value::Text(MAC_LABEL),
            Value::Bytes(self.vault_id().as_bytes()),
            Value::Bytes(install.as_bytes()),
            Value::Uint(key.epoch.get()),
            Value::Bytes(key.key_id.as_bytes()),
            Value::Uint(counter),
            s.to_canon(),
        ])
        .encode()?;
        let mut mac = self.key(Purpose::SettingsMac).expose(hmac_key32);
        mac.update(&input);
        Ok(mac)
    }
}

// ---- JSON -------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceJson {
    install_id: InstallId,
    vault_id: VaultId,
    epoch: Epoch,
    key_id: KeyId,
    #[serde(deserialize_with = "deserialize_settings_counter")]
    settings_counter: u64,
    settings: SettingsJson,
    #[serde(deserialize_with = "deserialize_b64_exact")]
    settings_mac: [u8; MAC_LEN],
}

fn deserialize_settings_counter<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    let n = u64::deserialize(d)?;
    check_counter(n).map_err(|_| de::Error::custom("settings_counter"))
}

/// `settings` 맵. 중복 키를 "뒤의 값이 이김"으로 받지 않고 거부합니다.
struct SettingsJson(Settings);

impl<'de> Deserialize<'de> for SettingsJson {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_map(SettingsVisitor).map(Self)
    }
}

struct SettingsVisitor;

impl<'de> Visitor<'de> for SettingsVisitor {
    type Value = Settings;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("settings object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Settings, A::Error> {
        let mut values = BTreeMap::new();
        while let Some(Text(key)) = map.next_key::<Text<'de>>()? {
            let value = map.next_value::<SettingValueJson>()?.0;
            if values.insert(Cow::into_owned(key), value).is_some() {
                return Err(de::Error::custom("duplicate"));
            }
        }
        Ok(Settings { values })
    }
}

/// 정수(0 ~ `2^53 - 1`) 또는 불. 실수, 음수, 그 밖의 타입을 거부합니다.
struct SettingValueJson(SettingValue);

impl<'de> Deserialize<'de> for SettingValueJson {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = SettingValue;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("integer or boolean")
            }
            fn visit_u64<E: de::Error>(self, n: u64) -> Result<SettingValue, E> {
                if n > MAX_SAFE_INTEGER {
                    return Err(E::custom("out of range"));
                }
                Ok(SettingValue::Uint(n))
            }
            fn visit_bool<E: de::Error>(self, b: bool) -> Result<SettingValue, E> {
                Ok(SettingValue::Bool(b))
            }
        }
        d.deserialize_any(V).map(Self)
    }
}

#[derive(Serialize)]
struct DeviceOut<'a> {
    install_id: &'a InstallId,
    vault_id: &'a VaultId,
    epoch: Epoch,
    key_id: &'a KeyId,
    settings_counter: u64,
    settings: SettingsOut<'a>,
    #[serde(serialize_with = "serialize_b64")]
    settings_mac: &'a [u8; MAC_LEN],
}

struct SettingsOut<'a>(&'a Settings);

impl Serialize for SettingsOut<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(self.0.values.len()))?;
        for (k, v) in &self.0.values {
            match v {
                SettingValue::Uint(n) => map.serialize_entry(k, n)?,
                SettingValue::Bool(b) => map.serialize_entry(k, b)?,
            }
        }
        map.end()
    }
}
