//! 볼트 본문에서 `core`와 `crdt`가 함께 읽는 필드의 해석기.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt;

use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::TypesError;
use crate::encoding::{b64_decode_exact, deserialize_counter, deserialize_str, serialize_b64};
use crate::id::InstallId;
use crate::limits::{HASH_LEN, Limit, MAX_BODY_PLAINTEXT, MAX_VECTOR_ENTRIES};
use crate::version::AppVersion;

/// 본문의 설치 하나의 보안 설정 기록.
///
/// JSON에서는 `{ "counter": 정수, "digest": base64 32바이트 }`이고, 알 수 없는 필드와 중복
/// 필드를 거부합니다.
///
/// # Security
///
/// `serde`로 직접 역직렬화할 때 나는 오류(`serde_json::Error` 등)의 문구에는 입력 일부(받은 문자열,
/// 숫자, 모르는 필드 이름)가 들어갈 수 있습니다. 호출한 쪽은 그 문구를 오류·로그·화면으로 내보내지
/// 말고, [`crate::body::CoreFields::parse`]처럼 고정 위치 이름으로 바꿉니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsRecord {
    /// 설정 카운터. 1 ~ `2^53 - 1`.
    #[serde(deserialize_with = "deserialize_counter")]
    pub counter: u64,
    /// `settings_digest`(SHA-256 32바이트).
    #[serde(
        serialize_with = "serialize_b64",
        deserialize_with = "deserialize_digest"
    )]
    pub digest: [u8; HASH_LEN],
}

fn deserialize_digest<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; HASH_LEN], D::Error> {
    deserialize_str(d, "digest", b64_decode_exact)
}

/// 본문의 `min_app_version`과 `device_settings`.
///
/// `core`(최소 버전 비교, 설정 확인)와 `crdt`(병합, 상태 해시)가 [`CoreFields::parse`] 한
/// 함수의 결과를 쓰므로 같은 본문을 다르게 읽지 않습니다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreFields {
    /// 이 볼트를 열 수 있는 최소 앱 버전. 본문에 반드시 있어야 합니다.
    pub min_app_version: AppVersion,
    /// 설치마다 마지막 보안 설정 기록. 본문에 키가 없으면 비어 있습니다.
    pub device_settings: BTreeMap<InstallId, SettingsRecord>,
}

impl CoreFields {
    /// 열린 본문 JSON에서 `min_app_version`과 `device_settings`만 읽습니다(다른 키는 무시).
    ///
    /// - 본문이 47MiB를 넘거나 `device_settings`가 256개를 넘으면 `LimitExceeded`.
    /// - 바깥이 JSON 객체가 아님, `min_app_version` 없음, 두 키의 중복, 두 키 안의 알 수 없는
    ///   필드·중복 키·실수·음수·범위 밖 정수, 7.3 형식이 아닌 버전은 `Malformed`.
    ///
    /// # Security
    ///
    /// 맵의 중복 키를 "뒤의 값이 이김"으로 받지 않고 거부합니다. `serde_json`의
    /// 중첩 깊이 제한을 그대로 둡니다. 오류에는 `"body.device_settings"` 같은 위치 이름만 담고
    /// 본문 내용이나 `serde_json`의 오류 문구를 담지 않습니다.
    pub fn parse(body: &[u8]) -> Result<Self, TypesError> {
        if body.len() > MAX_BODY_PLAINTEXT {
            return Err(TypesError::LimitExceeded(Limit::BodyPlaintext));
        }
        let failure = Cell::new(TypesError::Malformed("body"));
        let mut de = serde_json::Deserializer::from_slice(body);
        let fields = de
            .deserialize_map(BodyVisitor { failure: &failure })
            .and_then(|fields| de.end().map(|()| fields));
        fields.map_err(|_| failure.get())
    }
}

/// 실패하면 `failure`에 위치 이름이나 상한 종류를 남깁니다.
struct BodyVisitor<'c> {
    failure: &'c Cell<TypesError>,
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum BodyKey {
    MinAppVersion,
    DeviceSettings,
    #[serde(other)]
    Other,
}

impl<'de> Visitor<'de> for BodyVisitor<'_> {
    type Value = CoreFields;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("body object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<CoreFields, A::Error> {
        let mut min_app_version = None;
        let mut device_settings = None;
        loop {
            self.failure.set(TypesError::Malformed("body"));
            let Some(key) = map.next_key::<BodyKey>()? else {
                break;
            };
            match key {
                BodyKey::MinAppVersion => {
                    self.failure
                        .set(TypesError::Malformed("body.min_app_version"));
                    if min_app_version.is_some() {
                        return Err(de::Error::custom("duplicate"));
                    }
                    min_app_version = Some(map.next_value::<AppVersion>()?);
                }
                BodyKey::DeviceSettings => {
                    self.failure
                        .set(TypesError::Malformed("body.device_settings"));
                    if device_settings.is_some() {
                        return Err(de::Error::custom("duplicate"));
                    }
                    device_settings = Some(map.next_value_seed(DeviceSettingsSeed {
                        failure: self.failure,
                    })?);
                }
                BodyKey::Other => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        let Some(min_app_version) = min_app_version else {
            self.failure
                .set(TypesError::Malformed("body.min_app_version"));
            return Err(de::Error::custom("missing"));
        };
        Ok(CoreFields {
            min_app_version,
            device_settings: device_settings.unwrap_or_default(),
        })
    }
}

/// `device_settings` 맵. 중복 설치 ID와 256개 초과를 거부합니다.
struct DeviceSettingsSeed<'c> {
    failure: &'c Cell<TypesError>,
}

impl<'de> DeserializeSeed<'de> for DeviceSettingsSeed<'_> {
    type Value = BTreeMap<InstallId, SettingsRecord>;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for DeviceSettingsSeed<'_> {
    type Value = BTreeMap<InstallId, SettingsRecord>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("device_settings object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut out = BTreeMap::new();
        while let Some(install) = map.next_key::<InstallId>()? {
            if out.len() == MAX_VECTOR_ENTRIES {
                self.failure
                    .set(TypesError::LimitExceeded(Limit::VectorEntries));
                return Err(de::Error::custom("too many"));
            }
            let record = map.next_value::<SettingsRecord>()?;
            if out.insert(install, record).is_some() {
                return Err(de::Error::custom("duplicate"));
            }
        }
        Ok(out)
    }
}
