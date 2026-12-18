//! 열린 본문에서 `core`가 보는 것.
//!
//! 본문 JSON의 해석과 병합은 `crdt`의 일입니다. `core`는 본문 크기, `min_app_version`과
//! `device_settings`(`types::body::CoreFields::parse`), `legacy_keys`만 읽습니다.

use std::cell::Cell;
use std::fmt;

use passvault_types::body::CoreFields;
use passvault_types::limits::{Limit as SharedLimit, MAX_BODY_PLAINTEXT, NONCE_LEN};
use passvault_types::{AppVersion, Epoch, KeyId, KeyRef};
use serde::Deserialize;
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, Visitor};

use crate::header::Wrapped;
use crate::json::{ObjectOnly, deserialize_b64_exact};
use crate::legacy::{LegacyKey, LegacyKeys};
use crate::limits::{Limit, MAX_LEGACY_KEYS, WRAP_CT_LEN};
use crate::{CoreError, SecretBytes};

/// 본문을 이 순서로 확인합니다: 크기 상한 → `CoreFields` → `app`이 있으면
/// `min_app_version` 비교(`AppTooOld`) → `legacy_keys`.
///
/// 잠금 해제는 연 뒤에 앱 버전과 함께, 파일 쓰기는 봉인하기 전에 `None`으로 부릅니다. 그래서 앱이
/// 다시 열 수 없는 본문을 봉인하지 않습니다. `legacy_keys`보다 앱 버전을 먼저 보므로, 새 앱이 바꾼
/// `legacy_keys` 모양을 옛 앱은 `Malformed`가 아니라 `AppTooOld`로 알립니다.
pub(crate) fn check(body: &SecretBytes, app: Option<AppVersion>) -> Result<(), CoreError> {
    if body.len() > MAX_BODY_PLAINTEXT {
        return Err(CoreError::LimitExceeded(Limit::Shared(
            SharedLimit::BodyPlaintext,
        )));
    }
    body.expose(|b| {
        let required = CoreFields::parse(b)?.min_app_version;
        if app.is_some_and(|app| app < required) {
            return Err(CoreError::AppTooOld { required });
        }
        parse_legacy_keys(b)?;
        Ok(())
    })
}

/// 본문의 `legacy_keys`. 없으면 비어 있습니다.
pub(crate) fn legacy_keys(body: &SecretBytes) -> Result<LegacyKeys, CoreError> {
    body.expose(parse_legacy_keys)
}

/// 본문 JSON에서 `legacy_keys`만 읽습니다(다른 키는 무시).
///
/// 4개를 넘으면 `LimitExceeded(LegacyKeys)`이고, 바깥이 객체가 아님, `legacy_keys` 중복, 옛 키
/// ID 중복, 알 수 없는 필드, ID·base64 형식(nonce 24바이트, `ct` 48바이트), 범위 밖 `epoch`는
/// `Malformed("body.legacy_keys")`입니다. `rotation_clock`의 내용은 `crdt`가 확인합니다.
///
/// # Security
///
/// 오류에 본문 내용이나 `serde_json`의 오류 문구를 담지 않습니다. `serde_json`의 중첩 깊이 제한을
/// 그대로 둡니다.
fn parse_legacy_keys(body: &[u8]) -> Result<LegacyKeys, CoreError> {
    const LOC: CoreError = CoreError::Malformed("body.legacy_keys");
    let failure = Cell::new(LOC);
    let mut de = serde_json::Deserializer::from_slice(body);
    let items = de
        .deserialize_map(TopVisitor { failure: &failure })
        .and_then(|items| de.end().map(|()| items))
        .map_err(|_| failure.get())?;
    LegacyKeys::new(items)
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum TopKey {
    LegacyKeys,
    #[serde(other)]
    Other,
}

struct TopVisitor<'c> {
    failure: &'c Cell<CoreError>,
}

impl<'de> Visitor<'de> for TopVisitor<'_> {
    type Value = Vec<LegacyKey>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("body object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut found = None;
        while let Some(key) = map.next_key::<TopKey>()? {
            match key {
                TopKey::LegacyKeys => {
                    if found.is_some() {
                        return Err(de::Error::custom("duplicate"));
                    }
                    found = Some(map.next_value_seed(LegacySeed {
                        failure: self.failure,
                    })?);
                }
                TopKey::Other => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(found.unwrap_or_default())
    }
}

/// `legacy_keys` 맵. 5번째 항목에서 멈추고 중복 키 ID를 거부합니다.
struct LegacySeed<'c> {
    failure: &'c Cell<CoreError>,
}

impl<'de> DeserializeSeed<'de> for LegacySeed<'_> {
    type Value = Vec<LegacyKey>;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for LegacySeed<'_> {
    type Value = Vec<LegacyKey>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("legacy_keys object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut out: Vec<LegacyKey> = Vec::new();
        while let Some(key_id) = map.next_key::<KeyId>()? {
            if out.len() == MAX_LEGACY_KEYS {
                self.failure
                    .set(CoreError::LimitExceeded(Limit::LegacyKeys));
                return Err(de::Error::custom("too many"));
            }
            let ObjectOnly(v) = map.next_value::<ObjectOnly<LegacyJson>>()?;
            if out.iter().any(|k| k.key.key_id == key_id) {
                return Err(de::Error::custom("duplicate"));
            }
            out.push(LegacyKey {
                key: KeyRef {
                    epoch: v.epoch,
                    key_id,
                },
                sealed: Wrapped {
                    nonce: v.nonce,
                    ct: v.ct,
                },
            });
        }
        Ok(out)
    }
}

/// `legacy_keys`의 값 하나.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyJson {
    epoch: Epoch,
    #[serde(deserialize_with = "deserialize_b64_exact")]
    nonce: [u8; NONCE_LEN],
    #[serde(deserialize_with = "deserialize_b64_exact")]
    ct: [u8; WRAP_CT_LEN],
    #[serde(rename = "rotation_clock")]
    _rotation_clock: IgnoredAny,
}
