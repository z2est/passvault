//! 본문 JSON 읽기·쓰기.
//!
//! 읽기는 [`parse`] 하나뿐입니다. 모든 해석 오류를 고정 위치 이름이나 상한 종류로 바꾸고
//! `serde_json`의 오류 문구(입력 일부가 담길 수 있음)를 버립니다. 실패 위치는 스레드 지역
//! 칸에 남기고, 각 구역의 방문자가 값을 읽기 전에 위치를 적습니다.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::marker::PhantomData;

use passvault_types::body::CoreFields;
use passvault_types::limits::{
    MAX_BODY_PLAINTEXT, MAX_CONCURRENT_VALUES, MAX_FIELD_PATH_PARTS, MAX_FIELDS_PER_ENTRY,
    MAX_TAGS_PER_ENTRY, MAX_VECTOR_ENTRIES, check_counter,
};
use passvault_types::{ContentHash, EntryId, Epoch, FieldPath, InstallId, KeyId, Sealed};
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::ser::{self, SerializeMap, SerializeSeq, Serializer};
use serde::{Deserialize, Serialize};

use crate::body::{
    LegacyKey, MAX_ENTRY_RECORDS, MAX_LEGACY_KEYS, MAX_REMOVED, MAX_TOMBSTONES, VaultBody,
    check_public_len, check_tag, check_time,
};
use crate::dot::{Dot, VersionVector};
use crate::entry::{Entry, EntryKind, FieldClass, FieldContent, KindRecord, Tag};
use crate::error::{CrdtError, Limit};
use crate::store::{Dotted, MvRegister, OrMap, Payload};

// ============================================================ 읽기

thread_local! {
    static FAILURE: Cell<CrdtError> = const { Cell::new(CrdtError::Malformed("body")) };
    /// 이 해석에서 지금까지 읽은 지운 도트 수(`MAX_REMOVED`를 읽기 전에 셈).
    static REMOVED_READ: Cell<usize> = const { Cell::new(0) };
}

/// 이제부터 읽는 구역의 위치 이름을 적습니다.
fn at(location: &'static str) {
    FAILURE.with(|f| f.set(CrdtError::Malformed(location)));
}

/// 지금 위치에서 형식 오류. 문구는 버려지므로 내용이 없습니다.
fn bad<E: de::Error>() -> E {
    E::custom("invalid")
}

/// 상한 초과.
fn over<E: de::Error>(limit: Limit) -> E {
    FAILURE.with(|f| f.set(CrdtError::LimitExceeded(limit)));
    E::custom("limit")
}

/// 본문 JSON을 읽습니다([`VaultBody::from_json`]).
pub(crate) fn parse(body: &[u8]) -> Result<VaultBody, CrdtError> {
    if body.len() > MAX_BODY_PLAINTEXT {
        return Err(CrdtError::LimitExceeded(Limit::BodyPlaintext));
    }
    let core = CoreFields::parse(body)?;
    at("body");
    REMOVED_READ.with(|n| n.set(0));
    let mut de = serde_json::Deserializer::from_slice(body);
    let parsed = de
        .deserialize_map(BodyVisitor)
        .and_then(|b| de.end().map(|()| b));
    let mut parsed = parsed.map_err(|_| FAILURE.with(Cell::get))?;
    parsed.min_app_version = core.min_app_version;
    parsed.device_settings = core.device_settings;
    parsed.check_limits()?;
    parsed.check_causality()?;
    if parsed.prune() {
        // 정리 기준선이 덮는 기록이 남아 있습니다. 쓰는 쪽은 언제나 정리한 상태를 씁니다.
        return Err(CrdtError::Malformed("body.gc_baseline"));
    }
    Ok(parsed)
}

#[derive(Deserialize, Clone, Copy)]
#[serde(field_identifier, rename_all = "snake_case")]
enum BodyKey {
    MinAppVersion,
    DeviceSettings,
    Clock,
    GcBaseline,
    Acks,
    Devices,
    LegacyKeys,
    Entries,
    Tombstones,
}

struct BodyVisitor;

impl<'de> Visitor<'de> for BodyVisitor {
    type Value = VaultBody;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("body")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<VaultBody, A::Error> {
        // min_app_version은 CoreFields가 읽은 값으로 바꿉니다.
        let mut body = VaultBody::new(passvault_types::AppVersion::new(0, 0, 0));
        let mut seen = 0u16;
        loop {
            at("body");
            let Some(key) = map.next_key::<BodyKey>()? else {
                break;
            };
            if !first_time(&mut seen, key as u8) {
                return Err(bad());
            }
            match key {
                // CoreFields::parse가 이미 엄격하게 읽었습니다.
                BodyKey::MinAppVersion | BodyKey::DeviceSettings => {
                    map.next_value::<IgnoredAny>()?;
                }
                BodyKey::Clock => {
                    at("body.clock");
                    body.clock = map.next_value::<VvJson>()?.0;
                }
                BodyKey::GcBaseline => {
                    at("body.gc_baseline");
                    body.gc_baseline = map.next_value::<VvJson>()?.0;
                }
                BodyKey::Acks => {
                    at("body.acks");
                    body.acks = map.next_value::<AcksJson>()?.0;
                }
                BodyKey::Devices => {
                    at("body.devices");
                    map.next_value::<DevicesJson>()?;
                }
                BodyKey::LegacyKeys => {
                    at("body.legacy_keys");
                    body.legacy_keys = map.next_value::<LegacyKeysJson>()?.0;
                }
                BodyKey::Entries => {
                    at("body.entries");
                    body.entries = OrMap::from_map(map.next_value::<EntriesJson>()?.0);
                }
                BodyKey::Tombstones => {
                    at("body.tombstones");
                    body.tombstones = OrMap::from_map(map.next_value::<TombstonesJson>()?.0);
                }
            }
        }
        Ok(body)
    }
}

/// 맵 키를 두 번 받지 않았는지 비트로 셉니다(구조체 모양의 객체, 키 16개 이하).
fn first_time(seen: &mut u16, key: u8) -> bool {
    let bit = 1u16 << key;
    let first = *seen & bit == 0;
    *seen |= bit;
    first
}

/// 1 ~ `2^53 - 1` 정수. 실수, 지수 표기, 음수는 `u64` 해석에서 거부됩니다.
struct Counter(u64);

impl<'de> Deserialize<'de> for Counter {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let n = u64::deserialize(d)?;
        check_counter(n).map(Counter).map_err(|_| bad())
    }
}

/// 0 ~ `2^53 - 1` 정수(표시용 시각).
struct Time(u64);

impl<'de> Deserialize<'de> for Time {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let n = u64::deserialize(d)?;
        check_time(n).map(|()| Time(n)).map_err(|_| bad())
    }
}

/// 공개 값(64KiB 이하).
struct PublicText(String);

impl<'de> Deserialize<'de> for PublicText {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        check_public_len(&s).map_err(|_| over(Limit::PublicValue))?;
        Ok(PublicText(s))
    }
}

struct KindName(EntryKind);

impl<'de> Deserialize<'de> for KindName {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        EntryKind::parse(&s).map(KindName).ok_or_else(bad)
    }
}

/// 도트 `[설치 ID, 카운터, 내용 해시]`. 길이가 다른 배열은 `serde_json`이 거부합니다.
struct DotJson {
    dot: Dot,
    hash: ContentHash,
}

impl<'de> Deserialize<'de> for DotJson {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let (install, counter, hash) = <(InstallId, u64, ContentHash)>::deserialize(d)?;
        let dot = Dot::new(install, counter).map_err(|_| bad())?;
        Ok(Self { dot, hash })
    }
}

/// 지운 도트 `[설치 ID, 카운터]`. 지운 값의 내용 해시는 남기지 않습니다.
struct RemovedDotJson(Dot);

impl<'de> Deserialize<'de> for RemovedDotJson {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let (install, counter) = <(InstallId, u64)>::deserialize(d)?;
        Dot::new(install, counter).map(Self).map_err(|_| bad())
    }
}

/// 값이 있으면 `Some`. `null`은 거부합니다.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FieldRecordJson {
    dot: DotJson,
    #[serde(default, deserialize_with = "present")]
    value: Option<PublicText>,
    #[serde(default, deserialize_with = "present")]
    sealed: Option<Sealed>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KindRecordJson {
    dot: DotJson,
    value: KindName,
    updated_at: Time,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TagRecordJson {
    dot: DotJson,
    value: PublicText,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TombstoneRecordJson {
    dot: DotJson,
}

/// 레지스터에 레코드 하나를 넣습니다. 같은 도트가 이미 있으면 거부합니다.
fn push_live<V: Payload, E: de::Error>(
    register: &mut MvRegister<V>,
    dot: DotJson,
    value: V,
) -> Result<(), E> {
    let dotted = Dotted {
        hash: dot.hash,
        value,
    };
    if register.insert_live(dot.dot, dotted) {
        Ok(())
    } else {
        Err(bad())
    }
}

/// 비어 있지 않고 `max`개 이하인 배열.
struct ListSeed<R> {
    max: usize,
    limit: Limit,
    marker: PhantomData<R>,
}

impl<R> ListSeed<R> {
    fn new(max: usize, limit: Limit) -> Self {
        Self {
            max,
            limit,
            marker: PhantomData,
        }
    }
}

impl<'de, R: Deserialize<'de>> DeserializeSeed<'de> for ListSeed<R> {
    type Value = Vec<R>;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Vec<R>, D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de, R: Deserialize<'de>> Visitor<'de> for ListSeed<R> {
    type Value = Vec<R>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("list")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<R>, A::Error> {
        let mut out = Vec::new();
        while let Some(item) = seq.next_element()? {
            if out.len() == self.max {
                return Err(over(self.limit));
            }
            out.push(item);
        }
        if out.is_empty() {
            return Err(bad());
        }
        Ok(out)
    }
}

/// 지운 도트 배열. 본문 전체의 지운 도트 수(`MAX_REMOVED`)를 읽기 전에 셉니다.
fn read_removed<'de, A: SeqAccess<'de>>(seq: A) -> Result<Vec<RemovedDotJson>, A::Error> {
    let room = MAX_REMOVED.saturating_sub(REMOVED_READ.with(Cell::get));
    let dots = ListSeed::new(room, Limit::Removed).visit_seq(seq)?;
    REMOVED_READ.with(|n| n.set(n.get() + dots.len()));
    Ok(dots)
}

/// `read_removed`를 값 하나로 읽는 씨앗.
struct RemovedList;

impl<'de> DeserializeSeed<'de> for RemovedList {
    type Value = Vec<RemovedDotJson>;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for RemovedList {
    type Value = Vec<RemovedDotJson>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("removed")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        read_removed(seq)
    }
}

fn register_seed<R>() -> ListSeed<R> {
    ListSeed::new(MAX_CONCURRENT_VALUES, Limit::ConcurrentValues)
}

/// 중복 키를 거부하는 맵. 키를 읽기 전에 개수를 확인합니다.
fn visit_unique_map<'de, A, K, V>(
    mut map: A,
    max: usize,
    limit: Limit,
    mut value: impl FnMut(&mut A) -> Result<V, A::Error>,
) -> Result<BTreeMap<K, V>, A::Error>
where
    A: MapAccess<'de>,
    K: Deserialize<'de> + Ord,
{
    let mut out = BTreeMap::new();
    while let Some(key) = map.next_key::<K>()? {
        if out.len() == max {
            return Err(over(limit));
        }
        let v = value(&mut map)?;
        if out.insert(key, v).is_some() {
            return Err(bad());
        }
    }
    Ok(out)
}

macro_rules! map_json {
    ($name:ident, $key:ty, $value:ty, $max:expr, $limit:expr, |$map:ident| $read:expr) => {
        struct $name(BTreeMap<$key, $value>);

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = BTreeMap<$key, $value>;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str("map")
                    }
                    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                        visit_unique_map(map, $max, $limit, |$map| $read)
                    }
                }
                d.deserialize_map(V).map($name)
            }
        }
    };
}

map_json!(
    VvMap,
    InstallId,
    u64,
    MAX_VECTOR_ENTRIES,
    Limit::VectorEntries,
    |m| m.next_value::<Counter>().map(|c| c.0)
);

/// 버전 벡터 `{ "<설치 ID>": 카운터 }`.
struct VvJson(VersionVector);

impl<'de> Deserialize<'de> for VvJson {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(VvJson(VersionVector::from_map(VvMap::deserialize(d)?.0)))
    }
}

map_json!(
    AcksJson,
    InstallId,
    VersionVector,
    MAX_VECTOR_ENTRIES,
    Limit::VectorEntries,
    |m| m.next_value::<VvJson>().map(|v| v.0)
);

/// 지금 `devices`는 비어 있어야 합니다. 길이 0 배열에 원소가 있으면
/// `serde_json`이 거부합니다.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DevicesJson {
    #[serde(rename = "adds")]
    _adds: [IgnoredAny; 0],
    #[serde(rename = "removes")]
    _removes: [IgnoredAny; 0],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyKeyJson {
    epoch: Epoch,
    nonce: String,
    ct: String,
    rotation_clock: VvJson,
}

impl LegacyKeyJson {
    /// `nonce`, `ct`를 `Sealed`의 역직렬화로 확인합니다(이 크레이트는 base64 크레이트를 쓰지 않습니다).
    fn into_key<E: de::Error>(self) -> Result<LegacyKey, E> {
        use serde::de::value::{Error as ValueError, MapDeserializer};
        let parts = [("nonce", self.nonce.as_str()), ("ct", self.ct.as_str())];
        let sealed = Sealed::deserialize(MapDeserializer::<_, ValueError>::new(parts.into_iter()))
            .map_err(|_| bad::<E>())?;
        Ok(LegacyKey {
            epoch: self.epoch,
            sealed,
            rotation_clock: self.rotation_clock.0,
        })
    }
}

map_json!(
    LegacyKeysJson,
    KeyId,
    LegacyKey,
    MAX_LEGACY_KEYS,
    Limit::LegacyKeys,
    |m| m.next_value::<LegacyKeyJson>()?.into_key()
);

/// 삭제 기록 `{ "<항목 ID>": [ { "dot": … } ] }`.
struct TombstoneJson(MvRegister<()>);

impl<'de> Deserialize<'de> for TombstoneJson {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut register = MvRegister::default();
        for r in register_seed::<TombstoneRecordJson>().deserialize(d)? {
            push_live(&mut register, r.dot, ())?;
        }
        Ok(TombstoneJson(register))
    }
}

map_json!(
    TombstonesJson,
    EntryId,
    MvRegister<()>,
    MAX_TOMBSTONES,
    Limit::Tombstones,
    |m| m.next_value::<TombstoneJson>().map(|t| t.0)
);

// 항목 `{ "<항목 ID>": { kind, fields, tags, removed } }`. 지운 항목도 담으므로 상한은
// MAX_ENTRY_RECORDS입니다. 현재 값이 있는 항목 수는 해석 뒤에 확인합니다.
map_json!(
    EntriesJson,
    EntryId,
    Entry,
    MAX_ENTRY_RECORDS,
    Limit::Entries,
    |m| {
        let entry = m.next_value::<EntryJson>()?.0;
        at("body.entries");
        Ok(entry)
    }
);

#[derive(Deserialize, Clone, Copy)]
#[serde(field_identifier, rename_all = "snake_case")]
enum EntryKey {
    Kind,
    Fields,
    Tags,
    Removed,
}

struct EntryJson(Entry);

impl<'de> Deserialize<'de> for EntryJson {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_map(EntryVisitor).map(EntryJson)
    }
}

struct EntryVisitor;

impl<'de> Visitor<'de> for EntryVisitor {
    type Value = Entry;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("entry")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Entry, A::Error> {
        let mut entry = Entry::default();
        let mut seen_keys = 0u16;
        let mut live_fields = 0usize;
        loop {
            at("body.entries");
            let Some(key) = map.next_key::<EntryKey>()? else {
                break;
            };
            if !first_time(&mut seen_keys, key as u8) {
                return Err(bad());
            }
            match key {
                EntryKey::Kind => {
                    at("body.entries.kind");
                    for r in map.next_value_seed(register_seed::<KindRecordJson>())? {
                        let record = KindRecord {
                            kind: r.value.0,
                            updated_at: r.updated_at.0,
                        };
                        push_live(&mut entry.kind, r.dot, record)?;
                    }
                }
                EntryKey::Fields => {
                    at("body.entries.fields");
                    map.next_value_seed(FieldsSeed {
                        prefix: Vec::new(),
                        entry: &mut entry,
                        live_fields: &mut live_fields,
                        removed: false,
                    })?;
                }
                EntryKey::Tags => {
                    at("body.entries.tags");
                    // 원소 수와 원소마다의 도트 수는 해석 뒤 check_limits가 정확히 봅니다.
                    let max = MAX_TAGS_PER_ENTRY * MAX_CONCURRENT_VALUES;
                    let records = map.next_value_seed(ListSeed::<TagRecordJson>::new(
                        max,
                        Limit::TagsPerEntry,
                    ))?;
                    // 태그의 자리는 태그 값이 아니라 항목의 태그 집합 전체라, 도트 중복은
                    // 태그 값과 관계없이 레코드 전체에서 봅니다.
                    let mut dots = std::collections::BTreeSet::new();
                    for r in records {
                        let tag = r.value.0;
                        if check_tag(&tag).is_err()
                            || !dots.insert(r.dot.dot)
                            || !entry.tags.insert_live(Tag(tag), r.dot.dot, r.dot.hash)
                        {
                            return Err(bad());
                        }
                    }
                }
                EntryKey::Removed => {
                    at("body.entries.removed");
                    map.next_value_seed(RemovedSeed { entry: &mut entry })?;
                }
            }
        }
        at("body.entries");
        if crate::store::DotStore::is_empty(&entry) {
            return Err(bad());
        }
        Ok(entry)
    }
}

#[derive(Deserialize, Clone, Copy)]
#[serde(field_identifier, rename_all = "snake_case")]
enum RemovedKey {
    Kind,
    Fields,
    Tags,
}

/// 항목의 `removed`: `{ "kind": [도트], "fields": {경로와 같은 중첩: [도트]}, "tags": [도트] }`.
struct RemovedSeed<'a> {
    entry: &'a mut Entry,
}

impl<'de> DeserializeSeed<'de> for RemovedSeed<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for RemovedSeed<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("removed")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut seen_keys = 0u16;
        loop {
            at("body.entries.removed");
            let Some(key) = map.next_key::<RemovedKey>()? else {
                break;
            };
            if !first_time(&mut seen_keys, key as u8) {
                return Err(bad());
            }
            if let RemovedKey::Fields = key {
                map.next_value_seed(FieldsSeed {
                    prefix: Vec::new(),
                    entry: self.entry,
                    live_fields: &mut 0,
                    removed: true,
                })?;
                continue;
            }
            for RemovedDotJson(dot) in map.next_value_seed(RemovedList)? {
                let fresh = match key {
                    RemovedKey::Kind => self.entry.kind.insert_removed(dot),
                    _ => self.entry.tags.insert_removed(dot),
                };
                if !fresh {
                    return Err(bad());
                }
            }
        }
        if seen_keys == 0 {
            return Err(bad());
        }
        Ok(())
    }
}

/// 칸 경로를 따라 중첩된 객체. 잎은 배열입니다. `removed`이면 잎이 지운 도트 배열입니다.
///
/// 경로는 칸 경로 목록에 있어야 하고, 빈 객체와 빈 배열을 거부합니다. 빈 배열을
/// 거부하므로 같은 구역에서 같은 경로가 두 번 나오면 그 레지스터가 이미 채워져 있습니다.
struct FieldsSeed<'a> {
    prefix: Vec<String>,
    entry: &'a mut Entry,
    live_fields: &'a mut usize,
    removed: bool,
}

impl<'de> DeserializeSeed<'de> for FieldsSeed<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for FieldsSeed<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("fields")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        // 같은 객체의 중복 키는 잎이 아닌 가지(`env`, 칸 ID)에서도 거부합니다.
        // 본 키의 사본(환경변수 이름 등)은 태그처럼 버릴 때 덮이도록 `Tag`에 담습니다.
        let mut seen = std::collections::BTreeSet::new();
        while let Some(part) = map.next_key::<String>()? {
            if self.prefix.len() == MAX_FIELD_PATH_PARTS || !seen.insert(Tag(part.clone())) {
                return Err(bad());
            }
            let mut prefix = self.prefix.clone();
            prefix.push(part);
            map.next_value_seed(FieldsSeed {
                prefix,
                entry: self.entry,
                live_fields: self.live_fields,
                removed: self.removed,
            })?;
        }
        if seen.is_empty() {
            return Err(bad());
        }
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<(), A::Error> {
        let path = FieldPath::new(self.prefix).map_err(|_| bad::<A::Error>())?;
        let class = FieldClass::of(&path).ok_or_else(bad::<A::Error>)?;
        let register = self.entry.fields.entry(path);
        if self.removed {
            if register.removed().next().is_some() {
                return Err(bad());
            }
            for RemovedDotJson(dot) in read_removed(seq)? {
                if !register.insert_removed(dot) {
                    return Err(bad());
                }
            }
            return Ok(());
        }
        if !register.is_unset() {
            return Err(bad());
        }
        *self.live_fields += 1;
        if *self.live_fields > MAX_FIELDS_PER_ENTRY {
            return Err(over(Limit::FieldsPerEntry));
        }
        for r in register_seed::<FieldRecordJson>().visit_seq(seq)? {
            let content = match (class.is_sealed(), r.value, r.sealed) {
                (false, Some(PublicText(text)), None) => FieldContent::Text(text),
                (true, None, Some(sealed)) => FieldContent::Sealed(sealed),
                _ => return Err(bad()),
            };
            push_live(register, r.dot, content)?;
        }
        Ok(())
    }
}

// ============================================================ 쓰기

/// 본문 JSON을 씁니다([`VaultBody::to_json`]). 같은 상태는 언제나 같은 바이트가 됩니다.
///
/// 먼저 길이를 세고 정확한 크기의 버퍼에 한 번만 씁니다. 버퍼가 커지며 옛 버퍼에 본문
/// 조각이 남는 재할당이 없습니다.
pub(crate) fn write(body: &VaultBody) -> Result<Vec<u8>, CrdtError> {
    let len = encoded_len(body)?;
    // 병합이 크기 확인을 건너뛰는 데 쓰는 위쪽 경계가 실제 길이 이상인지 테스트에서 봅니다.
    debug_assert!(len <= body.json_len_bound());
    if len > MAX_BODY_PLAINTEXT {
        return Err(CrdtError::LimitExceeded(Limit::BodyPlaintext));
    }
    let out = BodyOut(body);
    let mut buf = Vec::with_capacity(len);
    serde_json::to_writer(&mut buf, &out).map_err(|_| CrdtError::Malformed("body"))?;
    Ok(buf)
}

/// 본문 JSON의 바이트 수. 쓰지 않고 셉니다.
pub(crate) fn encoded_len(body: &VaultBody) -> Result<usize, CrdtError> {
    let mut count = ByteCount(0);
    serde_json::to_writer(&mut count, &BodyOut(body)).map_err(|_| CrdtError::Malformed("body"))?;
    Ok(count.0)
}

struct ByteCount(usize);

impl io::Write for ByteCount {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct BodyOut<'a>(&'a VaultBody);

impl Serialize for BodyOut<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let b = self.0;
        let mut map = s.serialize_map(None)?;
        map.serialize_entry("min_app_version", &b.min_app_version)?;
        map.serialize_entry("clock", &VvOut(&b.clock))?;
        map.serialize_entry("gc_baseline", &VvOut(&b.gc_baseline))?;
        map.serialize_entry("acks", &AcksOut(&b.acks))?;
        map.serialize_entry("devices", &DevicesOut::default())?;
        map.serialize_entry("device_settings", &b.device_settings)?;
        if !b.legacy_keys.is_empty() {
            let keys = b.legacy_keys.iter().map(|(k, v)| (k, LegacyKeyOut::new(v)));
            map.serialize_entry("legacy_keys", &MapOut::new(keys))?;
        }
        let entries = b.entries.iter().map(|(k, v)| (k, EntryOut(v)));
        map.serialize_entry("entries", &MapOut::new(entries))?;
        let tombstones = b.tombstones.iter().map(|(k, v)| (k, TombstoneOut(v)));
        map.serialize_entry("tombstones", &MapOut::new(tombstones))?;
        map.end()
    }
}

/// 반복자를 한 번만 맵으로 씁니다.
struct MapOut<I>(Cell<Option<I>>);

impl<I> MapOut<I> {
    fn new(items: I) -> Self {
        Self(Cell::new(Some(items)))
    }
}

impl<I, K, V> Serialize for MapOut<I>
where
    I: Iterator<Item = (K, V)>,
    K: Serialize,
    V: Serialize,
{
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let items = self.0.take().ok_or_else(|| ser::Error::custom("once"))?;
        s.collect_map(items)
    }
}

struct VvOut<'a>(&'a VersionVector);

impl Serialize for VvOut<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_map(self.0.iter())
    }
}

struct AcksOut<'a>(&'a BTreeMap<InstallId, VersionVector>);

impl Serialize for AcksOut<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_map(self.0.iter().map(|(k, v)| (k, VvOut(v))))
    }
}

#[derive(Serialize, Default)]
struct DevicesOut {
    adds: [(); 0],
    removes: [(); 0],
}

/// `legacy_keys` 값. `Sealed`의 `nonce`, `ct`를 같은 객체에 평평하게 씁니다.
#[derive(Serialize)]
struct LegacyKeyOut<'a> {
    epoch: &'a Epoch,
    #[serde(flatten)]
    sealed: &'a Sealed,
    rotation_clock: VvOut<'a>,
}

impl<'a> LegacyKeyOut<'a> {
    fn new(key: &'a LegacyKey) -> Self {
        Self {
            epoch: &key.epoch,
            sealed: &key.sealed,
            rotation_clock: VvOut(&key.rotation_clock),
        }
    }
}

/// 도트. 값이 있는 레코드는 `[설치 ID, 카운터, 내용 해시]`, 지운 도트는 `[설치 ID, 카운터]`.
struct DotOut<'a>(&'a Dot, Option<&'a ContentHash>);

impl Serialize for DotOut<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut seq = s.serialize_seq(Some(if self.1.is_some() { 3 } else { 2 }))?;
        seq.serialize_element(&self.0.install())?;
        seq.serialize_element(&self.0.counter())?;
        if let Some(hash) = self.1 {
            seq.serialize_element(hash)?;
        }
        seq.end()
    }
}

/// 값이 있는 레코드 `{ "dot", "value" | "sealed", "updated_at" }`. 없는 칸은 쓰지 않습니다.
#[derive(Serialize)]
struct RecordOut<'a> {
    dot: DotOut<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sealed: Option<&'a Sealed>,
    #[serde(skip_serializing_if = "Option::is_none")]
    updated_at: Option<u64>,
}

impl<'a> RecordOut<'a> {
    fn dot(dot: &'a Dot, hash: &'a ContentHash) -> Self {
        Self {
            dot: DotOut(dot, Some(hash)),
            value: None,
            sealed: None,
            updated_at: None,
        }
    }
}

/// 반복자를 한 번만 배열로 씁니다.
struct SeqOut<I>(Cell<Option<I>>);

impl<I> SeqOut<I> {
    fn new(items: I) -> Self {
        Self(Cell::new(Some(items)))
    }
}

impl<I> Serialize for SeqOut<I>
where
    I: Iterator,
    I::Item: Serialize,
{
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let items = self.0.take().ok_or_else(|| ser::Error::custom("once"))?;
        s.collect_seq(items)
    }
}

struct EntryOut<'a>(&'a Entry);

impl Serialize for EntryOut<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let e = self.0;
        let mut map = s.serialize_map(None)?;
        if !e.kind.is_unset() {
            let records = e.kind.values().map(|(dot, v)| RecordOut {
                value: Some(v.value.kind.as_str()),
                updated_at: Some(v.value.updated_at),
                ..RecordOut::dot(dot, &v.hash)
            });
            map.serialize_entry("kind", &SeqOut::new(records))?;
        }
        let live = field_tree(e.fields().map(|(p, r)| (p, LiveField(r))))
            .ok_or_else(|| ser::Error::custom("fields"))?;
        if !live.is_empty() {
            map.serialize_entry("fields", &live)?;
        }
        if !e.tags.is_unset() {
            let records = e.tag_dots().flat_map(|(tag, dots)| {
                dots.iter().map(move |(dot, v)| RecordOut {
                    value: Some(tag),
                    ..RecordOut::dot(dot, &v.hash)
                })
            });
            map.serialize_entry("tags", &SeqOut::new(records))?;
        }
        let removed = RemovedEntryOut::new(e).ok_or_else(|| ser::Error::custom("removed"))?;
        if !removed.is_empty() {
            map.serialize_entry("removed", &removed)?;
        }
        map.end()
    }
}

struct LiveField<'a>(&'a MvRegister<FieldContent>);

impl Serialize for LiveField<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.values().map(|(dot, v)| {
            let record = RecordOut::dot(dot, &v.hash);
            match &v.value {
                FieldContent::Text(text) => RecordOut {
                    value: Some(text),
                    ..record
                },
                FieldContent::Sealed(sealed) => RecordOut {
                    sealed: Some(sealed),
                    ..record
                },
            }
        }))
    }
}

/// 칸 경로를 따라 중첩한 객체. 잎은 `L`을 씁니다.
enum Node<'a, L> {
    Leaf(L),
    Branch(BTreeMap<&'a str, Node<'a, L>>),
}

impl<L: Serialize> Serialize for Node<'_, L> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Leaf(leaf) => leaf.serialize(s),
            Self::Branch(children) => s.collect_map(children.iter()),
        }
    }
}

/// 경로들을 중첩 객체로 묶습니다. 한 경로가 다른 경로의 앞부분이면(목록상 없음) `None`.
fn field_tree<'a, L>(
    items: impl Iterator<Item = (&'a FieldPath, L)>,
) -> Option<BTreeMap<&'a str, Node<'a, L>>> {
    let mut root: BTreeMap<&'a str, Node<'a, L>> = BTreeMap::new();
    for (path, leaf) in items {
        let (last, init) = path.parts().split_last()?;
        let mut level = &mut root;
        for part in init {
            let node = level
                .entry(part.as_str())
                .or_insert_with(|| Node::Branch(BTreeMap::new()));
            level = match node {
                Node::Branch(children) => children,
                Node::Leaf(_) => return None,
            };
        }
        if level.insert(last.as_str(), Node::Leaf(leaf)).is_some() {
            return None;
        }
    }
    Some(root)
}

/// 지운 도트 배열.
struct RemovedDots<'a>(Vec<&'a Dot>);

impl Serialize for RemovedDots<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().map(|d| DotOut(d, None)))
    }
}

/// 항목의 `removed`. 빈 구역은 쓰지 않습니다.
#[derive(Serialize)]
struct RemovedEntryOut<'a> {
    #[serde(skip_serializing_if = "removed_is_empty")]
    kind: RemovedDots<'a>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    fields: BTreeMap<&'a str, Node<'a, RemovedDots<'a>>>,
    #[serde(skip_serializing_if = "removed_is_empty")]
    tags: RemovedDots<'a>,
}

fn removed_is_empty(dots: &RemovedDots<'_>) -> bool {
    dots.0.is_empty()
}

impl<'a> RemovedEntryOut<'a> {
    fn new(e: &'a Entry) -> Option<Self> {
        let fields = field_tree(
            e.all_fields()
                .filter(|(_, r)| r.removed().next().is_some())
                .map(|(p, r)| (p, RemovedDots(r.removed().collect()))),
        )?;
        Some(Self {
            kind: RemovedDots(e.kind.removed().collect()),
            fields,
            tags: RemovedDots(e.removed_tag_dots().collect()),
        })
    }

    fn is_empty(&self) -> bool {
        self.kind.0.is_empty() && self.fields.is_empty() && self.tags.0.is_empty()
    }
}

struct TombstoneOut<'a>(&'a MvRegister<()>);

impl Serialize for TombstoneOut<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.values().map(|(dot, v)| RecordOut::dot(dot, &v.hash)))
    }
}
