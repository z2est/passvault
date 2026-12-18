//! 볼트 본문 모델.

use std::collections::BTreeMap;

use passvault_types::body::SettingsRecord;
use passvault_types::limits::{
    MAX_CONCURRENT_VALUES, MAX_ENTRIES, MAX_FIELDS_PER_ENTRY, MAX_PUBLIC_VALUE, MAX_SAFE_INTEGER,
    MAX_TAGS_PER_ENTRY, MAX_VECTOR_ENTRIES,
};
use passvault_types::{
    AppVersion, ContentHash, ContentHashing, EntryId, Epoch, FieldPath, InstallId, KeyId, Location,
    PublicValue, Sealed,
};

use crate::dot::{Dot, VersionVector};
use crate::entry::{Entry, EntryKind, FieldClass, FieldContent, KindRecord, Tag};
use crate::error::{CrdtError, Limit};
use crate::store::{DotStore, Dotted, MvRegister, OrMap};

/// `legacy_keys`의 최대 개수.
pub const MAX_LEGACY_KEYS: usize = 4;

/// 키 교체 유예 기간의 옛 볼트 키.
///
/// 넣는 것은 [`VaultBody::record_rotation`]과 [`VaultBody::insert_legacy_key`]이고, 정리
/// 기준선이 `rotation_clock`을 덮으면(모든 참여 기기가 교체 뒤 상태를 확인함) 병합과 정리가
/// 지웁니다. 봉인하고 여는 것은 `core`의 일입니다.
///
/// # Security
///
/// `sealed`는 `legacy-key` 용도로 봉인된 옛 볼트 키이고 이 크레이트는 열지 않습니다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyKey {
    /// 옛 키 세대 번호.
    pub epoch: Epoch,
    /// 봉인된 옛 볼트 키(JSON의 `nonce`, `ct`).
    pub sealed: Sealed,
    /// 교체한 순간 교체한 기기의 버전 벡터.
    pub rotation_clock: VersionVector,
}

/// 열린 볼트 본문. 상태 기반 CRDT이며 [`VaultBody::merge`]로 합칩니다.
///
/// - `clock`: 본문 전체의 버전 벡터(인과 문맥).
/// - `entries`: 항목 OR-Map. 항목마다 존재 레지스터, 칸 OR-Map, 태그 OR-Set.
/// - `tombstones`: 항목마다 삭제 작업의 도트(MV-Register).
/// - `min_app_version`, `device_settings`: [`passvault_types::body::CoreFields::parse`]가 읽은
///   값을 그대로 씁니다.
/// - `gc_baseline`, `acks`: 정리 기준선과 기기별 확인 벡터(삭제 기록 정리).
/// - `legacy_keys`: 키 교체 유예 기간의 옛 키.
///
/// # Security
///
/// 비밀 칸은 봉인된 바이트(`Sealed`)와 호출한 쪽이 준 내용 해시로만 다루고 열지 않습니다.
/// 공개 값의 해시는 호출한 쪽이 넘긴 [`ContentHashing`] 핸들로만 계산합니다. 병합과 최신
/// 판단에 시계를 쓰지 않습니다. `updated_at`은 표시용입니다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultBody {
    pub(crate) min_app_version: AppVersion,
    pub(crate) device_settings: BTreeMap<InstallId, SettingsRecord>,
    pub(crate) clock: VersionVector,
    pub(crate) gc_baseline: VersionVector,
    pub(crate) acks: BTreeMap<InstallId, VersionVector>,
    pub(crate) legacy_keys: BTreeMap<KeyId, LegacyKey>,
    pub(crate) entries: OrMap<EntryId, Entry>,
    pub(crate) tombstones: OrMap<EntryId, MvRegister<()>>,
}

impl VaultBody {
    /// 빈 본문.
    pub fn new(min_app_version: AppVersion) -> Self {
        Self {
            min_app_version,
            device_settings: BTreeMap::new(),
            clock: VersionVector::new(),
            gc_baseline: VersionVector::new(),
            acks: BTreeMap::new(),
            legacy_keys: BTreeMap::new(),
            entries: OrMap::default(),
            tombstones: OrMap::default(),
        }
    }

    // ---- 읽기 ----

    /// 이 볼트를 열 수 있는 최소 앱 버전.
    pub fn min_app_version(&self) -> AppVersion {
        self.min_app_version
    }

    /// 설치마다 마지막 보안 설정 기록.
    pub fn device_settings(&self) -> &BTreeMap<InstallId, SettingsRecord> {
        &self.device_settings
    }

    /// 본문의 버전 벡터.
    pub fn clock(&self) -> &VersionVector {
        &self.clock
    }

    /// 정리 기준선: 이 벡터가 덮는 삭제 기록과 지운 도트는 정리되어 본문에 없습니다.
    pub fn gc_baseline(&self) -> &VersionVector {
        &self.gc_baseline
    }

    /// 기기별 확인 벡터: 기기(설치 ID)마다 그 기기가 확인한 상태의 `clock`.
    pub fn acks(&self) -> &BTreeMap<InstallId, VersionVector> {
        &self.acks
    }

    /// 키 교체 유예 기간의 옛 볼트 키.
    pub fn legacy_keys(&self) -> &BTreeMap<KeyId, LegacyKey> {
        &self.legacy_keys
    }

    /// 현재 값이 있는 항목.
    pub fn entry(&self, id: &EntryId) -> Option<&Entry> {
        self.entries.get(id).filter(|e| e.is_live())
    }

    /// 현재 값이 있는 항목을 ID 순으로 돌려줍니다.
    pub fn entries(&self) -> impl Iterator<Item = (&EntryId, &Entry)> {
        self.entries.iter().filter(|(_, e)| e.is_live())
    }

    /// 모든 항목 기록. 삭제되어 지운 도트(`removed`)만 남은 항목도 포함합니다.
    pub fn all_entries(&self) -> impl Iterator<Item = (&EntryId, &Entry)> {
        self.entries.iter()
    }

    /// 삭제 기록: 항목마다 삭제 작업의 도트와 내용 해시.
    pub fn tombstones(&self) -> impl Iterator<Item = (&EntryId, &MvRegister<()>)> {
        self.tombstones.iter()
    }

    /// 칸 값 하나의 내용 해시. 비밀 칸을 열 때 `core`에 넘깁니다.
    pub fn hash_of(&self, entry: &EntryId, path: &FieldPath, dot: &Dot) -> Option<ContentHash> {
        self.entry(entry)?.field(path)?.get(dot).map(|v| v.hash)
    }

    /// 그 설치가 다음에 쓸 도트. 상태를 바꾸지 않습니다.
    ///
    /// 비밀 칸은 이 도트로 봉인한 뒤(AAD에 도트가 들어갑니다)
    /// [`VaultBody::set_sealed`]에 같은 도트를 넘깁니다.
    pub fn next_dot(&self, install: InstallId) -> Result<Dot, CrdtError> {
        self.clock.next_dot(install)
    }

    // ---- 쓰기 ----
    //
    // 모든 쓰기는 먼저 모든 조건을 확인한 뒤 상태를 바꿉니다. 실패하면 상태는 그대로입니다.
    // 값을 더하는 쓰기(칸 쓰기, 태그 더하기)는 마지막에 존재 레지스터를 새 도트로 다시
    // 씁니다(touch). 그래서 다른 기기의 삭제와 동시에 고친 항목은 종류와 고친 칸을 잃지
    // 않습니다. 지우기만 하는 쓰기(칸 지우기, 태그 지우기)는 시계만 올리므로 동시 삭제가
    // 이깁니다.

    /// 최소 앱 버전을 올립니다. 내리지 않습니다.
    pub fn raise_min_app_version(&mut self, version: AppVersion) {
        self.min_app_version = self.min_app_version.max(version);
    }

    /// 설치 `install`의 보안 설정 기록을 씁니다.
    ///
    /// `record`는 core `SignedSettings::record`의 `(settings_counter, settings_digest)`입니다. 앱은 이
    /// 기록을 넣은 본문을 먼저 저장한 뒤 `device.json`을 씁니다.
    ///
    /// 병합 규칙(설치마다 `(counter, digest)`가 큰 쪽)과 맞도록 기록을 올리기만 합니다. 같은 기록이면
    /// 아무것도 바꾸지 않습니다. 카운터가 지금 기록 이하인 다른 기록(되돌리기, 같은 카운터의 다른
    /// 다이제스트)은 `SettingsStale`, 카운터가 1 ~ `2^53 - 1` 밖이면 `LimitExceeded(Counter)`, 새
    /// 설치의 기록이 256개를 넘으면 `LimitExceeded(VectorEntries)`이고 상태는 그대로입니다.
    ///
    /// `min_app_version`처럼 `clock`을 올리지 않습니다. 병합이 `clock`과 무관하게 설치마다 큰 쪽을
    /// 고르기 때문입니다. 상태 해시에는 들어갑니다.
    pub fn record_settings(
        &mut self,
        install: InstallId,
        record: SettingsRecord,
    ) -> Result<(), CrdtError> {
        if record.counter == 0 || record.counter > MAX_SAFE_INTEGER {
            return Err(CrdtError::LimitExceeded(Limit::Counter));
        }
        match self.device_settings.get(&install) {
            Some(current) if *current == record => return Ok(()),
            Some(current) if record.counter <= current.counter => {
                return Err(CrdtError::SettingsStale);
            }
            None if self.device_settings.len() >= MAX_VECTOR_ENTRIES => {
                return Err(CrdtError::LimitExceeded(Limit::VectorEntries));
            }
            _ => {}
        }
        self.device_settings.insert(install, record);
        Ok(())
    }

    /// 새 항목을 만듭니다. 같은 ID의 항목 기록이나 삭제 기록이 있으면 `EntryExists`입니다.
    pub fn create_entry(
        &mut self,
        id: EntryId,
        kind: EntryKind,
        install: InstallId,
        now: u64,
        hasher: &dyn ContentHashing,
    ) -> Result<(), CrdtError> {
        check_time(now)?;
        if self.entries.contains_key(&id) || self.tombstones.contains_key(&id) {
            return Err(CrdtError::EntryExists);
        }
        // 기록 수가 상한보다 작으면 현재 값이 있는 항목도 상한보다 작습니다.
        let records = self.entries.key_count();
        if records >= MAX_ENTRY_RECORDS
            || (records >= MAX_ENTRIES && self.entries().count() >= MAX_ENTRIES)
        {
            return Err(CrdtError::LimitExceeded(Limit::Entries));
        }
        let dot = self.next_dot(install)?;
        let record = kind_record(id, kind, now, hasher);
        self.entries.entry(id).kind.write(dot, record);
        self.clock.advance(dot);
        Ok(())
    }

    /// 공개 칸에 값을 씁니다. 이 상태가 본 그 칸의 값(충돌한 값 모두)을 덮으므로 충돌 해결도
    /// 이 함수로 합니다.
    ///
    /// `dot`은 [`VaultBody::next_dot`]의 결과여야 합니다. 내용 해시는 `hasher`로 계산합니다.
    ///
    /// `["file_size"]`에는 앞자리 0이 없는 10진수(`0` ~ `2^53 - 1`)만 씁니다. 아니면
    /// `InvalidValue`입니다. 본문 해석은 이 칸의 값을 검사하지 않습니다([`crate::paths::file_size`]).
    pub fn set_text(
        &mut self,
        entry: EntryId,
        path: &FieldPath,
        dot: Dot,
        value: &str,
        now: u64,
        hasher: &dyn ContentHashing,
    ) -> Result<(), CrdtError> {
        check_public_len(value)?;
        crate::entry::check_text_value(path, value)?;
        self.write_field(entry, path, dot, false, now, hasher, |loc| Dotted {
            hash: hasher.hash_public(loc, &PublicValue::Text(value)),
            value: FieldContent::Text(value.to_owned()),
        })
    }

    /// 비밀 칸(`secret`) 또는 파일 참조(`file`)에 봉인된 값을 씁니다. 충돌 해결도 이 함수로
    /// 합니다.
    ///
    /// `dot`은 [`VaultBody::next_dot`]의 결과이고, `sealed`와 `hash`는 호출한 쪽(`core`)이 그
    /// 도트로 봉인하고 계산한 값입니다. 이 크레이트는 그대로 보관합니다.
    /// `hasher`는 존재 레지스터를 다시 쓸 때만 씁니다.
    #[expect(
        clippy::too_many_arguments,
        reason = "도트, 해시, 봉인 값을 따로 받습니다"
    )]
    pub fn set_sealed(
        &mut self,
        entry: EntryId,
        path: &FieldPath,
        dot: Dot,
        hash: ContentHash,
        sealed: Sealed,
        now: u64,
        hasher: &dyn ContentHashing,
    ) -> Result<(), CrdtError> {
        self.write_field(entry, path, dot, true, now, hasher, |_| Dotted {
            hash,
            value: FieldContent::Sealed(sealed),
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "set_text와 set_sealed가 함께 쓰는 내부 함수"
    )]
    fn write_field(
        &mut self,
        entry: EntryId,
        path: &FieldPath,
        dot: Dot,
        sealed: bool,
        now: u64,
        hasher: &dyn ContentHashing,
        make: impl FnOnce(&Location) -> Dotted<FieldContent>,
    ) -> Result<(), CrdtError> {
        check_time(now)?;
        match FieldClass::of(path) {
            None => return Err(CrdtError::PathNotAllowed),
            Some(class) if class.is_sealed() != sealed => return Err(CrdtError::WrongClass),
            Some(_) => {}
        }
        if dot != self.next_dot(dot.install())? {
            return Err(CrdtError::DotOutOfOrder);
        }
        let (current, kind) = self.edit_target(&entry, Some(path))?;
        if current.field(path).is_none() && current.live_field_count() >= MAX_FIELDS_PER_ENTRY {
            return Err(CrdtError::LimitExceeded(Limit::FieldsPerEntry));
        }
        let touch = dot.successor()?;
        let value = make(&Location::Field {
            entry,
            path: path.clone(),
        });
        self.entries
            .entry(entry)
            .fields
            .entry(path.clone())
            .write(dot, value);
        self.touch(entry, kind, touch, now, hasher);
        Ok(())
    }

    /// 칸을 지웁니다(환경변수 지우기 포함). 그 칸의 본 값들의 도트가 `removed`가 됩니다.
    ///
    /// 지우기만 하는 연산이라 존재 레지스터를 다시 쓰지 않습니다. 그래서 다른 기기가 동시에
    /// 항목을 지우면 삭제가 이깁니다. 시계는 어디에도 쓰지 않는 도트 하나로 올립니다.
    pub fn remove_field(
        &mut self,
        entry: EntryId,
        path: &FieldPath,
        install: InstallId,
    ) -> Result<(), CrdtError> {
        let (current, _) = self.edit_target(&entry, Some(path))?;
        let Some(register) = current.field(path) else {
            return Err(CrdtError::NoField);
        };
        self.check_removed_room(register.value_count())?;
        let dot = self.next_dot(install)?;
        if let Some(register) = self.entries.entry(entry).fields.get_mut(path) {
            register.clear();
        }
        self.prune_entry(&entry);
        self.bump(dot);
        Ok(())
    }

    /// 태그를 더합니다. 이미 있으면 아무것도 바꾸지 않습니다. 빈 태그는 `InvalidValue`입니다.
    pub fn add_tag(
        &mut self,
        entry: EntryId,
        tag: &str,
        install: InstallId,
        now: u64,
        hasher: &dyn ContentHashing,
    ) -> Result<(), CrdtError> {
        check_time(now)?;
        check_tag(tag)?;
        let (current, kind) = self.edit_target(&entry, None)?;
        let tag = Tag(tag.to_owned());
        if current.tags.contains(&tag) {
            return Ok(());
        }
        if current.tags.element_count() >= MAX_TAGS_PER_ENTRY {
            return Err(CrdtError::LimitExceeded(Limit::TagsPerEntry));
        }
        let dot = self.next_dot(install)?;
        let touch = dot.successor()?;
        let hash = hasher.hash_public(&Location::Tag(entry), &PublicValue::Tag(&tag.0));
        self.entries.entry(entry).tags.add(tag, dot, hash);
        self.touch(entry, kind, touch, now, hasher);
        Ok(())
    }

    /// 태그를 지웁니다. 없으면 아무것도 바꾸지 않습니다. 본 도트가 `removed`가 됩니다.
    ///
    /// [`VaultBody::remove_field`]처럼 존재 레지스터를 다시 쓰지 않고 시계만 올립니다.
    pub fn remove_tag(
        &mut self,
        entry: EntryId,
        tag: &str,
        install: InstallId,
    ) -> Result<(), CrdtError> {
        let (current, _) = self.edit_target(&entry, None)?;
        let tag = Tag(tag.to_owned());
        let Some(dots) = current.tags.dots_of(&tag) else {
            return Ok(());
        };
        self.check_removed_room(dots)?;
        let dot = self.next_dot(install)?;
        self.entries.entry(entry).tags.remove(&tag);
        self.prune_entry(&entry);
        self.bump(dot);
        Ok(())
    }

    /// 항목을 지웁니다. 본 값(존재, 칸, 태그)의 도트가 모두 `removed`가 되고 값은 지워지며,
    /// 삭제 작업의 도트를 삭제 기록에 씁니다.
    ///
    /// 다른 기기가 이 삭제를 보지 못하고 동시에 고친 값은 병합 뒤 남습니다(삭제와
    /// 수정이 충돌하면 수정을 살림). 이때 남는 것은 그 기기가 고친 칸과 존재
    /// 값이고, 이 기기가 본 나머지 칸은 지워진 채입니다.
    pub fn delete_entry(
        &mut self,
        entry: EntryId,
        install: InstallId,
        hasher: &dyn ContentHashing,
    ) -> Result<(), CrdtError> {
        let Some(current) = self.entry(&entry) else {
            return Err(CrdtError::NoEntry);
        };
        if !self.tombstones.contains_key(&entry) && self.tombstones.key_count() >= MAX_TOMBSTONES {
            return Err(CrdtError::LimitExceeded(Limit::Tombstones));
        }
        self.check_removed_room(current.live_count())?;
        let dot = self.next_dot(install)?;
        let hash = hasher.hash_public(&Location::Tombstone(entry), &PublicValue::Tombstone);
        self.entries.entry(entry).clear();
        self.prune_entry(&entry);
        self.tombstones
            .entry(entry)
            .write(dot, Dotted { hash, value: () });
        self.clock.advance(dot);
        Ok(())
    }

    /// 고칠 수 있는 항목과 그 종류. 칸 경로를 주면 그 종류가 쓸 수 있는 칸인지도 봅니다.
    fn edit_target(
        &self,
        entry: &EntryId,
        path: Option<&FieldPath>,
    ) -> Result<(&Entry, EntryKind), CrdtError> {
        let current = self.entry(entry).ok_or(CrdtError::NoEntry)?;
        let kind = current.kind().ok_or(CrdtError::KindUnknown)?;
        if path.is_some_and(|p| !kind.allows(p)) {
            return Err(CrdtError::PathNotAllowed);
        }
        Ok((current, kind))
    }

    /// 값을 더한 연산(칸 쓰기, 태그 더하기)의 마지막 단계: 존재 레지스터를 `touch`로 다시
    /// 쓰고 시계를 올립니다. 그래서 다른 기기의 삭제와 동시에 고친 항목이 종류를 잃지
    /// 않습니다. `touch`는 이 연산의 마지막 도트입니다.
    fn touch(
        &mut self,
        entry: EntryId,
        kind: EntryKind,
        touch: Dot,
        now: u64,
        hasher: &dyn ContentHashing,
    ) {
        let record = kind_record(entry, kind, now, hasher);
        self.entries.entry(entry).kind.write(touch, record);
        self.clock.advance(touch);
    }

    /// 지우기 연산의 뒤처리: 정리 기준선이 덮는 지운 도트는 남기지 않습니다.
    ///
    /// `removed`는 지운 **값**의 도트이므로, 모든 참여 기기가 이미 본 값을 지우면 그 기록은
    /// 곧바로 정리 대상입니다. 비게 된 칸과 항목 기록도 지웁니다.
    fn prune_entry(&mut self, id: &EntryId) {
        if let Some(entry) = self.entries.get_mut(id) {
            entry.prune_removed(&self.gc_baseline);
        }
        self.entries.remove_if_empty(id);
    }

    /// 지운 도트 `added`개를 더해도 `removed` 상한 안인지.
    fn check_removed_room(&self, added: usize) -> Result<(), CrdtError> {
        if self.entries.removed_count().saturating_add(added) > MAX_REMOVED {
            return Err(CrdtError::LimitExceeded(Limit::Removed));
        }
        Ok(())
    }

    /// 지우기만 한 연산의 마지막 단계: 어디에도 쓰지 않는 도트 하나로 시계를 올립니다.
    /// 상태가 바뀌면 `clock`도 바뀌어야, `clock`이 같은 두 상태를 같다고 볼 수 있습니다.
    fn bump(&mut self, dot: Dot) {
        self.clock.advance(dot);
    }

    /// 개수 상한. 병합 결과와 해석 결과에 씁니다.
    pub(crate) fn check_limits(&self) -> Result<(), CrdtError> {
        let limit = |l| Err(CrdtError::LimitExceeded(l));
        let mut vectors = [&self.clock, &self.gc_baseline]
            .into_iter()
            .chain(self.acks.values())
            .chain(self.legacy_keys.values().map(|k| &k.rotation_clock));
        if self.acks.len() > MAX_VECTOR_ENTRIES
            || self.device_settings.len() > MAX_VECTOR_ENTRIES
            || vectors.any(|v| v.len() > MAX_VECTOR_ENTRIES)
        {
            return limit(Limit::VectorEntries);
        }
        if self.legacy_keys.len() > MAX_LEGACY_KEYS {
            return limit(Limit::LegacyKeys);
        }
        if self.tombstones.key_count() > MAX_TOMBSTONES {
            return limit(Limit::Tombstones);
        }
        if self.entries.removed_count() > MAX_REMOVED {
            return limit(Limit::Removed);
        }
        // 해석기와 같은 상한. 넘으면 병합은 되어도 쓴 본문을 다시 읽지 못합니다.
        if self.entries.key_count() > MAX_ENTRY_RECORDS {
            return limit(Limit::Entries);
        }
        if self
            .tombstones
            .values()
            .any(|r| r.value_count() > MAX_CONCURRENT_VALUES)
        {
            return limit(Limit::ConcurrentValues);
        }
        let mut live_entries = 0usize;
        for entry in self.entries.values() {
            let mut live_fields = 0usize;
            for (_, register) in entry.fields() {
                live_fields += 1;
                if register.value_count() > MAX_CONCURRENT_VALUES {
                    return limit(Limit::ConcurrentValues);
                }
            }
            if entry.kind.value_count() > MAX_CONCURRENT_VALUES
                || entry
                    .tags
                    .dotted()
                    .any(|(_, dots)| dots.len() > MAX_CONCURRENT_VALUES)
            {
                return limit(Limit::ConcurrentValues);
            }
            if live_fields > MAX_FIELDS_PER_ENTRY {
                return limit(Limit::FieldsPerEntry);
            }
            if entry.tags.element_count() > MAX_TAGS_PER_ENTRY {
                return limit(Limit::TagsPerEntry);
            }
            live_entries += usize::from(entry.is_live());
        }
        if live_entries > MAX_ENTRIES {
            return limit(Limit::Entries);
        }
        Ok(())
    }

    /// 해석한 상태의 인과 조건. 병합 규칙과 정리 규칙이 성립하는 전제입니다.
    ///
    /// - 모든 도트(현재 값과 `removed`)를 `clock`이 덮습니다.
    /// - 같은 자리의 현재 값과 `removed`가 겹치지 않고, 한 도트는 본문 전체에서 한 자리에만
    ///   있습니다(한 연산은 새 도트를 씁니다. 두 자리에 있으면 설치 ID 복제입니다).
    /// - `gc_baseline`, `acks`의 각 벡터, `legacy_keys`의 `rotation_clock`은 `clock` 안이고,
    ///   `acks`에 빈 벡터가 없습니다.
    pub(crate) fn check_causality(&self) -> Result<(), CrdtError> {
        let clock = &self.clock;
        let mut covered = |d: &Dot| clock.contains(d);
        if !self.entries.all_dots(&mut covered) || !self.tombstones.all_dots(&mut covered) {
            return Err(CrdtError::Malformed("body.clock"));
        }
        if self.entries.values().any(Entry::overlaps) {
            return Err(CrdtError::Malformed("body.entries.removed"));
        }
        let mut dots = Vec::new();
        let mut collect = |d: &Dot| {
            dots.push(*d);
            true
        };
        self.entries.all_dots(&mut collect);
        self.tombstones.all_dots(&mut collect);
        dots.sort_unstable();
        if dots.windows(2).any(|w| w[0] == w[1]) {
            return Err(CrdtError::Malformed("body.dots"));
        }
        if !clock.dominates(&self.gc_baseline) {
            return Err(CrdtError::Malformed("body.gc_baseline"));
        }
        if self
            .acks
            .values()
            .any(|a| a.is_empty() || !clock.dominates(a))
        {
            return Err(CrdtError::Malformed("body.acks"));
        }
        if self
            .legacy_keys
            .values()
            .any(|k| !clock.dominates(&k.rotation_clock))
        {
            return Err(CrdtError::Malformed("body.legacy_keys"));
        }
        Ok(())
    }
}

/// 본문 전체의 지운 도트(`removed`) 수의 상한.
///
/// 정리 전까지 쌓이는 값입니다. 상태 해시는 레코드마다 정규 인코딩을 따로
/// 만들어 정렬하므로 이 수가 상태 해시의 메모리를 묶습니다. 항목 상한(20,000)마다 지운 도트
/// 10개 정도를 담는 크기입니다.
pub const MAX_REMOVED: usize = 200_000;

/// 삭제 기록이 있는 항목 수의 상한. 항목 상한과 같습니다. 정리 전에는 지운 항목이 쌓입니다.
pub const MAX_TOMBSTONES: usize = MAX_ENTRIES;

/// `entries`의 키(지운 항목 포함) 수의 상한. 항목 상한과 삭제 기록 상한의 합이고, 해석기와
/// 쓰기 연산, 병합이 같은 값을 씁니다.
pub const MAX_ENTRY_RECORDS: usize = MAX_ENTRIES + MAX_TOMBSTONES;

fn kind_record(
    entry: EntryId,
    kind: EntryKind,
    now: u64,
    hasher: &dyn ContentHashing,
) -> Dotted<KindRecord> {
    Dotted {
        hash: hasher.hash_public(&Location::Entry(entry), &PublicValue::Kind(kind.as_str())),
        value: KindRecord {
            kind,
            updated_at: now,
        },
    }
}

/// 표시용 시각은 0 ~ `2^53 - 1`입니다.
pub(crate) fn check_time(now: u64) -> Result<(), CrdtError> {
    if now > MAX_SAFE_INTEGER {
        return Err(CrdtError::LimitExceeded(Limit::Counter));
    }
    Ok(())
}

pub(crate) fn check_tag(tag: &str) -> Result<(), CrdtError> {
    if tag.is_empty() {
        return Err(CrdtError::InvalidValue);
    }
    check_public_len(tag)
}

/// 공개 칸 값과 태그는 64KiB 이하입니다.
pub(crate) fn check_public_len(value: &str) -> Result<(), CrdtError> {
    if value.len() > MAX_PUBLIC_VALUE {
        return Err(CrdtError::LimitExceeded(Limit::PublicValue));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use passvault_types::{AppVersion, ContentHash, ContentHashing, EntryId, InstallId, Location};
    use passvault_types::{PublicValue, Sealed};

    use super::*;
    use crate::entry::paths;
    use crate::probe;

    struct ZeroHasher;

    impl ContentHashing for ZeroHasher {
        fn hash_public(&self, _: &Location, _: &PublicValue<'_>) -> ContentHash {
            ContentHash::from_bytes([0; 32])
        }
    }

    const NOW: u64 = 1_765_152_000;

    fn text(body: &mut VaultBody, install: InstallId, entry: EntryId, path: &FieldPath, v: &str) {
        let dot = body.next_dot(install).unwrap();
        body.set_text(entry, path, dot, v, NOW, &ZeroHasher)
            .unwrap();
    }

    fn secret(body: &mut VaultBody, install: InstallId, entry: EntryId, path: &FieldPath) {
        let dot = body.next_dot(install).unwrap();
        let sealed = Sealed::from_parts([7; 24], vec![7; 32]).unwrap();
        let hash = ContentHash::from_bytes([dot.counter() as u8; 32]);
        body.set_sealed(entry, path, dot, hash, sealed, NOW, &ZeroHasher)
            .unwrap();
    }

    /// 로그인(공개 칸 셋, 태그 둘, 비밀 칸, 지운 칸), 환경변수, 삭제한 항목, 두 기기가 같은 칸을
    /// 고친 충돌이 있는 본문.
    fn sample() -> VaultBody {
        let (a, b) = (
            InstallId::from_bytes([1; 16]),
            InstallId::from_bytes([2; 16]),
        );
        let (login, env, gone) = (
            EntryId::from_bytes([1; 16]),
            EntryId::from_bytes([2; 16]),
            EntryId::from_bytes([3; 16]),
        );
        let mut body = VaultBody::new(AppVersion::new(1, 0, 0));
        body.create_entry(login, EntryKind::Login, a, NOW, &ZeroHasher)
            .unwrap();
        text(&mut body, a, login, &paths::title(), "Example Title");
        text(&mut body, a, login, &paths::username(), "dev@example.com");
        text(&mut body, a, login, &paths::url(), "https://example.com");
        body.add_tag(login, "work", a, NOW, &ZeroHasher).unwrap();
        body.add_tag(login, "infra", a, NOW, &ZeroHasher).unwrap();
        secret(&mut body, a, login, &paths::password());
        body.remove_field(login, &paths::url(), a).unwrap();
        body.create_entry(env, EntryKind::Env, a, NOW, &ZeroHasher)
            .unwrap();
        secret(&mut body, a, env, &paths::env("API_KEY").unwrap());
        body.create_entry(gone, EntryKind::Note, a, NOW, &ZeroHasher)
            .unwrap();
        text(&mut body, a, gone, &paths::title(), "Old Note");
        body.delete_entry(gone, a, &ZeroHasher).unwrap();

        let mut other = body.clone();
        text(&mut body, a, login, &paths::title(), "Title A");
        text(&mut other, b, login, &paths::title(), "Title B");
        body.merge_sync(&other, a, b).unwrap();
        assert!(body.entry(&login).unwrap().has_conflict());
        body
    }

    /// [`sample`]에 남은 공개 문자열의 바이트 수: 제목 충돌 두 값, 아이디, 태그 둘. 지운 URL과 삭제한
    /// 항목의 제목은 지울 때 이미 덮였습니다. 칸 경로는 `types`의 `FieldPath`가 덮고 그 테스트가 셉니다.
    const SAMPLE_PUBLIC_BYTES: usize =
        "Title A".len() + "Title B".len() + "dev@example.com".len() + "work".len() + "infra".len();

    #[test]
    fn dropping_body_wipes_every_public_text_and_tag() {
        let body = sample();
        let copy = body.clone();
        assert_eq!(probe::during(|| drop(body)), SAMPLE_PUBLIC_BYTES);
        assert_eq!(probe::during(|| drop(copy)), SAMPLE_PUBLIC_BYTES);
    }

    #[test]
    fn overwritten_and_removed_values_are_wiped_at_once() {
        let a = InstallId::from_bytes([1; 16]);
        let id = EntryId::from_bytes([1; 16]);
        let mut body = VaultBody::new(AppVersion::new(1, 0, 0));
        body.create_entry(id, EntryKind::Login, a, NOW, &ZeroHasher)
            .unwrap();
        text(&mut body, a, id, &paths::title(), "Example Title");
        let wiped = probe::during(|| text(&mut body, a, id, &paths::title(), "New"));
        assert_eq!(wiped, "Example Title".len());
        let wiped = probe::during(|| body.remove_field(id, &paths::title(), a).unwrap());
        assert_eq!(wiped, "New".len());
        body.add_tag(id, "private-tag", a, NOW, &ZeroHasher)
            .unwrap();
        // 지우는 태그와 찾으려고 만든 사본, 둘 다 덮습니다.
        let wiped = probe::during(|| body.remove_tag(id, "private-tag", a).unwrap());
        assert_eq!(wiped, 2 * "private-tag".len());
    }

    #[test]
    fn parsed_body_is_wiped_like_built_body() {
        let body = sample();
        let json = body.to_json().unwrap();
        let mut parsed = None;
        // 해석 중 만든 칸 경로 사본(중복 키 확인)은 해석이 끝날 때 덮입니다. 그 길이는 경로마다 다르므로
        // 0보다 큰지만 봅니다.
        assert!(probe::during(|| parsed = Some(VaultBody::from_json(&json).unwrap())) > 0);
        let parsed = parsed.unwrap();
        assert_eq!(parsed, body);
        assert_eq!(probe::during(|| drop(parsed)), SAMPLE_PUBLIC_BYTES);
    }
}
