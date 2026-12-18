//! 볼트 키 교체.

use std::collections::BTreeMap;

use passvault_types::{Epoch, FieldRekey, InstallId, KeyId, Location, PublicValue, Sealed};

use crate::body::{LegacyKey, MAX_LEGACY_KEYS, VaultBody};
use crate::entry::FieldContent;
use crate::error::{CrdtError, Limit};

/// 옛 키 세대 상태를 동기화로 받았을 때의 판단.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OldGeneration {
    /// 받은 상태가 본 것이 모두 `rotation_clock` 안입니다. 새 키 세대로 바꾼 뒤 확인 없이
    /// 병합합니다.
    AutoMerge,
    /// 받은 상태에 `rotation_clock` 밖의 연산(교체 뒤나 교체 중 오프라인으로 옛 키로 한 쓰기와
    /// 지우기)이 있습니다. 바뀌는 항목과 칸의 요약을 보여 주고 사용자 확인을 받은 뒤에만
    /// 병합합니다.
    NeedsConfirmation,
}

impl VaultBody {
    /// 키 교체 순회: 모든 현재 값의 내용 해시를 새 키 세대로 다시 계산하고 비밀 칸을 다시
    /// 봉인합니다. 도트는 바꾸지 않습니다.
    ///
    /// - 공개 값(칸, 존재, 태그, 삭제 기록): `FieldRekey::rehash_public`.
    /// - 비밀 칸·파일 참조: `FieldRekey::reseal`. 옛 내용 해시를 넘기고, 맞지 않으면 실패합니다.
    /// - 지운 도트는 해시가 없으므로 그대로입니다.
    /// - `legacy_keys`는 옛 키로 봉인되어 있어 새 키 세대 본문에 둘 수 없으므로 꺼내서
    ///   돌려줍니다. 자기 키 교체라면 호출한 쪽(`core`)이 아직 유예 중인 옛 키를 새 키로 다시
    ///   봉인해 [`VaultBody::insert_legacy_key`]로 넣고, 방금 교체한 키는
    ///   [`VaultBody::record_rotation`]으로 넣습니다. 동기화로 받은 옛 키 세대 상태를 바꾸는
    ///   경우에는 버립니다(이 기기의 본문에 같은 키들이 새 키로 봉인되어 있습니다).
    ///   **동시 키 교체에서 진 기기**가 이긴 키를 받은 뒤 자기 상태를 이긴
    ///   키 세대로 바꾸는 경우도 버립니다. 꺼낸 값에는 사라진 자기 교체의 옛 키(두 기기가 함께
    ///   물러낸 키 세대)가 있고, 같은 키 ID의 옛 키는 이긴 쪽 본문에 이긴 키로 이미 봉인되어
    ///   있으므로 병합으로 받습니다. 다시 봉인해 넣으면 같은 키 ID에 다른 내용이라 병합이
    ///   `LegacyKeyConflict`입니다(시나리오 테스트 `rotation_offline`).
    ///
    /// 하나라도 실패하면 `Rekey`이고 상태는 그대로입니다.
    ///
    /// # Security
    ///
    /// 평문은 `rekeyer`(core) 안에서만 존재합니다. 이 함수는 봉인된 값과 해시만 주고받습니다.
    pub fn rekey(
        &mut self,
        rekeyer: &mut dyn FieldRekey,
    ) -> Result<BTreeMap<KeyId, LegacyKey>, CrdtError> {
        let mut next = self.clone();
        for (id, entry) in next.entries.iter_mut() {
            let loc = Location::Entry(*id);
            for (_, v) in entry.kind.values_mut() {
                v.hash = rekeyer.rehash_public(&loc, &PublicValue::Kind(v.value.kind.as_str()));
            }
            for (path, register) in entry.fields.iter_mut() {
                let loc = Location::Field {
                    entry: *id,
                    path: path.clone(),
                };
                for (dot, v) in register.values_mut() {
                    match &v.value {
                        FieldContent::Text(text) => {
                            v.hash = rekeyer.rehash_public(&loc, &PublicValue::Text(text));
                        }
                        FieldContent::Sealed(sealed) => {
                            let (resealed, hash) = rekeyer.reseal(
                                &loc,
                                (dot.install(), dot.counter()),
                                &v.hash,
                                sealed,
                            )?;
                            v.hash = hash;
                            v.value = FieldContent::Sealed(resealed);
                        }
                    }
                }
            }
            let loc = Location::Tag(*id);
            for (tag, dots) in entry.tags.dotted_mut() {
                for v in dots.values_mut() {
                    v.hash = rekeyer.rehash_public(&loc, &PublicValue::Tag(&tag.0));
                }
            }
        }
        for (id, register) in next.tombstones.iter_mut() {
            let loc = Location::Tombstone(*id);
            for (_, v) in register.values_mut() {
                v.hash = rekeyer.rehash_public(&loc, &PublicValue::Tombstone);
            }
        }
        let legacy = std::mem::take(&mut next.legacy_keys);
        *self = next;
        Ok(legacy)
    }

    /// 방금 교체한 옛 키를 기록합니다.
    ///
    /// `install`의 도트 하나로 `clock`을 올리고, 올린 `clock`을 `rotation_clock`으로 둡니다.
    /// 교체가 `clock`에 남으므로, 어느 기기의 확인 벡터가 `rotation_clock`을 덮으면 그 기기는
    /// 교체 뒤의 상태(새 키)를 받은 것입니다. 그래서 정리 기준선이 `rotation_clock`을 덮을 때
    /// 옛 키를 지우는 규칙(모듈 `merge`의 4번)이 "모든 참여 기기가 새 세대로 올라옴"(유예
    /// 기간)과 같습니다. 교체 직전에 동기화한 기기의 확인 벡터는 이 도트를
    /// 덮지 않습니다.
    ///
    /// 같은 키 ID가 이미 있으면 `LegacyKeyConflict`, 4개를 넘으면 `LimitExceeded`이고 상태는
    /// 그대로입니다.
    pub fn record_rotation(
        &mut self,
        old_key: KeyId,
        epoch: Epoch,
        sealed_key: Sealed,
        install: InstallId,
    ) -> Result<(), CrdtError> {
        self.check_legacy_room(&old_key)?;
        let dot = self.next_dot(install)?;
        self.clock.advance(dot);
        self.legacy_keys.insert(
            old_key,
            LegacyKey {
                epoch,
                sealed: sealed_key,
                rotation_clock: self.clock.clone(),
            },
        );
        Ok(())
    }

    /// [`VaultBody::rekey`]가 꺼낸 옛 키를 새 키로 다시 봉인해 `rotation_clock` 그대로 넣습니다.
    ///
    /// `rotation_clock`이 이 본문의 `clock` 밖이면 `InvalidValue`, 정리 기준선이 이미 덮으면
    /// (유예가 끝남) 넣지 않고 `Ok`입니다. 같은 키 ID, 개수 상한은
    /// [`VaultBody::record_rotation`]과 같습니다.
    pub fn insert_legacy_key(&mut self, key_id: KeyId, key: LegacyKey) -> Result<(), CrdtError> {
        if !self.clock.dominates(&key.rotation_clock) || key.rotation_clock.is_empty() {
            return Err(CrdtError::InvalidValue);
        }
        if self.gc_baseline.dominates(&key.rotation_clock) {
            return Ok(());
        }
        self.check_legacy_room(&key_id)?;
        self.legacy_keys.insert(key_id, key);
        Ok(())
    }

    fn check_legacy_room(&self, key_id: &KeyId) -> Result<(), CrdtError> {
        if self.legacy_keys.contains_key(key_id) {
            return Err(CrdtError::LegacyKeyConflict);
        }
        if self.legacy_keys.len() >= MAX_LEGACY_KEYS {
            return Err(CrdtError::LimitExceeded(Limit::LegacyKeys));
        }
        Ok(())
    }

    /// 신뢰 기기에게서 동기화로 받은, 옛 키 세대 `key_id`로 된 상태를 어떻게 받을지
    /// 판단합니다.
    ///
    /// 이 본문의 `legacy_keys`에 그 키가 없으면(유예 종료) `UnknownKey`이고 병합하지 않습니다.
    /// 받은 상태의 `clock`이 `rotation_clock` 안이면 [`OldGeneration::AutoMerge`], 아니면
    /// [`OldGeneration::NeedsConfirmation`]입니다. 도트가 아니라 `clock`을 보므로 지우기만 한
    /// 연산(값을 남기지 않고 `clock`만 올림)도 확인으로 보냅니다.
    ///
    /// 파일 경로(앱 밖 변경, 파일 전송, 백업 복원)로 들어온 옛 키 세대 상태는 이 함수를 부르지
    /// 않고 `core`가 `OldKeyFromFile`로 거부합니다.
    pub fn check_old_generation(
        &self,
        key_id: &KeyId,
        incoming: &Self,
    ) -> Result<OldGeneration, CrdtError> {
        let key = self.legacy_keys.get(key_id).ok_or(CrdtError::UnknownKey)?;
        Ok(if key.rotation_clock.dominates(&incoming.clock) {
            OldGeneration::AutoMerge
        } else {
            OldGeneration::NeedsConfirmation
        })
    }
}
