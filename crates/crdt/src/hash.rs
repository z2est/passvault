//! 상태 해시와 설치 ID 복제 감지.

use std::collections::{BTreeMap, BTreeSet};

use passvault_types::canon::Value;
use passvault_types::limits::{HASH_LEN, Limit as TypesLimit};
use passvault_types::{
    ContentHash, InstallId, KeyRef, Location, StateHash, StateHashing, TypesError, VaultId,
};

use crate::body::VaultBody;
use crate::dot::{Dot, VersionVector};
use crate::error::CrdtError;

/// 상태 해시 입력의 머리: 본문 밖에서 정해지는 값.
#[derive(Debug, Clone, Copy)]
pub struct HashHeader<'a> {
    /// 볼트 ID.
    pub vault_id: &'a VaultId,
    /// 이 본문의 키 세대 `(epoch, key_id)`.
    pub key: KeyRef,
    /// 키 헤더 다이제스트.
    pub header_digest: &'a [u8; HASH_LEN],
}

/// `canon` LIST(`0x04`)·SET(`0x07`)의 머리: 태그 ‖ u32be(개수).
fn canon_header(tag: u8, count: usize) -> Result<[u8; 5], CrdtError> {
    let count =
        u32::try_from(count).map_err(|_| TypesError::LimitExceeded(TypesLimit::CanonLength))?;
    let [a, b, c, d] = count.to_be_bytes();
    Ok([tag, a, b, c, d])
}

fn vector_set(v: &VersionVector) -> Value<'_> {
    Value::Set(
        v.iter()
            .map(|(install, n)| Value::List(vec![Value::Bytes(install.as_bytes()), Value::Uint(n)]))
            .collect(),
    )
}

/// 상태 해시의 레코드 인코딩(바이트 순, 중복 없음). 칸 자리의 인코딩에는 칸 경로(환경변수 이름)가
/// 들어 있어 버릴 때(오류로 중간에 멈출 때 포함) 0으로 덮습니다.
#[derive(Default)]
struct Records(BTreeSet<Vec<u8>>);

impl Drop for Records {
    fn drop(&mut self) {
        for mut record in std::mem::take(&mut self.0) {
            passvault_types::wipe_bytes(&mut record);
        }
    }
}

impl VaultBody {
    /// 레코드를 모두 `f`에 넘깁니다: 자리, 도트, 내용 해시(지운 도트는
    /// `None`). 항목마다 존재, 칸(경로 순), 태그, 그다음 삭제 기록 순입니다.
    pub(crate) fn for_each_record(&self, f: &mut dyn FnMut(&Location, &Dot, Option<&ContentHash>)) {
        for (id, entry) in self.entries.iter() {
            let loc = Location::Entry(*id);
            let kind = entry.kind_register();
            kind.values().for_each(|(d, v)| f(&loc, d, Some(&v.hash)));
            kind.removed().for_each(|d| f(&loc, d, None));
            for (path, register) in entry.all_fields() {
                let loc = Location::Field {
                    entry: *id,
                    path: path.clone(),
                };
                register
                    .values()
                    .for_each(|(d, v)| f(&loc, d, Some(&v.hash)));
                register.removed().for_each(|d| f(&loc, d, None));
            }
            let loc = Location::Tag(*id);
            for (_, dots) in entry.tag_dots() {
                dots.iter().for_each(|(d, v)| f(&loc, d, Some(&v.hash)));
            }
            entry.removed_tag_dots().for_each(|d| f(&loc, d, None));
        }
        for (id, register) in self.tombstones.iter() {
            let loc = Location::Tombstone(*id);
            register
                .values()
                .for_each(|(d, v)| f(&loc, d, Some(&v.hash)));
        }
    }

    /// 상태 해시를 계산합니다.
    ///
    /// `canon`으로 만든 LIST를 `hasher`에 나눠 넣습니다. 레코드 SET은 레코드마다 정규 인코딩을
    /// 만들어 바이트 순으로 정렬하고, 바이트가 같은 레코드는 하나로 셉니다(같은 자리의 같은
    /// 도트는 해석과 병합이 거부하므로 정상 상태에는 없습니다). 그래서 레코드를 어떤 순서로
    /// 모았든 같은 값입니다.
    ///
    /// 들어가는 것: 볼트 ID, 키 세대, 헤더 다이제스트, `min_app_version`, `clock`,
    /// `gc_baseline`, `acks`, `device_settings`, 모든 레코드(현재 값은 `live`와 내용 해시, 지운
    /// 도트는 `removed`와 빈 BYTES, 삭제 기록은 `live`). 빠지는 것: `updated_at`, `legacy_keys`.
    /// `devices`는 지금 본문에 있을 수 없습니다(해석이 비어 있지 않은 `devices`를 거부).
    ///
    /// # Security
    ///
    /// 평문 값은 넣지 않고 내용 해시만 넣습니다. 키는 `hasher`(core의
    /// `StateHasher`) 안에만 있습니다.
    pub fn state_hash(
        &self,
        header: &HashHeader<'_>,
        mut hasher: Box<dyn StateHashing>,
    ) -> Result<StateHash, CrdtError> {
        self.write_state_hash_input(header, &mut *hasher)?;
        Ok(hasher.finish())
    }

    fn write_state_hash_input(
        &self,
        header: &HashHeader<'_>,
        out: &mut dyn StateHashing,
    ) -> Result<(), CrdtError> {
        let records = self.record_encodings()?;
        let acks = Value::Set(
            self.acks
                .iter()
                .map(|(device, v)| {
                    Value::List(vec![Value::Bytes(device.as_bytes()), vector_set(v)])
                })
                .collect(),
        );
        let settings = Value::Set(
            self.device_settings
                .iter()
                .map(|(install, r)| {
                    Value::List(vec![
                        Value::Bytes(install.as_bytes()),
                        Value::Uint(r.counter),
                        Value::Bytes(&r.digest),
                    ])
                })
                .collect(),
        );
        let head = [
            Value::Text("passvault/v1/state-hash"),
            Value::Bytes(header.vault_id.as_bytes()),
            Value::Uint(header.key.epoch.get()),
            Value::Bytes(header.key.key_id.as_bytes()),
            Value::Bytes(header.header_digest),
            self.min_app_version.to_canon(),
            vector_set(&self.clock),
            vector_set(&self.gc_baseline),
            acks,
            settings,
        ];
        // 머리 열 원소와 레코드 SET.
        out.update(&canon_header(0x04, head.len() + 1)?);
        for value in &head {
            out.update(&value.encode()?);
        }
        out.update(&canon_header(0x07, records.0.len())?);
        for record in &records.0 {
            out.update(record);
        }
        Ok(())
    }

    /// 레코드마다의 정규 인코딩, 바이트 순 정렬, 중복 없음.
    fn record_encodings(&self) -> Result<Records, CrdtError> {
        let mut out = Records::default();
        let mut failed = None;
        self.for_each_record(&mut |loc, dot, hash| {
            let install = dot.install();
            let (role, hash): (&str, &[u8]) = match hash {
                Some(h) => ("live", h.as_bytes()),
                None => ("removed", &[]),
            };
            let record = Value::List(vec![
                loc.to_canon(),
                Value::Text(role),
                Value::Bytes(install.as_bytes()),
                Value::Uint(dot.counter()),
                Value::Bytes(hash),
            ]);
            match record.encode() {
                Ok(mut bytes) => {
                    // 같은 바이트가 이미 있으면 `insert`가 새 사본을 그냥 버리므로 직접 덮습니다.
                    if out.0.contains(&bytes) {
                        passvault_types::wipe_bytes(&mut bytes);
                    } else {
                        out.0.insert(bytes);
                    }
                }
                Err(e) => failed = Some(e),
            }
        });
        match failed {
            Some(e) => Err(e.into()),
            None => Ok(out),
        }
    }

    /// 두 상태에 같은 도트가 다른 자리나 다른 내용 해시로 있으면 그 설치 ID들(설치 ID
    /// 복제). 비어 있으면 복제를 찾지 못한 것입니다.
    ///
    /// 두 상태가 모두 기록한 도트만 비교합니다. 현재 값끼리는 자리와 내용 해시를, 지운 도트가
    /// 끼면 자리만 봅니다(지운 값의 해시는 남기지 않음). 한쪽이 덮어써서 기록이 없는 도트는
    /// 비교할 수 없으므로, 복제된 설치가 쓴 값 중 상대가 이미 덮어쓴 도트와 겹친 것은 찾지
    /// 못합니다. [`VaultBody::merge`]와 [`VaultBody::merge_sync`]는 이 결과가 비어 있지 않으면
    /// 병합하지 않습니다(`InstallCloned`).
    pub fn cloned_installs(&self, other: &Self) -> BTreeSet<InstallId> {
        // 같은 자리의 레코드는 이어서 오므로 자리는 자리마다 한 번만 복사합니다.
        let mut sites: Vec<Location> = Vec::new();
        let mut mine: BTreeMap<Dot, (usize, Option<ContentHash>)> = BTreeMap::new();
        self.for_each_record(&mut |loc, dot, hash| {
            if sites.last() != Some(loc) {
                sites.push(loc.clone());
            }
            mine.insert(*dot, (sites.len() - 1, hash.copied()));
        });
        let mut cloned = BTreeSet::new();
        other.for_each_record(&mut |loc, dot, hash| {
            if let Some((site, my_hash)) = mine.get(dot) {
                let hashes_differ = matches!((my_hash, hash), (Some(a), Some(b)) if a != b);
                if &sites[*site] != loc || hashes_differ {
                    cloned.insert(dot.install());
                }
            }
        });
        cloned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_match_canon_encoder() {
        let list = Value::List(vec![Value::Uint(1), Value::Uint(2)])
            .encode()
            .unwrap();
        assert_eq!(list[..5], canon_header(0x04, 2).unwrap());
        let set = Value::Set(vec![Value::Uint(1)]).encode().unwrap();
        assert_eq!(set[..5], canon_header(0x07, 1).unwrap());
    }
}
