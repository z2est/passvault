//! 도트 저장소: MV-Register, OR-Set, OR-Map.
//!
//! 모두 "인과 문맥이 있는 도트 저장소"입니다. 저장소는 현재 값의 도트(`live`)를, 본문의
//! 버전 벡터(`clock`)는 본 도트 전체를 담습니다. 버전 벡터가 덮는데 저장소에 없는 도트는
//! 지워졌거나 덮어쓴 것입니다. 두 상태 `(s1, c1)`, `(s2, c2)`의 병합은
//!
//! ```text
//! live = (s1 ∩ s2) ∪ (s1 \ c2) ∪ (s2 \ c1),   clock = c1 ⊔ c2
//! ```
//!
//! 입니다. 도트 `d`는 "어느 상태에 현재 값으로 있고, `d`를 본 모든 상태에 아직 현재 값으로
//! 있을 때"만 남습니다. 이 조건은 입력 순서와 묶음에 무관하므로 교환·결합·멱등이 성립합니다.
//! 한쪽이 보지 못한 동시 쓰기는 언제나 남고(수정 유실 없음), 본 뒤 덮어쓰거나 지운 도트는
//! 되살아나지 않습니다.
//!
//! 지운 도트(MV-Register를 비움, OR-Set 원소 제거, 항목 삭제)는 `removed`에도 남깁니다.
//! 병합은 합집합이고, 본문의 정리 기준선(`gc_baseline`)이
//! 덮는 도트는 버립니다([`DotStore::prune_removed`]). 병합 결과는 버전 벡터가 정하므로
//! `removed`는 결과의 현재 값에 영향을 주지 않습니다. 그래서 정리는 현재 값을 바꾸지 않고,
//! 기준선 이전의 오래된 사본과 합쳐도 지운 값이 되살아나지 않습니다.
//! MV-Register에서 새 값이 덮어쓴 옛 값은 `removed`에 남기지 않습니다.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use passvault_types::ContentHash;

use crate::dot::{Dot, VersionVector};

/// 도트에 붙은 값과 그 내용 해시.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dotted<V> {
    /// 내용 해시. 공개 값은 `ContentHashing::hash_public`, 비밀 값은 봉인한 쪽(`core`)이 계산합니다.
    pub hash: ContentHash,
    /// 값.
    pub value: V,
}

/// 저장소에 담는 값. 같은 도트에 다른 내용이 붙은 두 상태(설치 ID 복제)를
/// 합칠 때도 결과가 입력 순서에 무관하도록 전순서를 줍니다.
pub trait Payload: Clone + Eq {
    /// 전순서. 같은 도트에 다른 내용이 있으면 큰 쪽을 남깁니다.
    fn total_cmp(&self, other: &Self) -> Ordering;
}

impl Payload for () {
    fn total_cmp(&self, _: &Self) -> Ordering {
        Ordering::Equal
    }
}

impl<V: Payload> Dotted<V> {
    fn total_cmp(&self, other: &Self) -> Ordering {
        self.hash
            .cmp(&other.hash)
            .then_with(|| self.value.total_cmp(&other.value))
    }
}

/// 병합 규칙(모듈 문서)을 도트 → 값 맵 하나에 적용합니다.
fn join_live<V: Payload>(
    ours: &mut BTreeMap<Dot, Dotted<V>>,
    theirs: &BTreeMap<Dot, Dotted<V>>,
    our_ctx: &VersionVector,
    their_ctx: &VersionVector,
) {
    ours.retain(|dot, _| theirs.contains_key(dot) || !their_ctx.contains(dot));
    for (dot, value) in theirs {
        match ours.get_mut(dot) {
            Some(mine) => {
                if value.total_cmp(mine) == Ordering::Greater {
                    *mine = value.clone();
                }
            }
            None => {
                if !our_ctx.contains(dot) {
                    ours.insert(*dot, value.clone());
                }
            }
        }
    }
}

/// 인과 문맥과 함께 병합되는 도트 저장소.
pub trait DotStore: Clone + Default {
    /// 다른 상태의 저장소를 합칩니다. `ours`, `theirs`는 병합 **전** 두 상태의 버전 벡터입니다.
    fn join(&mut self, other: &Self, ours: &VersionVector, theirs: &VersionVector);
    /// 현재 값도 `removed`도 없는지. 비면 담는 맵에서 지웁니다.
    fn is_empty(&self) -> bool;
    /// 현재 값의 도트와 `removed`의 도트를 모두 `f`에 넘깁니다. `f`가 `false`를 돌려주면 멈추고
    /// `false`를 돌려줍니다.
    fn all_dots(&self, f: &mut dyn FnMut(&Dot) -> bool) -> bool;
    /// `removed`에서 `baseline`이 덮는 도트를 버리고 버린 수를 돌려줍니다(삭제 기록
    /// 정리). 현재 값은 건드리지 않습니다.
    fn prune_removed(&mut self, baseline: &VersionVector) -> usize;
    /// `removed`의 도트 수.
    fn removed_count(&self) -> usize;
}

/// MV-Register. 한 칸의 값입니다.
///
/// 쓰기는 이 상태가 본 현재 값을 모두 덮습니다. 서로 보지 못한 쓰기는 병합 뒤 모두 남고,
/// 값이 둘 이상이면 충돌입니다. 충돌한 값을 모두 본 뒤의 쓰기가 해결이며, 해결도
/// 보통의 쓰기처럼 다른 기기로 전파됩니다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MvRegister<V> {
    live: BTreeMap<Dot, Dotted<V>>,
    removed: BTreeSet<Dot>,
}

impl<V> Default for MvRegister<V> {
    fn default() -> Self {
        Self {
            live: BTreeMap::new(),
            removed: BTreeSet::new(),
        }
    }
}

impl<V: Payload> MvRegister<V> {
    /// 현재 값을 도트 순으로 돌려줍니다.
    pub fn values(&self) -> impl Iterator<Item = (&Dot, &Dotted<V>)> {
        self.live.iter()
    }

    /// 그 도트의 현재 값.
    pub fn get(&self, dot: &Dot) -> Option<&Dotted<V>> {
        self.live.get(dot)
    }

    /// 현재 값의 수.
    pub fn value_count(&self) -> usize {
        self.live.len()
    }

    /// 현재 값이 없는지.
    pub fn is_unset(&self) -> bool {
        self.live.is_empty()
    }

    /// 동시 값이 둘 이상인지(충돌).
    pub fn is_conflict(&self) -> bool {
        self.live.len() > 1
    }

    /// 지운 도트.
    pub fn removed(&self) -> impl Iterator<Item = &Dot> {
        self.removed.iter()
    }

    /// 본 현재 값을 모두 덮고 새 값 하나를 둡니다.
    pub(crate) fn write(&mut self, dot: Dot, value: Dotted<V>) {
        self.live.clear();
        self.live.insert(dot, value);
    }

    /// 현재 값을 모두 지우고 그 도트를 `removed`에 남깁니다.
    pub(crate) fn clear(&mut self) {
        self.removed.extend(self.live.keys().copied());
        self.live.clear();
    }

    /// 키 교체가 값과 해시를 바꿀 때 씁니다. 도트는 바꾸지 않습니다.
    pub(crate) fn values_mut(&mut self) -> impl Iterator<Item = (&Dot, &mut Dotted<V>)> {
        self.live.iter_mut()
    }

    /// 현재 값에서 `baseline`이 덮는 도트를 버리고 버린 수를 돌려줍니다. 삭제 기록
    /// (`tombstones`)의 정리에만 씁니다.
    pub(crate) fn prune_live(&mut self, baseline: &VersionVector) -> usize {
        let before = self.live.len();
        self.live.retain(|dot, _| !baseline.contains(dot));
        before - self.live.len()
    }

    /// 해석기가 쓰는 삽입. 이미 있으면 `false`.
    pub(crate) fn insert_live(&mut self, dot: Dot, value: Dotted<V>) -> bool {
        self.live.insert(dot, value).is_none()
    }

    /// 해석기가 쓰는 삽입. 이미 있으면 `false`.
    pub(crate) fn insert_removed(&mut self, dot: Dot) -> bool {
        self.removed.insert(dot)
    }

    /// 같은 도트가 현재 값과 `removed`에 함께 있는지.
    pub(crate) fn overlaps(&self) -> bool {
        self.removed.iter().any(|d| self.live.contains_key(d))
    }
}

impl<V: Payload> DotStore for MvRegister<V> {
    fn join(&mut self, other: &Self, ours: &VersionVector, theirs: &VersionVector) {
        join_live(&mut self.live, &other.live, ours, theirs);
        self.removed.extend(other.removed.iter().copied());
    }

    fn is_empty(&self) -> bool {
        self.live.is_empty() && self.removed.is_empty()
    }

    fn all_dots(&self, f: &mut dyn FnMut(&Dot) -> bool) -> bool {
        self.live.keys().all(&mut *f) && self.removed.iter().all(f)
    }

    fn prune_removed(&mut self, baseline: &VersionVector) -> usize {
        let before = self.removed.len();
        self.removed.retain(|dot| !baseline.contains(dot));
        before - self.removed.len()
    }

    fn removed_count(&self) -> usize {
        self.removed.len()
    }
}

/// OR-Set, 추가 우선.
///
/// 원소마다 그 원소를 더한 도트들을 둡니다. 제거는 본 도트만 지우므로, 동시에 다른 기기에서
/// 더한 같은 원소는 남습니다. 원소의 자리는 원소 값이 아니라 집합 전체(`tag`
/// 자리)이므로 `removed`는 집합에 하나입니다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrSet<T: Ord> {
    live: BTreeMap<T, BTreeMap<Dot, Dotted<()>>>,
    removed: BTreeSet<Dot>,
}

impl<T: Ord> Default for OrSet<T> {
    fn default() -> Self {
        Self {
            live: BTreeMap::new(),
            removed: BTreeSet::new(),
        }
    }
}

impl<T: Ord + Clone> OrSet<T> {
    /// 들어 있는 원소를 순서대로 돌려줍니다.
    pub fn elements(&self) -> impl Iterator<Item = &T> {
        self.live.keys()
    }

    /// 원소마다 그 원소를 더한 도트와 내용 해시.
    pub fn dotted(&self) -> impl Iterator<Item = (&T, &BTreeMap<Dot, Dotted<()>>)> {
        self.live.iter()
    }

    /// 원소가 있는지.
    pub fn contains(&self, element: &T) -> bool {
        self.live.contains_key(element)
    }

    /// 그 원소를 더한 도트 수. 원소가 없으면 `None`.
    pub(crate) fn dots_of(&self, element: &T) -> Option<usize> {
        self.live.get(element).map(BTreeMap::len)
    }

    /// 원소 수.
    pub fn element_count(&self) -> usize {
        self.live.len()
    }

    /// 원소가 없는지.
    pub fn is_unset(&self) -> bool {
        self.live.is_empty()
    }

    /// 지운 도트.
    pub fn removed(&self) -> impl Iterator<Item = &Dot> {
        self.removed.iter()
    }

    /// 키 교체가 해시를 바꿀 때 씁니다.
    pub(crate) fn dotted_mut(
        &mut self,
    ) -> impl Iterator<Item = (&T, &mut BTreeMap<Dot, Dotted<()>>)> {
        self.live.iter_mut()
    }

    /// 원소를 새 도트로 더합니다. 이미 있으면 그 원소의 본 도트를 덮습니다.
    pub(crate) fn add(&mut self, element: T, dot: Dot, hash: ContentHash) {
        let dots = self.live.entry(element).or_default();
        dots.clear();
        dots.insert(dot, Dotted { hash, value: () });
    }

    /// 원소를 지우고 그 도트를 `removed`에 남깁니다.
    pub(crate) fn remove(&mut self, element: &T) {
        if let Some(dots) = self.live.remove(element) {
            self.removed.extend(dots.into_keys());
        }
    }

    /// 모든 원소를 지웁니다.
    pub(crate) fn clear(&mut self) {
        for dots in std::mem::take(&mut self.live).into_values() {
            self.removed.extend(dots.into_keys());
        }
    }

    /// 해석기가 쓰는 삽입. 같은 원소의 같은 도트가 이미 있으면 `false`.
    pub(crate) fn insert_live(&mut self, element: T, dot: Dot, hash: ContentHash) -> bool {
        self.live
            .entry(element)
            .or_default()
            .insert(dot, Dotted { hash, value: () })
            .is_none()
    }

    /// 해석기가 쓰는 삽입. 이미 있으면 `false`.
    pub(crate) fn insert_removed(&mut self, dot: Dot) -> bool {
        self.removed.insert(dot)
    }

    /// 같은 도트가 현재 값과 `removed`에 함께 있는지.
    pub(crate) fn overlaps(&self) -> bool {
        self.live
            .values()
            .any(|dots| dots.keys().any(|d| self.removed.contains(d)))
    }
}

impl<T: Ord + Clone> DotStore for OrSet<T> {
    fn join(&mut self, other: &Self, ours: &VersionVector, theirs: &VersionVector) {
        for element in other.live.keys() {
            self.live.entry(element.clone()).or_default();
        }
        let empty = BTreeMap::new();
        for (element, dots) in &mut self.live {
            let their_dots = other.live.get(element).unwrap_or(&empty);
            join_live(dots, their_dots, ours, theirs);
        }
        self.live.retain(|_, dots| !dots.is_empty());
        self.removed.extend(other.removed.iter().copied());
    }

    fn is_empty(&self) -> bool {
        self.live.is_empty() && self.removed.is_empty()
    }

    fn all_dots(&self, f: &mut dyn FnMut(&Dot) -> bool) -> bool {
        self.live.values().all(|dots| dots.keys().all(&mut *f)) && self.removed.iter().all(f)
    }

    fn prune_removed(&mut self, baseline: &VersionVector) -> usize {
        let before = self.removed.len();
        self.removed.retain(|dot| !baseline.contains(dot));
        before - self.removed.len()
    }

    fn removed_count(&self) -> usize {
        self.removed.len()
    }
}

/// OR-Map, 추가 우선.
///
/// 키마다 도트 저장소를 둡니다. 키를 지우는 것은 그 저장소를 비우는 것이고, 동시에 다른
/// 기기가 쓴 값은 그 기기의 도트가 남아 살아남습니다("삭제와 수정이 충돌하면 수정을 살린다").
/// 현재 값도 `removed`도 없는 키는 담지 않습니다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrMap<K: Ord, V> {
    map: BTreeMap<K, V>,
}

impl<K: Ord, V> Default for OrMap<K, V> {
    fn default() -> Self {
        Self {
            map: BTreeMap::new(),
        }
    }
}

impl<K: Ord + Clone, V: DotStore> OrMap<K, V> {
    /// 키의 저장소.
    pub fn get(&self, key: &K) -> Option<&V> {
        self.map.get(key)
    }

    /// 키와 저장소를 키 순으로 돌려줍니다. 현재 값이 없고 `removed`만 남은 키도 포함합니다.
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.map.iter()
    }

    /// 키 수.
    pub fn key_count(&self) -> usize {
        self.map.len()
    }

    /// 키가 없는지.
    pub fn is_unset(&self) -> bool {
        self.map.is_empty()
    }

    pub(crate) fn contains_key(&self, key: &K) -> bool {
        self.map.contains_key(key)
    }

    pub(crate) fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.map.get_mut(key)
    }

    pub(crate) fn entry(&mut self, key: K) -> &mut V {
        self.map.entry(key).or_default()
    }

    pub(crate) fn values(&self) -> impl Iterator<Item = &V> {
        self.map.values()
    }

    pub(crate) fn values_mut(&mut self) -> impl Iterator<Item = &mut V> {
        self.map.values_mut()
    }

    pub(crate) fn iter_mut(&mut self) -> impl Iterator<Item = (&K, &mut V)> {
        self.map.iter_mut()
    }

    /// 그 키의 저장소가 비었으면 지웁니다.
    pub(crate) fn remove_if_empty(&mut self, key: &K) {
        if self.map.get(key).is_some_and(DotStore::is_empty) {
            self.map.remove(key);
        }
    }

    /// 현재 값도 `removed`도 없는 키를 지웁니다.
    pub(crate) fn retain_non_empty(&mut self) {
        self.map.retain(|_, v| !v.is_empty());
    }

    /// 해석기가 쓰는 생성자. 빈 저장소는 호출한 쪽이 거부합니다.
    pub(crate) fn from_map(map: BTreeMap<K, V>) -> Self {
        Self { map }
    }
}

impl<K: Ord + Clone, V: DotStore> DotStore for OrMap<K, V> {
    fn join(&mut self, other: &Self, ours: &VersionVector, theirs: &VersionVector) {
        for key in other.map.keys() {
            self.map.entry(key.clone()).or_default();
        }
        let empty = V::default();
        for (key, value) in &mut self.map {
            value.join(other.map.get(key).unwrap_or(&empty), ours, theirs);
        }
        self.map.retain(|_, v| !v.is_empty());
    }

    fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    fn all_dots(&self, f: &mut dyn FnMut(&Dot) -> bool) -> bool {
        self.map.values().all(|v| v.all_dots(f))
    }

    fn prune_removed(&mut self, baseline: &VersionVector) -> usize {
        let dropped = self
            .map
            .values_mut()
            .map(|v| v.prune_removed(baseline))
            .sum();
        self.retain_non_empty();
        dropped
    }

    fn removed_count(&self) -> usize {
        self.map.values().map(DotStore::removed_count).sum()
    }
}

#[cfg(test)]
mod tests {
    use passvault_types::InstallId;

    use super::*;

    fn dot(i: u8, n: u64) -> Dot {
        Dot::new(InstallId::from_bytes([i; 16]), n).unwrap()
    }

    fn h(b: u8) -> ContentHash {
        ContentHash::from_bytes([b; 32])
    }

    fn reg(dots: &[(Dot, u8)]) -> MvRegister<()> {
        let mut r = MvRegister::default();
        for &(d, b) in dots {
            r.insert_live(
                d,
                Dotted {
                    hash: h(b),
                    value: (),
                },
            );
        }
        r
    }

    fn ctx(dots: &[Dot]) -> VersionVector {
        let mut v = VersionVector::new();
        for d in dots {
            let n = v.get(&d.install()).max(d.counter());
            v.advance(Dot::new(d.install(), n).unwrap());
        }
        v
    }

    #[test]
    fn concurrent_writes_both_survive() {
        let (a, b) = (dot(1, 1), dot(2, 1));
        let mut left = reg(&[(a, 1)]);
        left.join(&reg(&[(b, 2)]), &ctx(&[a]), &ctx(&[b]));
        assert_eq!(left.value_count(), 2);
        assert!(left.is_conflict());
    }

    #[test]
    fn observed_overwrite_wins() {
        let (a, b) = (dot(1, 1), dot(2, 1));
        // 오른쪽이 a를 본 뒤 b로 덮었습니다.
        let mut left = reg(&[(a, 1)]);
        left.join(&reg(&[(b, 2)]), &ctx(&[a]), &ctx(&[a, b]));
        assert_eq!(left.values().map(|(d, _)| *d).collect::<Vec<_>>(), [b]);
    }

    #[test]
    fn cleared_register_keeps_removed_dots_and_drops_value_on_merge() {
        let a = dot(1, 1);
        let mut cleared = reg(&[(a, 1)]);
        cleared.clear();
        assert!(cleared.is_unset());
        assert_eq!(cleared.removed().copied().collect::<Vec<_>>(), [a]);
        let mut stale = reg(&[(a, 1)]);
        stale.join(&cleared, &ctx(&[a]), &ctx(&[a]));
        assert!(stale.is_unset());
        assert_eq!(stale.removed().count(), 1);
    }

    #[test]
    fn same_dot_different_content_picks_larger_in_both_orders() {
        let a = dot(1, 1);
        let mut x = reg(&[(a, 1)]);
        let mut y = reg(&[(a, 2)]);
        let (cx, cy) = (ctx(&[a]), ctx(&[a]));
        let (x0, y0) = (x.clone(), y.clone());
        x.join(&y0, &cx, &cy);
        y.join(&x0, &cy, &cx);
        assert_eq!(x, y);
        assert_eq!(x.get(&a).map(|v| v.hash), Some(h(2)));
    }

    #[test]
    fn or_set_concurrent_add_survives_remove() {
        let (a, b) = (dot(1, 1), dot(2, 1));
        let mut removed: OrSet<String> = OrSet::default();
        removed.add("work".into(), a, h(1));
        removed.remove(&"work".to_owned());
        let mut added: OrSet<String> = OrSet::default();
        added.add("work".into(), b, h(2));
        removed.join(&added, &ctx(&[a]), &ctx(&[b]));
        assert!(removed.contains(&"work".to_owned()));
        assert!(!removed.overlaps());
    }
}
