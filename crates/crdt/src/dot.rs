//! 도트와 버전 벡터.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use passvault_types::InstallId;
use passvault_types::limits::{MAX_VECTOR_ENTRIES, check_counter};

use crate::error::{CrdtError, Limit};

/// 도트: 한 번의 쓰기를 가리키는 `(설치 ID, 카운터)`.
///
/// 같은 설치의 카운터는 1부터 하나씩 올라갑니다. 내용 해시는 도트가 아니라 값과 함께
/// 보관합니다([`crate::Dotted`]). 최신 판단은 도트와 버전 벡터로만 하고 시계를 쓰지 않습니다.
/// `Ord`는 저장 순서(설치 ID, 카운터)일 뿐 인과 순서가 아닙니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Dot {
    install: InstallId,
    counter: u64,
}

impl Dot {
    /// 카운터가 1 ~ `2^53 - 1`인지 확인하고 만듭니다.
    pub fn new(install: InstallId, counter: u64) -> Result<Self, CrdtError> {
        check_counter(counter).map_err(|_| CrdtError::LimitExceeded(Limit::Counter))?;
        Ok(Self { install, counter })
    }

    /// 쓴 설치.
    pub const fn install(&self) -> InstallId {
        self.install
    }

    /// 카운터.
    pub const fn counter(&self) -> u64 {
        self.counter
    }

    /// 같은 설치의 다음 도트. 한 연산이 도트 둘을 쓸 때(값과 존재 레지스터) 씁니다.
    pub(crate) fn successor(self) -> Result<Self, CrdtError> {
        Self::new(self.install, self.counter.saturating_add(1))
    }
}

/// 버전 벡터: 설치마다 "어느 카운터까지의 도트를 봤는지".
///
/// 본문 전체의 인과 문맥(`clock`)으로 씁니다. 상태 기반 병합에서 각 설치의 도트는 언제나
/// 1부터 빈틈없이 보이므로 설치마다 최댓값 하나로 본 도트 집합을 나타냅니다. 값은
/// 1 ~ `2^53 - 1`이고 항목은 256개 이하입니다. 값이 0인 설치는 담지 않습니다.
///
/// 크기 비교 연산자(`<`)를 구현하지 않습니다. 인과 순서는 [`VersionVector::causal_cmp`]로만 봅니다.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct VersionVector(BTreeMap<InstallId, u64>);

impl VersionVector {
    /// 빈 벡터.
    pub fn new() -> Self {
        Self::default()
    }

    /// 그 설치에서 본 마지막 카운터. 본 적이 없으면 0.
    pub fn get(&self, install: &InstallId) -> u64 {
        self.0.get(install).copied().unwrap_or(0)
    }

    /// 이 벡터가 그 도트를 봤는지.
    pub fn contains(&self, dot: &Dot) -> bool {
        dot.counter <= self.get(&dot.install)
    }

    /// 항목 수.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// 항목이 없는지.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// `(설치 ID, 카운터)`를 설치 ID 순으로 돌려줍니다.
    pub fn iter(&self) -> impl Iterator<Item = (&InstallId, u64)> {
        self.0.iter().map(|(k, v)| (k, *v))
    }

    /// 이 벡터가 상대가 본 도트를 모두 봤는지(설치마다 크거나 같음).
    pub fn dominates(&self, other: &Self) -> bool {
        other.0.iter().all(|(install, &n)| self.get(install) >= n)
    }

    /// 인과 순서. `Greater`면 이 벡터가 상대를 포함하고, `None`이면 동시
    /// 수정입니다.
    pub fn causal_cmp(&self, other: &Self) -> Option<Ordering> {
        let mut ge = true;
        let mut le = true;
        for install in self.0.keys().chain(other.0.keys()) {
            match self.get(install).cmp(&other.get(install)) {
                Ordering::Less => ge = false,
                Ordering::Greater => le = false,
                Ordering::Equal => {}
            }
        }
        match (ge, le) {
            (true, true) => Some(Ordering::Equal),
            (true, false) => Some(Ordering::Greater),
            (false, true) => Some(Ordering::Less),
            (false, false) => None,
        }
    }

    /// 설치마다 큰 값을 남깁니다. 항목 수 상한은 호출한 쪽이 확인합니다.
    pub(crate) fn join(&mut self, other: &Self) {
        for (install, &n) in &other.0 {
            let mine = self.0.entry(*install).or_insert(0);
            *mine = (*mine).max(n);
        }
    }

    /// 설치마다 작은 값(두 벡터가 모두 본 도트). 0이 된 설치는 담지 않습니다.
    pub(crate) fn meet(&self, other: &Self) -> Self {
        Self(
            self.0
                .iter()
                .filter_map(|(install, &n)| {
                    let m = n.min(other.get(install));
                    (m > 0).then_some((*install, m))
                })
                .collect(),
        )
    }

    /// 그 설치의 다음 도트. 새 설치가 257번째 항목이 되거나 카운터가 `2^53 - 1`을 넘으면 거부합니다.
    pub(crate) fn next_dot(&self, install: InstallId) -> Result<Dot, CrdtError> {
        let seen = self.get(&install);
        if seen == 0 && self.0.len() >= MAX_VECTOR_ENTRIES {
            return Err(CrdtError::LimitExceeded(Limit::VectorEntries));
        }
        Dot::new(install, seen.saturating_add(1))
    }

    /// 그 도트를 덮도록 그 설치의 값을 올립니다(이미 덮으면 그대로).
    pub(crate) fn cover(&mut self, dot: Dot) {
        let n = self.0.entry(dot.install).or_insert(0);
        *n = (*n).max(dot.counter);
    }

    /// 도트를 본 것으로 기록합니다. 그 설치의 다음 도트여야 합니다.
    pub(crate) fn advance(&mut self, dot: Dot) {
        self.0.insert(dot.install, dot.counter);
    }

    /// 해석기가 쓰는 생성자. 값은 1 이상이어야 합니다.
    pub(crate) fn from_map(map: BTreeMap<InstallId, u64>) -> Self {
        Self(map)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iid(b: u8) -> InstallId {
        InstallId::from_bytes([b; 16])
    }

    fn vv(pairs: &[(u8, u64)]) -> VersionVector {
        VersionVector::from_map(pairs.iter().map(|&(i, n)| (iid(i), n)).collect())
    }

    #[test]
    fn causal_order_matches_plan_table() {
        // 맥 = 1, 폰 = 2.
        assert_eq!(
            vv(&[(1, 3), (2, 1)]).causal_cmp(&vv(&[(1, 2), (2, 1)])),
            Some(Ordering::Greater)
        );
        assert_eq!(
            vv(&[(1, 2), (2, 1)]).causal_cmp(&vv(&[(1, 2), (2, 2)])),
            Some(Ordering::Less)
        );
        assert_eq!(
            vv(&[(1, 3), (2, 1)]).causal_cmp(&vv(&[(1, 2), (2, 2)])),
            None
        );
        assert_eq!(vv(&[]).causal_cmp(&vv(&[])), Some(Ordering::Equal));
    }

    #[test]
    fn next_dot_limits() {
        let full = VersionVector((0..=255u8).map(|b| (iid(b), 1)).collect());
        assert_eq!(full.len(), MAX_VECTOR_ENTRIES);
        let mut outsider = [0u8; 16];
        outsider[0] = 1;
        outsider[1] = 1;
        assert_eq!(
            full.next_dot(InstallId::from_bytes(outsider)),
            Err(CrdtError::LimitExceeded(Limit::VectorEntries))
        );
        assert_eq!(full.next_dot(iid(3)).map(|d| d.counter()), Ok(2));
        let top = vv(&[(1, passvault_types::limits::MAX_SAFE_INTEGER)]);
        assert_eq!(
            top.next_dot(iid(1)),
            Err(CrdtError::LimitExceeded(Limit::Counter))
        );
        assert!(Dot::new(iid(1), 0).is_err());
    }
}
