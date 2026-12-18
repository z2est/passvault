//! 병합, 확인 벡터, 삭제 기록 정리.
//!
//! # 정리 규칙
//!
//! 정리는 병합된 상태만의 함수입니다. 입력은 `acks`, `devices`(지금은 언제나 비어
//! 있음), 지운 도트(`removed`), 삭제 기록(`tombstones`), `legacy_keys`의 `rotation_clock`이고
//! 시계와 로컬 설정을 쓰지 않습니다.
//!
//! 1. 참여 기기 `P`는 신뢰 기기 목록(제거 우선)이고, 확인 벡터가 없는 신뢰 기기는 빈 벡터로
//!    셉니다. 지금 본문에는 목록이 없으므로 `acks`의 키입니다. `P`가 비어
//!    있으면 기준선을 올리지 않습니다.
//! 2. 안정 벡터 `S`는 `P`의 확인 벡터를 설치마다 최솟값으로 만난 것입니다. `S`가 덮는 도트는
//!    모든 참여 기기가 본 쓰기입니다.
//! 3. `S`가 덮는 지운 도트·삭제 기록의 도트와, `S`가 덮는 옛 키의 `rotation_clock`(모든 참여
//!    기기가 키 교체 뒤의 상태를 확인함)을 정리 대상으로 고르고, `gc_baseline`을 그 도트들과
//!    `rotation_clock`들을 덮도록 올립니다. 기준선은 "어느 시점까지의 기록을 지웠는지"이므로
//!    정리한 것이 없으면 올리지 않습니다. 그래서 기준선이 `S`까지 바로 오르지 않고, 정리한 기록
//!    없이 뒤처진 사본은 기준선 이전 사본이 되지 않습니다.
//! 4. 기준선이 덮는 지운 도트, 삭제 기록의 도트, `rotation_clock`이 기준선 안인 옛 키를
//!    버립니다. 값도 `removed`도 남지 않은 항목 기록은 지웁니다. 기준선은 `S` 이하이므로 3번에서
//!    고른 것과 같은 것을 버립니다.
//!
//! 참여 기기가 이 설치 하나뿐인 볼트(동기화한 적 없음)는 [`VaultBody::collect_solo`]가 이 설치의
//! 확인 벡터를 저장해 둔 상태의 `clock`으로 올리고 2~4번으로 정리합니다. `P`가 이 설치 하나인 경우의
//! 1번입니다. `collect_solo`는 키 교체 유예 중에는 정리하지 않고, 블롭을 모두 옮긴 뒤 앱이
//! [`VaultBody::retire_legacy_solo`]로 3번의 옛 키까지 정리합니다.
//!
//! 4번은 모든 병합에서도 합친 기준선으로 적용합니다. 버리는 조건이 기준선에만 달려 있고
//! 기준선은 설치마다 큰 값으로 합치므로 병합은 교환·결합·멱등을 지킵니다. 정리는 현재 값을
//! 바꾸지 않습니다.
//!
//! # 기준선 이전 사본
//!
//! 상대의 `clock`이 이 상태의 `gc_baseline`을 덮지 않으면 상대는 정리 기준선 이전의 오래된
//! 사본(오래된 백업 파일, 오랫동안 꺼져 있던 기기)이고, 병합하지 않습니다(`BeforeBaseline`).
//! 기준선과 같은 `clock`은 덮는 것이므로 받습니다. 동기화 병합은 두 기기가 같은
//! 판단을 하도록 양쪽 방향을 모두 봅니다.

use passvault_types::InstallId;
use passvault_types::limits::MAX_BODY_PLAINTEXT;

use crate::body::{LegacyKey, VaultBody};
use crate::dot::{Dot, VersionVector};
use crate::error::{CrdtError, Limit};
use crate::store::DotStore;

impl VaultBody {
    /// 파일 경로의 병합: 앱 밖에서 바뀐 볼트 파일, 암호화 파일 전송, 백업 복원.
    ///
    /// 교환·결합·멱등이 성립합니다.
    ///
    /// - 항목, 칸, 태그, 삭제 기록: 모듈 [`crate::store`]의 규칙. 동시 값은 모두 남고, 본 뒤
    ///   덮어쓰거나 지운 값은 되살아나지 않습니다.
    /// - `clock`, `gc_baseline`: 설치마다 큰 값. `acks`: 기기마다, 설치마다 큰 값이고 **올리지
    ///   않습니다**. 파일을 만든 기기는 이 결과를 보지 못했기 때문입니다.
    /// - `min_app_version`: 큰 쪽. `device_settings`: 설치마다 `(counter, digest)`가
    ///   큰 쪽.
    /// - `legacy_keys`: 합집합. 같은 키 ID에 다른 내용이면 `LegacyKeyConflict`입니다.
    /// - 합친 정리 기준선이 덮는 지운 도트, 삭제 기록, 옛 키를 버립니다(모듈 문서 4번). 새로
    ///   정리하지는 않습니다.
    ///
    /// 거부하고 상태를 바꾸지 않는 경우: `other`가 기준선 이전 사본(`BeforeBaseline`, 모듈
    /// 문서), 같은 도트가 두 상태에 다른 자리나 다른 내용 해시로 있음(`InstallCloned`),
    /// 옛 키 충돌, 결과가 개수 상한이나 본문 크기 47MiB를 넘음
    /// (`LimitExceeded`). 그래서 값을 버리지 않고, 결과는 언제나 [`VaultBody::to_json`]으로 쓸
    /// 수 있습니다.
    pub fn merge(&mut self, other: &Self) -> Result<(), CrdtError> {
        if !other.clock.dominates(&self.gc_baseline) {
            return Err(CrdtError::BeforeBaseline);
        }
        let mut next = self.joined(other)?;
        next.prune();
        next.check_result()?;
        *self = next;
        Ok(())
    }

    /// 동기화 병합: 신뢰 기기 `theirs`와 인증된 채널로 상태를 주고받은 뒤의 병합.
    ///
    /// [`VaultBody::merge`]처럼 합친 뒤, 두 기기의 확인 벡터를 각자 **보낸 상태의 `clock`**
    /// (병합 전 `self.clock`은 `ours`, `other.clock`은 `theirs`)으로 올리고 정리합니다(모듈
    /// 문서의 규칙). 기록은 언제나 그 기기가 실제로 가졌던 상태이므로, 한쪽만 결과를 저장하고
    /// 끊긴 동기화에서도 상대가 보지 못한 기록을 정리하지 않습니다. 대신 정리는 동기화 한
    /// 번만큼 늦습니다. 두 기기가 각자 `merge_sync(상대 상태, 자기, 상대)`를 부르면 같은
    /// 상태가 됩니다.
    ///
    /// `ours == theirs`이면 설치 ID 복제이므로 `InstallCloned`입니다. 어느 쪽이든 상대의 정리
    /// 기준선 이전 사본이면 `BeforeBaseline`입니다(두 기기가 같은 판단을 하도록 양쪽을 봄).
    /// 나머지 거부 조건과 상태 불변은 [`VaultBody::merge`]와 같습니다.
    pub fn merge_sync(
        &mut self,
        other: &Self,
        ours: InstallId,
        theirs: InstallId,
    ) -> Result<(), CrdtError> {
        if ours == theirs {
            return Err(CrdtError::InstallCloned);
        }
        if !other.clock.dominates(&self.gc_baseline) || !self.clock.dominates(&other.gc_baseline) {
            return Err(CrdtError::BeforeBaseline);
        }
        let mut next = self.joined(other)?;
        // 각 기기의 확인은 그 기기가 보낸(병합 전) 상태의 clock입니다. 합친 clock으로 올리면
        // 상대가 결과를 저장하기 전에 끊긴 동기화에서 상대가 보지 못한 기록을 정리합니다.
        next.raise_ack(ours, &self.clock);
        next.raise_ack(theirs, &other.clock);
        next.collect();
        next.check_result()?;
        *self = next;
        Ok(())
    }

    /// 두 상태를 합친 결과(상한 확인 전). 설치 ID 복제와 옛 키 충돌을 거부합니다.
    fn joined(&self, other: &Self) -> Result<Self, CrdtError> {
        if !self.cloned_installs(other).is_empty() {
            return Err(CrdtError::InstallCloned);
        }
        let mut baseline = self.gc_baseline.clone();
        baseline.join(&other.gc_baseline);
        let retired = |key: &LegacyKey| baseline.dominates(&key.rotation_clock);
        let mut next = self.clone();
        // 합친 기준선이 덮는(유예가 끝난) 옛 키는 정리가 버리므로 충돌로 보지 않습니다.
        for (key_id, theirs) in &other.legacy_keys {
            match next.legacy_keys.get(key_id) {
                Some(mine) if retired(mine) || retired(theirs) || mine == theirs => {
                    if retired(mine) {
                        next.legacy_keys.insert(*key_id, theirs.clone());
                    }
                }
                Some(_) => return Err(CrdtError::LegacyKeyConflict),
                None => {
                    next.legacy_keys.insert(*key_id, theirs.clone());
                }
            }
        }
        next.entries.join(&other.entries, &self.clock, &other.clock);
        next.tombstones
            .join(&other.tombstones, &self.clock, &other.clock);
        next.clock.join(&other.clock);
        next.gc_baseline = baseline;
        for (device, theirs) in &other.acks {
            next.acks.entry(*device).or_default().join(theirs);
        }
        next.min_app_version = next.min_app_version.max(other.min_app_version);
        for (install, theirs) in &other.device_settings {
            let mine = next.device_settings.entry(*install).or_insert(*theirs);
            if (theirs.counter, theirs.digest) > (mine.counter, mine.digest) {
                *mine = *theirs;
            }
        }
        Ok(next)
    }

    /// 기기 `device`의 확인 벡터를 `clock`으로 올립니다. 빈 `clock`은 기록하지 않습니다
    /// (`acks`에 빈 벡터를 두지 않음).
    fn raise_ack(&mut self, device: InstallId, clock: &VersionVector) {
        if !clock.is_empty() {
            self.acks.entry(device).or_default().join(clock);
        }
    }

    /// 혼자 쓰는 볼트의 정리.
    ///
    /// 참여 기기가 이 설치 `install` 하나뿐이면, 이 설치의 확인 벡터를 `saved`로 올리고 모듈 문서의
    /// 2~4번대로 정리합니다. `saved`는 이 설치가 마지막으로 읽었거나 쓴 볼트 파일 본문의 `clock`
    /// 입니다(앱: 지금 고치기 전 열린 본문의 `clock`). 동기화 병합이 각 기기가 **보낸** 상태의
    /// `clock`으로 올리는 것과 같은 이유로, 정리는 저장 한 번만큼 늦습니다. 그래서 디스크의 지난 파일과
    /// `.bak`(직전 저장)은 정리 뒤에도 기준선을 덮어 병합할 수 있습니다.
    ///
    /// "참여 기기가 이 설치 하나뿐"은 본문에 남은 설치 흔적이 모두 `install`인 것입니다.
    ///
    /// - `acks`의 키: 다른 기기와 동기화 병합을 한 적이 없음
    /// - `clock`의 설치: 다른 설치가 쓴 것을 병합으로 받은 적이 없음(파일 전송, 앱 밖 변경 포함)
    /// - `device_settings`의 설치: 이 볼트를 열어 저장한 다른 설치의 기록을 받은 적이 없음
    ///
    /// 셋 중 하나라도 다른 설치가 있으면 정리하지 않습니다(그 뒤의 정리는 동기화 병합이 합니다). 받은
    /// 적이 없는 사본(백업, `.bak`보다 오래된 사본, 이 볼트를 복사만 해 간 기기)은 정리 뒤 기준선 이전
    /// 사본이 되어 병합되지 않고 "항목을 골라서 가져오기"로 갑니다. 받아들인 대가입니다.
    ///
    /// 키 교체 유예 중(`legacy_keys`가 있음)에도 정리하지 않습니다. 혼자 쓰는 볼트에서는 확인 벡터가
    /// 곧바로 `rotation_clock`을 덮어, 블롭을 모두 다시 봉인하기 전에 옛 키를 버리게 되기 때문입니다.
    /// 블롭을 모두 옮긴 것을 앱이 확인한 뒤에는 [`VaultBody::retire_legacy_solo`]를
    /// 부릅니다.
    ///
    /// 정리했으면(정리 기준선이 올랐으면) `true`입니다. 정리할 것이 없으면 확인 벡터도 바꾸지 않고
    /// `false`입니다. 현재 값은 바뀌지 않습니다. `saved`가 이 상태의 `clock` 안이 아니면
    /// `InvalidValue`이고 상태는 그대로입니다.
    pub fn collect_solo(
        &mut self,
        install: InstallId,
        saved: &VersionVector,
    ) -> Result<bool, CrdtError> {
        self.collect_as_solo(install, saved, false)
    }

    /// 혼자 쓰는 볼트의 옛 키 버리기.
    ///
    /// [`VaultBody::collect_solo`]와 같되 키 교체 유예 중에도 정리하고, `saved`가 덮는 옛 키의
    /// `rotation_clock`까지 정리 기준선을 올려 그 옛 키를 버립니다. 모듈 문서 3번에서 `P`가 이 설치
    /// 하나인 경우입니다. 확인 벡터 규칙(`saved`, 저장 한 번 늦음)과 "참여 기기가 이 설치 하나뿐"의
    /// 판정, 오류는 `collect_solo`와 같습니다. 그래서 키 교체 뒤 첫 저장(교체를 담은 파일)이 끝난 다음
    /// 저장부터 그 교체의 옛 키를 버립니다. 옛 키가 없으면 `collect_solo`와 같습니다.
    ///
    /// 기준선이 `rotation_clock`을 덮으므로 버린 옛 키는 병합으로 돌아오지 않습니다. 기준선을 덮는
    /// 사본(`.bak` 등)이 들고 온 같은 옛 키는 병합의 4번이 버리고, 덮지 않는 사본은 `BeforeBaseline`
    /// 입니다. 이 설치의 교체 이전 사본은 옛 키 세대 파일이므로 core가 받지 않습니다(`OldKeyFromFile`).
    ///
    /// # 부르기 전에 앱이 확인할 것
    ///
    /// crdt는 블롭과 `device.json`을 보지 못합니다.
    ///
    /// - **블롭**: 버리는 옛 키로 봉인된 블롭이 없어야 합니다.
    ///   `reseal_blobs`가 건너뛴 블롭이 없고, 이 함수를 부른 본문으로 `blobs_with_dropped_keys`가
    ///   비어 있어야 합니다. 남아 있으면 core 저장이 `LegacyKeyInUse`로 거부하므로(마지막 안전장치)
    ///   앱은 이 함수를 부르기 전의 본문을 그대로 씁니다.
    /// - **`device.json`**: 이 설치의 `device.json`이 지금 키 세대로 서명되어 있어야 합니다. 버린 옛
    ///   키로 서명된 파일은 다음 잠금 해제에서 확인하지 못해 새 설치 ID가 생기고, 그 뒤로는 이 볼트가
    ///   혼자 쓰는 볼트가 아니게 되어 정리가 멈춥니다.
    ///
    /// 정리했으면(정리 기준선이 올랐으면) `true`입니다.
    pub fn retire_legacy_solo(
        &mut self,
        install: InstallId,
        saved: &VersionVector,
    ) -> Result<bool, CrdtError> {
        self.collect_as_solo(install, saved, true)
    }

    /// [`VaultBody::collect_solo`]와 [`VaultBody::retire_legacy_solo`]. `retire`가 거짓이면 키 교체
    /// 유예 중에 정리하지 않습니다.
    fn collect_as_solo(
        &mut self,
        install: InstallId,
        saved: &VersionVector,
        retire: bool,
    ) -> Result<bool, CrdtError> {
        if !self.clock.dominates(saved) {
            return Err(CrdtError::InvalidValue);
        }
        if !self.is_solo(install) || (!retire && !self.legacy_keys.is_empty()) {
            return Ok(false);
        }
        let mut ack = self.acks.get(&install).cloned().unwrap_or_default();
        ack.join(saved);
        let raise = self.raise_within(&ack);
        if self.gc_baseline.dominates(&raise) {
            return Ok(false);
        }
        // `raise`가 비어 있지 않으므로 `ack`도 비어 있지 않습니다(`acks`에 빈 벡터를 두지 않음).
        self.acks.insert(install, ack);
        self.gc_baseline.join(&raise);
        self.prune();
        Ok(true)
    }

    /// 본문에 남은 설치 흔적(`acks`, `clock`, `device_settings`)이 모두 `install`인지
    /// ([`VaultBody::collect_solo`]).
    fn is_solo(&self, install: InstallId) -> bool {
        self.acks.keys().all(|d| *d == install)
            && self.clock.iter().all(|(i, _)| *i == install)
            && self.device_settings.keys().all(|i| *i == install)
    }

    /// 정리(모듈 문서 1~4번).
    fn collect(&mut self) {
        let mut acks = self.acks.values();
        if let Some(first) = acks.next() {
            let stable = acks.fold(first.clone(), |s, a| s.meet(a));
            if !self.gc_baseline.dominates(&stable) {
                let raise = self.raise_within(&stable);
                self.gc_baseline.join(&raise);
            }
        }
        self.prune();
    }

    /// `stable`이 덮는 정리 대상 도트(지운 도트, 삭제 기록의 도트)와 옛 키의 `rotation_clock`을 모두
    /// 덮는 가장 작은 벡터(모듈 문서 3번).
    fn raise_within(&self, stable: &VersionVector) -> VersionVector {
        let mut raise = VersionVector::new();
        self.for_each_collectable(&mut |dot| {
            if stable.contains(dot) {
                raise.cover(*dot);
            }
        });
        for key in self.legacy_keys.values() {
            if stable.dominates(&key.rotation_clock) {
                raise.join(&key.rotation_clock);
            }
        }
        raise
    }

    /// 정리 대상인 도트(지운 도트와 삭제 기록의 도트)를 모두 `f`에 넘깁니다.
    fn for_each_collectable(&self, f: &mut dyn FnMut(&Dot)) {
        for (_, entry) in self.entries.iter() {
            entry.kind_register().removed().for_each(&mut *f);
            for (_, register) in entry.all_fields() {
                register.removed().for_each(&mut *f);
            }
            entry.removed_tag_dots().for_each(&mut *f);
        }
        for (_, register) in self.tombstones.iter() {
            register.values().for_each(|(dot, _)| f(dot));
        }
    }

    /// 정리 기준선이 덮는 지운 도트, 삭제 기록, 옛 키를 버립니다(모듈 문서 4번). 무엇이든
    /// 버렸으면 `true`.
    pub(crate) fn prune(&mut self) -> bool {
        if self.gc_baseline.is_empty() {
            return false;
        }
        let baseline = &self.gc_baseline;
        let mut dropped = self.entries.prune_removed(baseline);
        for register in self.tombstones.values_mut() {
            dropped += register.prune_live(baseline);
        }
        self.tombstones.retain_non_empty();
        let keys = self.legacy_keys.len();
        self.legacy_keys
            .retain(|_, key| !baseline.dominates(&key.rotation_clock));
        dropped > 0 || keys != self.legacy_keys.len()
    }

    /// 병합·정리 결과의 상한: 개수와 본문 크기. 넘으면 쓴 본문을 다시 읽지
    /// 못하거나 저장하지 못합니다. 크기는 위쪽 경계가 상한을 넘을 때만 정확히 셉니다.
    fn check_result(&self) -> Result<(), CrdtError> {
        self.check_limits()?;
        if self.json_len_bound() > MAX_BODY_PLAINTEXT
            && crate::json::encoded_len(self)? > MAX_BODY_PLAINTEXT
        {
            return Err(CrdtError::LimitExceeded(Limit::BodyPlaintext));
        }
        Ok(())
    }

    /// 본문 JSON 길이([`VaultBody::to_json`])의 위쪽 경계. 쓰지 않고 길이만 더하므로 정확히
    /// 세는 것보다 훨씬 쌉니다.
    ///
    /// 도트·벡터 항목·레코드·항목 하나의 고정 부분은 `ATOM`(가장 긴 봉인 레코드의 고정 부분
    /// 약 171바이트보다 큼) 이하이고, 문자열은 JSON 이스케이프로 최대 6배(`\u00XX`), 봉인
    /// 바이트는 base64로 최대 2배가 됩니다. 칸 경로는 현재 값과 `removed` 두 곳에 씁니다.
    pub(crate) fn json_len_bound(&self) -> usize {
        const ATOM: usize = 256;
        let text = |s: &str| 6 * s.len() + ATOM;
        let sealed = |s: &passvault_types::Sealed| 2 * s.ciphertext().len() + ATOM;
        let mut n = ATOM * (8 + self.clock.len() + self.gc_baseline.len());
        n += self.device_settings.len() * ATOM;
        n += self
            .acks
            .values()
            .map(|a| ATOM * (1 + a.len()))
            .sum::<usize>();
        n += self
            .legacy_keys
            .values()
            .map(|k| sealed(&k.sealed) + ATOM * (1 + k.rotation_clock.len()))
            .sum::<usize>();
        for (_, entry) in self.entries.iter() {
            n += ATOM * (1 + entry.removed_count());
            n += ATOM * entry.kind_register().value_count();
            for (path, register) in entry.all_fields() {
                n += 2 * path.parts().iter().map(|p| text(p)).sum::<usize>();
                for (_, v) in register.values() {
                    n += match &v.value {
                        crate::FieldContent::Text(t) => text(t),
                        crate::FieldContent::Sealed(s) => sealed(s),
                    };
                }
            }
            for (tag, dots) in entry.tag_dots() {
                n += dots.len() * text(tag);
            }
        }
        n += self
            .tombstones
            .values()
            .map(|r| ATOM * (1 + r.value_count()))
            .sum::<usize>();
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
    const B: &str = "a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2";

    fn body(clock: &str, baseline: &str) -> VaultBody {
        let json = format!(
            r#"{{"min_app_version":"1.0.0","clock":{{{clock}}},"gc_baseline":{{{baseline}}}}}"#
        );
        VaultBody::from_json(json.as_bytes()).unwrap()
    }

    #[test]
    fn baseline_boundary() {
        let me = body(&format!(r#""{A}":5,"{B}":2"#), &format!(r#""{A}":5"#));
        let ok = |other: &VaultBody| {
            let mut m = me.clone();
            m.merge(other)
        };
        // 기준선과 같은 clock은 기준선을 덮으므로 받습니다.
        assert_eq!(ok(&body(&format!(r#""{A}":5"#), "")), Ok(()));
        assert_eq!(ok(&body(&format!(r#""{A}":6,"{B}":9"#), "")), Ok(()));
        // 한 설치라도 기준선보다 작으면 기준선 이전 사본입니다.
        assert_eq!(
            ok(&body(&format!(r#""{A}":4,"{B}":9"#), "")),
            Err(CrdtError::BeforeBaseline)
        );
        assert_eq!(
            ok(&body(&format!(r#""{B}":9"#), "")),
            Err(CrdtError::BeforeBaseline)
        );
        // 기준선이 비어 있으면 무엇이든 받습니다.
        let mut fresh = body(&format!(r#""{A}":1"#), "");
        assert_eq!(fresh.merge(&body("", "")), Ok(()));
        // 동기화 병합은 양쪽 방향을 봅니다: 이 상태가 상대의 기준선 이전이어도 거부합니다.
        let (ia, ib) = (
            passvault_types::InstallId::from_bytes([1; 16]),
            passvault_types::InstallId::from_bytes([2; 16]),
        );
        let mut old = body(&format!(r#""{A}":4"#), "");
        let before = old.clone();
        assert_eq!(old.merge_sync(&me, ia, ib), Err(CrdtError::BeforeBaseline));
        assert_eq!(old, before);
        assert_eq!(old.merge(&me), Ok(()));
        let mut same = me.clone();
        assert_eq!(
            same.merge_sync(&body(&format!(r#""{A}":5"#), ""), ia, ib),
            Ok(())
        );
    }

    #[test]
    fn retired_legacy_key_yields_to_a_live_one_in_both_orders() {
        let key = |rot: u64| {
            format!(
                r#""legacy_keys":{{"c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0":{{"epoch":1,"nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","ct":"AAAAAAAAAAAAAAAAAAAAAA==","rotation_clock":{{"{A}":{rot}}}}}}}"#
            )
        };
        let parse = |baseline: &str, legacy: String| {
            let json = format!(
                r#"{{"min_app_version":"1.0.0","clock":{{"{A}":9}},"gc_baseline":{{{baseline}}},{legacy}}}"#
            );
            VaultBody::from_json(json.as_bytes()).unwrap()
        };
        // 이 상태의 옛 키는 상대 기준선({A:5})이 덮어 유예가 끝났고, 상대의 같은 ID 옛 키는 아닙니다.
        let mine = parse("", key(3));
        let theirs = parse(&format!(r#""{A}":5"#), key(8));
        let mut ab = mine.clone();
        ab.merge(&theirs).unwrap();
        let mut ba = theirs.clone();
        ba.merge(&mine).unwrap();
        assert_eq!(ab, ba);
        assert_eq!(ab.legacy_keys().len(), 1);
    }
}
