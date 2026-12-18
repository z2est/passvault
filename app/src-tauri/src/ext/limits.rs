//! 확장 요청의 횟수·연결 제한. 시각을 인자로 받는 순수한 계산이라 시계 없이 시험합니다.
//!
//! - 요청 횟수: 모든 연결을 합친 전역 토큰 버킷 셋(조회, 목록, 복사). 버킷은 GCRA(이론 도착 시각) 꼴로 셉니다. 크기
//!   `N`, 채우는 간격 `T`인 토큰 버킷과 같은 결과이고 실수를 쓰지 않습니다.
//! - 인증 실패: 1분 안에 5번을 넘으면 60초 동안 새 연결을 받자마자 닫습니다.
//! - 확인 대화상자를 취소하거나 시간이 지나 닫히면 10초 동안 확인이 필요한 복사를 거부합니다(확인 피로 공격).

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use passvault_host::protocol::Req;

/// 요청 묶음.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// `status`: 크기 20, 초당 2.
    Query,
    /// `site`, `search`: 크기 30, 초당 1.
    List,
    /// `copy`: 크기 5, 6초에 1.
    Copy,
}

impl Kind {
    /// 요청이 드는 묶음. `open_app`은 앱에 오지 않으므로(호스트가 처리) 조회로 셉니다.
    pub(crate) fn of(req: &Req) -> Self {
        match req {
            Req::Site { .. } | Req::Search { .. } => Self::List,
            Req::Copy { .. } => Self::Copy,
            Req::Status {} | Req::OpenApp {} => Self::Query,
        }
    }
}

/// 토큰 버킷 하나(GCRA). 크기 `burst`, 토큰 하나를 채우는 간격 `every`.
#[derive(Debug)]
struct Bucket {
    burst: u32,
    every: Duration,
    /// 다음 토큰이 "제때" 오는 시각. 처음에는 없음(가득 참).
    due: Option<Instant>,
}

impl Bucket {
    const fn new(burst: u32, every: Duration) -> Self {
        Self {
            burst,
            every,
            due: None,
        }
    }

    /// 토큰 하나를 씁니다. 없으면 다음 토큰까지 남은 초(올림, 1 이상)입니다.
    fn take(&mut self, now: Instant) -> Result<(), u32> {
        let due = self.due.map_or(now, |due| due.max(now));
        // 가득 찬 버킷이 한꺼번에 받는 몫: 앞으로 (burst - 1)개 간격까지 미리 당겨 쓸 수 있습니다.
        let tolerance = self.every * self.burst.saturating_sub(1);
        let ahead = due.saturating_duration_since(now);
        if ahead > tolerance {
            return Err(ceil_secs(ahead - tolerance));
        }
        self.due = Some(due + self.every);
        Ok(())
    }
}

/// 남은 시간을 초로 올립니다. `retryAfter`는 1 이상입니다.
fn ceil_secs(left: Duration) -> u32 {
    let secs = left.as_secs() + u64::from(left.subsec_nanos() > 0);
    u32::try_from(secs.max(1)).unwrap_or(u32::MAX)
}

/// 인증 실패를 세는 창.
const AUTH_WINDOW: Duration = Duration::from_secs(60);
/// 이 횟수를 넘으면 막습니다.
const AUTH_FAILURES: usize = 5;
/// 막는 시간.
const AUTH_BLOCK: Duration = Duration::from_secs(60);
/// 확인 대화상자를 취소하거나 시간이 지난 뒤 확인이 필요한 복사를 거부하는 시간.
pub(crate) const CONFIRM_COOLDOWN: Duration = Duration::from_secs(10);

/// 전역 제한 상태. `Hub`가 잠금 하나로 감쌉니다.
#[derive(Debug)]
pub(crate) struct Limits {
    query: Bucket,
    list: Bucket,
    copy: Bucket,
    failures: VecDeque<Instant>,
    blocked_until: Option<Instant>,
    cooldown_until: Option<Instant>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            query: Bucket::new(20, Duration::from_millis(500)),
            list: Bucket::new(30, Duration::from_secs(1)),
            copy: Bucket::new(5, Duration::from_secs(6)),
            failures: VecDeque::new(),
            blocked_until: None,
            cooldown_until: None,
        }
    }
}

impl Limits {
    /// 요청 하나를 셉니다. 넘으면 `retryAfter`(초)입니다.
    pub(crate) fn take(&mut self, kind: Kind, now: Instant) -> Result<(), u32> {
        match kind {
            Kind::Query => self.query.take(now),
            Kind::List => self.list.take(now),
            Kind::Copy => self.copy.take(now),
        }
    }

    /// 인증 실패 하나를 셉니다. 1분 안에 5번을 넘으면 60초 동안 막습니다.
    pub(crate) fn note_auth_failure(&mut self, now: Instant) {
        while self
            .failures
            .front()
            .is_some_and(|at| now.saturating_duration_since(*at) >= AUTH_WINDOW)
        {
            self.failures.pop_front();
        }
        self.failures.push_back(now);
        if self.failures.len() > AUTH_FAILURES && !self.blocked(now) {
            self.blocked_until = Some(now + AUTH_BLOCK);
            self.failures.clear();
        }
    }

    /// 새 연결을 받자마자 닫는 동안인지.
    pub(crate) fn blocked(&self, now: Instant) -> bool {
        self.blocked_until.is_some_and(|until| now < until)
    }

    /// 확인 대화상자가 취소·시간 경과로 닫혔습니다. 10초 동안 확인이 필요한 복사를 거부합니다.
    pub(crate) fn start_cooldown(&mut self, now: Instant) {
        self.cooldown_until = Some(now + CONFIRM_COOLDOWN);
    }

    /// 확인이 필요한 복사를 거부하는 동안이면 남은 초입니다.
    pub(crate) fn cooldown(&self, now: Instant) -> Option<u32> {
        self.cooldown_until
            .filter(|until| now < *until)
            .map(|until| ceil_secs(until - now))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 크기만큼 한꺼번에 받고, 그다음은 채우는 간격마다 하나입니다. 남은 초는 올림입니다.
    #[test]
    fn buckets_follow_the_table() {
        let now = Instant::now();
        for (kind, burst, every) in [
            (Kind::Query, 20, Duration::from_millis(500)),
            (Kind::List, 30, Duration::from_secs(1)),
            (Kind::Copy, 5, Duration::from_secs(6)),
        ] {
            let mut limits = Limits::default();
            for n in 0..burst {
                assert_eq!(limits.take(kind, now), Ok(()), "{kind:?} {n}");
            }
            let secs = u32::try_from(every.as_secs().max(1)).unwrap();
            assert_eq!(limits.take(kind, now), Err(secs), "{kind:?}");
            // 한 간격 뒤에는 하나를 더 받고, 곧바로 또 막힙니다.
            assert_eq!(limits.take(kind, now + every), Ok(()), "{kind:?}");
            assert!(limits.take(kind, now + every).is_err(), "{kind:?}");
            // 묶음은 서로 따로 셉니다.
            let other = if kind == Kind::Copy {
                Kind::List
            } else {
                Kind::Copy
            };
            assert_eq!(limits.take(other, now), Ok(()), "{kind:?}");
        }
        let mut limits = Limits::default();
        for _ in 0..5 {
            limits.take(Kind::Copy, now).unwrap();
        }
        assert_eq!(
            limits.take(Kind::Copy, now + Duration::from_millis(100)),
            Err(6)
        );
        assert_eq!(
            limits.take(Kind::Copy, now + Duration::from_secs(5)),
            Err(1)
        );
    }

    /// 사람이 팝업으로 하는 일(열 때 `status`·`site`, 150ms마다 검색 하나, 복사 몇 번)은 넘지 않습니다.
    #[test]
    fn a_person_stays_under_the_limits() {
        let start = Instant::now();
        let mut limits = Limits::default();
        limits.take(Kind::Query, start).unwrap();
        limits.take(Kind::List, start).unwrap();
        // 1.5초 동안 150ms마다 검색(10개), 그 뒤 복사 셋.
        for n in 0..10u32 {
            limits
                .take(Kind::List, start + Duration::from_millis(150) * n)
                .unwrap();
        }
        for n in 0..3u32 {
            limits
                .take(Kind::Copy, start + Duration::from_secs(2 + u64::from(n)))
                .unwrap();
        }
    }

    /// 1분 안에 다섯 번을 넘으면 60초 동안 막습니다. 1분이 지난 실패는 세지 않습니다.
    #[test]
    fn repeated_auth_failures_block_new_connections() {
        let now = Instant::now();
        let mut limits = Limits::default();
        for n in 0..5u32 {
            limits.note_auth_failure(now + Duration::from_secs(u64::from(n)));
        }
        assert!(!limits.blocked(now));
        limits.note_auth_failure(now + Duration::from_secs(10));
        assert!(limits.blocked(now + Duration::from_secs(69)));
        assert!(!limits.blocked(now + Duration::from_secs(70)));

        let mut limits = Limits::default();
        for n in 0..5u32 {
            limits.note_auth_failure(now + Duration::from_secs(u64::from(n) * 20));
        }
        // 1분이 지난 실패가 빠져 지난 1분의 세 번만 남습니다.
        limits.note_auth_failure(now + Duration::from_secs(100));
        assert!(!limits.blocked(now + Duration::from_secs(100)));
    }

    /// 취소 뒤 10초 동안 남은 초(올림)를 주고, 지나면 없습니다.
    #[test]
    fn confirm_cooldown_lasts_ten_seconds() {
        let now = Instant::now();
        let mut limits = Limits::default();
        assert_eq!(limits.cooldown(now), None);
        limits.start_cooldown(now);
        assert_eq!(limits.cooldown(now), Some(10));
        assert_eq!(limits.cooldown(now + Duration::from_millis(9_500)), Some(1));
        assert_eq!(limits.cooldown(now + CONFIRM_COOLDOWN), None);
    }
}
