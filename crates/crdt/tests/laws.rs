//! CRDT 법칙.
//!
//! 기기 3~4대가 같은 항목 몇 개에 추가·수정·삭제·태그·환경변수 변경을 섞어 하고, 무작위로
//! 동기화(병합)하는 시나리오를 만듭니다. 그 결과 상태들에서
//!
//! - 교환법칙, 결합법칙, 멱등성, 병합 순서와 무관한 수렴
//! - 어떤 수정도 사라지지 않음: 어느 기기에서 쓴 값은, 그 값을 **본** 기기가 덮어쓰거나 지우지
//!   않았다면 모든 상태를 합친 결과에 남습니다. 본 뒤 덮어쓰거나 지운 값은 남지 않습니다.
//!   그래서 동시 수정은 MV-Register에 모두 남고, 삭제와 동시에 한 수정은 살아남습니다.
//!   병합은 기준선 이전 사본을 거부하므로 "모든 상태"는 서로 병합할 수 있는
//!   상태들이고, 판정은 그 결과가 본 쓰기와 그 결과에 들어온 덮어쓰기·지우기로 합니다.
//! - 현재 값이 있는 항목은 언제나 종류를 압니다(수정이 존재 레지스터를 다시 씀).
//! - 실패한 연산은 상태를 바꾸지 않고, 모든 상태가 본문 JSON으로 그대로 오갑니다.
//!
//! 을 확인합니다. 동기화 병합(`merge_sync`)은 삭제 기록을 정리하므로, 그 단계마다 다음도
//! 봅니다.
//!
//! - 두 기기가 같은 입력으로 같은 상태가 되고, 각 기기의 확인 벡터는 그 기기가 보낸(병합 전)
//!   상태의 `clock`입니다. 한쪽만 결과를 저장한 동기화(`HalfSync`)도 섞습니다.
//! - 정리가 지운 삭제 기록·지운 도트는 모든 참여 기기의 확인 벡터가 덮습니다(아직 확인하지
//!   않은 기기의 기록을 지우지 않음). 정리는 현재 값을 바꾸지 않고, 정리 기준선이 덮는 기록은
//!   남지 않습니다.
//! - 파일 경로의 병합은 확인 벡터를 올리지 않고 새로 정리하지 않습니다.
//! - 상대가 기준선 이전 사본(상대 `clock`이 이 상태의 기준선을 덮지 않음)이면 병합은
//!   `BeforeBaseline`이고 상태는 그대로입니다. 동기화 병합은 양쪽 방향을 봅니다. 받은 오래된
//!   스냅샷 병합에서는 이 기기가 본 뒤 지운 값이 되살아나지 않습니다.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 코드"
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::{FakeHasher, empty_body, entry_id, fake_seal, install};
use passvault_crdt::{CrdtError, Dot, EntryKind, VaultBody, VersionVector, paths};
use passvault_types::{EntryId, FieldPath, InstallId};
use proptest::prelude::*;
use proptest::test_runner::FileFailurePersistence;

/// 무작위 시나리오 수. 보고에 적습니다.
const CASES: u32 = 4000;

/// 통합 테스트 폴더에서는 proptest가 `lib.rs`를 찾지 못해 실패 사례를 저장하지 않으므로
/// 저장 위치를 직접 정합니다. 찾은 실패 사례는 커밋합니다.
fn config(cases: u32) -> ProptestConfig {
    ProptestConfig {
        cases,
        failure_persistence: Some(Box::new(FileFailurePersistence::Direct(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/proptest-regressions/laws.txt"
        )))),
        ..ProptestConfig::default()
    }
}

const KINDS: [EntryKind; 4] = [
    EntryKind::Login,
    EntryKind::Env,
    EntryKind::File,
    EntryKind::Note,
];
const EXTRA_ID: &str = "00112233445566778899aabbccddeeff";
const VALUES: [&str; 3] = ["alpha", "beta", ""];
/// `["file_size"]`는 10진수만 씁니다.
const SIZES: [&str; 3] = ["0", "42", "1048576"];
const SECRETS: [&str; 3] = ["test-secret-0001", "test-secret-0002", "test-secret-0003"];
const TAGS: [&str; 3] = ["work", "home", "2fa"];

fn text_paths(kind: EntryKind) -> Vec<FieldPath> {
    match kind {
        EntryKind::Login => vec![paths::title(), paths::username(), paths::url()],
        EntryKind::Env | EntryKind::Note => vec![paths::title()],
        EntryKind::File => vec![paths::title(), paths::file_name(), paths::file_size()],
    }
}

fn sealed_paths(kind: EntryKind) -> Vec<FieldPath> {
    match kind {
        EntryKind::Login => vec![
            paths::password(),
            paths::notes(),
            paths::extra_name(EXTRA_ID).unwrap(),
            paths::extra_value(EXTRA_ID).unwrap(),
        ],
        EntryKind::Env => vec![
            paths::env("API_KEY").unwrap(),
            paths::env("DB_URL").unwrap(),
            paths::env("TOKEN").unwrap(),
        ],
        EntryKind::File => vec![paths::file()],
        EntryKind::Note => vec![paths::notes()],
    }
}

#[derive(Debug, Clone)]
enum Op {
    Create {
        r: usize,
        e: u8,
        kind: u8,
    },
    SetText {
        r: usize,
        e: u8,
        field: u8,
        value: u8,
    },
    SetSealed {
        r: usize,
        e: u8,
        field: u8,
        value: u8,
    },
    RemoveField {
        r: usize,
        e: u8,
        field: u8,
    },
    AddTag {
        r: usize,
        e: u8,
        tag: u8,
    },
    RemoveTag {
        r: usize,
        e: u8,
        tag: u8,
    },
    Delete {
        r: usize,
        e: u8,
    },
    /// `both`이면 동기화 병합(양쪽), 아니면 `a`가 `b`의 파일을 병합.
    Sync {
        a: usize,
        b: usize,
        both: bool,
    },
    /// 한쪽만 끝난 동기화: `a`만 `b`의 상태로 동기화 병합하고 `b`는 결과를 받지 못합니다.
    HalfSync {
        a: usize,
        b: usize,
    },
    /// 기기 `a`가 스냅샷 `k`(오래된 사본)를 파일로 병합합니다.
    Stale {
        a: usize,
        k: usize,
    },
}

/// 항목 ID는 128비트 무작위이므로 두 기기가 같은 ID를 따로 만들지 않고, 한 번 쓴 ID를 다시
/// 만들지도 않습니다(삭제 기록이 정리되면 쓴 적이 있는지 알 수 없음). 그래서 기기 `r`은 자기 몫의
/// 아직 쓰지 않은 ID(`r * 3 ..`)로만 만들고, 고치기와 지우기는 동기화로 받은 아무 항목에나 합니다.
/// 연산의 `e`가 `3 * n` 이상이면 처음부터 모든 기기에 있는 공유 항목(종류마다 하나)입니다.
const ENTRIES_PER_REPLICA: u8 = 3;
const SHARED: u8 = 4;

fn shared_index(n: usize, i: u8) -> u8 {
    ENTRIES_PER_REPLICA * u8::try_from(n).unwrap() + i
}

fn op(n: usize) -> impl Strategy<Value = Op> {
    let r = 0..n;
    let e = 0u8..shared_index(n, SHARED);
    prop_oneof![
        2 => (r.clone(), e.clone(), 0u8..4).prop_map(|(r, e, kind)| Op::Create { r, e, kind }),
        4 => (r.clone(), e.clone(), 0u8..4, 0u8..3)
            .prop_map(|(r, e, field, value)| Op::SetText { r, e, field, value }),
        4 => (r.clone(), e.clone(), 0u8..3, 0u8..3)
            .prop_map(|(r, e, field, value)| Op::SetSealed { r, e, field, value }),
        1 => (r.clone(), e.clone(), 0u8..7).prop_map(|(r, e, field)| Op::RemoveField { r, e, field }),
        2 => (r.clone(), e.clone(), 0u8..3).prop_map(|(r, e, tag)| Op::AddTag { r, e, tag }),
        1 => (r.clone(), e.clone(), 0u8..3).prop_map(|(r, e, tag)| Op::RemoveTag { r, e, tag }),
        1 => (r.clone(), e.clone()).prop_map(|(r, e)| Op::Delete { r, e }),
        3 => (r.clone(), r.clone(), any::<bool>()).prop_map(|(a, b, both)| Op::Sync { a, b, both }),
        1 => (r.clone(), r.clone()).prop_map(|(a, b)| Op::HalfSync { a, b }),
        1 => (r, 0usize..4).prop_map(|(a, k)| Op::Stale { a, k }),
    ]
}

fn scenario() -> impl Strategy<Value = (usize, Vec<Op>)> {
    (3usize..=4).prop_flat_map(|n| (Just(n), prop::collection::vec(op(n), 5..60)))
}

/// 값이 놓이는 자리. 태그는 태그 값마다 따로 봅니다.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Site {
    Kind(EntryId),
    Field(EntryId, FieldPath),
    Tag(EntryId, String),
    Tombstone(EntryId),
}

/// 항목 하나(와 그 삭제 기록)의 자리마다 현재 값의 도트.
fn live_sites(body: &VaultBody, id: &EntryId) -> BTreeMap<Site, BTreeSet<Dot>> {
    let mut out: BTreeMap<Site, BTreeSet<Dot>> = BTreeMap::new();
    if let Some((_, entry)) = body.all_entries().find(|(e, _)| *e == id) {
        out.insert(
            Site::Kind(*id),
            entry.kind_register().values().map(|(d, _)| *d).collect(),
        );
        for (path, register) in entry.all_fields() {
            out.insert(
                Site::Field(*id, path.clone()),
                register.values().map(|(d, _)| *d).collect(),
            );
        }
        for (tag, dots) in entry.tag_dots() {
            out.insert(
                Site::Tag(*id, tag.to_owned()),
                dots.keys().copied().collect(),
            );
        }
    }
    if let Some((_, register)) = body.tombstones().find(|(e, _)| *e == id) {
        out.insert(
            Site::Tombstone(*id),
            register.values().map(|(d, _)| *d).collect(),
        );
    }
    out
}

impl Site {
    fn entry(&self) -> EntryId {
        match self {
            Self::Kind(e) | Self::Field(e, _) | Self::Tag(e, _) | Self::Tombstone(e) => *e,
        }
    }
}

#[derive(Default)]
struct Oracle {
    /// 연산이 새로 쓴 값.
    written: Vec<(Site, Dot)>,
    /// 연산이 본 뒤 덮어쓰거나 지운 값과, 그렇게 한 연산의 마지막 도트들.
    superseded: BTreeMap<(Site, Dot), BTreeSet<Dot>>,
}

impl Oracle {
    fn record(&mut self, before: &VaultBody, after: &VaultBody, id: &EntryId, me: InstallId) {
        let old = live_sites(before, id);
        let new = live_sites(after, id);
        // 아무것도 바꾸지 않은 연산(이미 있는 태그 더하기 등)은 덮은 값도 없습니다.
        let Ok(op) = Dot::new(me, after.clock().get(&me)) else {
            return;
        };
        for (site, dots) in &old {
            for dot in dots {
                if !new.get(site).is_some_and(|d| d.contains(dot)) {
                    self.superseded
                        .entry((site.clone(), *dot))
                        .or_default()
                        .insert(op);
                }
            }
        }
        for (site, dots) in &new {
            for dot in dots {
                if !old.get(site).is_some_and(|d| d.contains(dot)) {
                    self.written.push((site.clone(), *dot));
                }
            }
        }
    }
}

struct Run {
    /// 만든 적이 있는 항목 ID. 다시 만들지 않습니다.
    created: BTreeSet<EntryId>,
    replicas: Vec<VaultBody>,
    snapshots: Vec<VaultBody>,
    oracle: Oracle,
}

fn kind_of(body: &VaultBody, id: &EntryId) -> Option<EntryKind> {
    body.entry(id).and_then(|e| e.kind())
}

fn pick(paths: &[FieldPath], i: u8) -> FieldPath {
    paths[usize::from(i) % paths.len()].clone()
}

impl Run {
    /// 기기 0이 종류마다 공유 항목을 하나씩 만들고(값 둘과 태그 하나) 모든 기기가 그 상태에서
    /// 시작합니다. 그래서 무작위 연산이 처음부터 같은 항목에 몰려 동시 수정이 자주 생깁니다.
    fn new(n: usize) -> Self {
        let mut run = Self {
            replicas: vec![empty_body()],
            snapshots: Vec::new(),
            oracle: Oracle::default(),
            created: BTreeSet::new(),
        };
        for i in 0..SHARED {
            let e = shared_index(n, i);
            run.apply(&Op::Create { r: 0, e, kind: i }, 0);
            run.apply(
                &Op::SetText {
                    r: 0,
                    e,
                    field: 0,
                    value: 0,
                },
                0,
            );
            run.apply(
                &Op::SetSealed {
                    r: 0,
                    e,
                    field: 0,
                    value: 0,
                },
                0,
            );
            run.apply(&Op::AddTag { r: 0, e, tag: 0 }, 0);
        }
        let base = run.replicas[0].clone();
        run.replicas = vec![base; n];
        run
    }

    /// 연산 하나. 실패하면 상태가 그대로인지 확인하고, 성공하면 쓴 값과 덮은 값을 기록합니다.
    fn apply(&mut self, op: &Op, now: u64) {
        let hasher = FakeHasher;
        let (r, e) = match *op {
            Op::Sync { a, b, both } => {
                let (ours, theirs) = (self.replicas[a].clone(), self.replicas[b].clone());
                if both && a != b {
                    let (ia, ib) = (replica_install(a), replica_install(b));
                    let ra = self.replicas[a].merge_sync(&theirs, ia, ib);
                    let rb = self.replicas[b].merge_sync(&ours, ib, ia);
                    if admissible(&ours, &theirs) && admissible(&theirs, &ours) {
                        assert_eq!((ra, rb), (Ok(()), Ok(())));
                        check_sync(&ours, &theirs, &self.replicas[a], &self.replicas[b], ia, ib);
                    } else {
                        assert_eq!((ra, rb), (Err(BEFORE), Err(BEFORE)));
                        assert_eq!((&self.replicas[a], &self.replicas[b]), (&ours, &theirs));
                    }
                } else {
                    let result = self.replicas[a].merge(&theirs);
                    if admissible(&ours, &theirs) {
                        assert_eq!(result, Ok(()));
                        check_file_merge(&ours, &theirs, &self.replicas[a]);
                    } else {
                        assert_eq!(result, Err(BEFORE));
                        assert_eq!(&self.replicas[a], &ours);
                    }
                }
                if self.snapshots.len() < 4 {
                    self.snapshots.push(self.replicas[a].clone());
                }
                return;
            }
            Op::HalfSync { a, b } => {
                if a == b {
                    return;
                }
                let (ours, theirs) = (self.replicas[a].clone(), self.replicas[b].clone());
                let (ia, ib) = (replica_install(a), replica_install(b));
                let result = self.replicas[a].merge_sync(&theirs, ia, ib);
                if admissible(&ours, &theirs) && admissible(&theirs, &ours) {
                    assert_eq!(result, Ok(()));
                    check_sync_side(&ours, &theirs, &self.replicas[a], ia, ib);
                    // 결과를 받지 못한 상대(바뀌지 않은 b)는 이 기기의 기준선 이전 사본이 되지
                    // 않습니다.
                    assert!(admissible(&self.replicas[a], &theirs));
                } else {
                    assert_eq!(result, Err(BEFORE));
                    assert_eq!(&self.replicas[a], &ours);
                }
                return;
            }
            Op::Stale { a, k } => {
                let Some(stale) = self.snapshots.get(k).cloned() else {
                    return;
                };
                let before = self.replicas[a].clone();
                let result = self.replicas[a].merge(&stale);
                if admissible(&before, &stale) {
                    assert_eq!(result, Ok(()));
                    check_file_merge(&before, &stale, &self.replicas[a]);
                    check_no_resurrection(&before, &self.replicas[a]);
                } else {
                    // 기준선 이전 사본: 거부하고 상태는 그대로입니다.
                    assert_eq!(result, Err(BEFORE));
                    assert_eq!(&self.replicas[a], &before);
                }
                return;
            }
            Op::Create { r, e, .. }
            | Op::SetText { r, e, .. }
            | Op::SetSealed { r, e, .. }
            | Op::RemoveField { r, e, .. }
            | Op::AddTag { r, e, .. }
            | Op::RemoveTag { r, e, .. }
            | Op::Delete { r, e } => (r, e),
        };
        let me_index = u8::try_from(r).unwrap();
        let n = u8::try_from(self.replicas.len()).unwrap();
        let shared = e >= shared_index(usize::from(n), 0);
        let id = match op {
            Op::Create { .. } if !shared => {
                entry_id(me_index * ENTRIES_PER_REPLICA + e % ENTRIES_PER_REPLICA)
            }
            _ => entry_id(e),
        };
        if matches!(op, Op::Create { .. }) && !self.created.insert(id) {
            return;
        }
        let me = install(me_index);
        let body = &mut self.replicas[r];
        let before = body.clone();
        let kind = kind_of(body, &id).unwrap_or(EntryKind::Login);
        let result = match *op {
            Op::Create { kind, .. } => {
                body.create_entry(id, KINDS[usize::from(kind)], me, now, &hasher)
            }
            Op::SetText { field, value, .. } => {
                let path = pick(&text_paths(kind), field);
                let dot = body.next_dot(me).unwrap();
                let values = if path == paths::file_size() {
                    SIZES
                } else {
                    VALUES
                };
                body.set_text(id, &path, dot, values[usize::from(value)], now, &hasher)
            }
            Op::SetSealed { field, value, .. } => {
                let path = pick(&sealed_paths(kind), field);
                let dot = body.next_dot(me).unwrap();
                let (sealed, hash) = fake_seal(&id, &path, dot, SECRETS[usize::from(value)]);
                body.set_sealed(id, &path, dot, hash, sealed, now, &hasher)
            }
            Op::RemoveField { field, .. } => {
                let mut all = text_paths(kind);
                all.extend(sealed_paths(kind));
                body.remove_field(id, &pick(&all, field), me)
            }
            Op::AddTag { tag, .. } => body.add_tag(id, TAGS[usize::from(tag)], me, now, &hasher),
            Op::RemoveTag { tag, .. } => body.remove_tag(id, TAGS[usize::from(tag)], me),
            Op::Delete { .. } => body.delete_entry(id, me, &hasher),
            Op::Sync { .. } | Op::HalfSync { .. } | Op::Stale { .. } => unreachable!(),
        };
        match result {
            Ok(()) => {
                check_local_effect(op, &before, body, &id);
                self.oracle.record(&before, body, &id, me);
            }
            Err(_) => assert_eq!(*body, before, "실패한 연산이 상태를 바꿨습니다: {op:?}"),
        }
    }
}

/// 연산의 바로 그 기기에서의 효과.
fn check_local_effect(op: &Op, before: &VaultBody, after: &VaultBody, id: &EntryId) {
    match op {
        Op::Delete { .. } => {
            assert!(after.entry(id).is_none());
            assert!(after.tombstones().any(|(e, _)| e == id));
        }
        Op::Create { .. } | Op::SetText { .. } | Op::SetSealed { .. } | Op::AddTag { .. } => {
            let entry = after.entry(id).expect("고친 항목이 보입니다");
            assert!(entry.kind().is_some());
            if !matches!(op, Op::Create { .. }) {
                assert!(entry.updated_at().is_some());
            }
        }
        Op::RemoveField { .. } | Op::RemoveTag { .. } => {
            assert!(after.entry(id).is_some());
        }
        Op::Sync { .. } | Op::HalfSync { .. } | Op::Stale { .. } => {}
    }
    assert!(after.clock().causal_cmp(before.clock()) != Some(std::cmp::Ordering::Less));
}

const BEFORE: CrdtError = CrdtError::BeforeBaseline;

/// `ours`가 `theirs`를 파일 경로로 병합할 수 있는지: `theirs`가 `ours`의 기준선 이전 사본이
/// 아님(`theirs`의 clock이 `ours`의 정리 기준선을 덮음). 구현과 따로 셉니다.
fn admissible(ours: &VaultBody, theirs: &VaultBody) -> bool {
    ours.gc_baseline()
        .iter()
        .all(|(install, n)| theirs.clock().get(install) >= n)
}

fn replica_install(r: usize) -> InstallId {
    install(u8::try_from(r).unwrap())
}

fn nonempty(v: &VersionVector) -> Option<&VersionVector> {
    (!v.is_empty()).then_some(v)
}

/// 정리 대상인 기록(지운 도트와 삭제 기록의 도트). 도트는 본문 전체에서 한 자리에만 있습니다.
fn gc_records(body: &VaultBody) -> BTreeSet<Dot> {
    let mut out = BTreeSet::new();
    for (_, entry) in body.all_entries() {
        out.extend(entry.kind_register().removed().copied());
        for (_, register) in entry.all_fields() {
            out.extend(register.removed().copied());
        }
        out.extend(entry.removed_tag_dots().copied());
    }
    for (_, register) in body.tombstones() {
        out.extend(register.values().map(|(d, _)| *d));
    }
    out
}

/// 삭제 기록을 뺀 현재 값(자리, 도트).
fn live_values(body: &VaultBody) -> BTreeSet<(Site, Dot)> {
    let mut out = BTreeSet::new();
    for (id, _) in body.all_entries() {
        for (site, dots) in live_sites(body, id) {
            if !matches!(site, Site::Tombstone(_)) {
                out.extend(dots.into_iter().map(|d| (site.clone(), d)));
            }
        }
    }
    out
}

/// 모든 참여 기기(확인 벡터의 키)가 본 도트: 확인 벡터의 설치별 최솟값. 정리 규칙과 따로 셉니다.
fn acked_by_all(body: &VaultBody, dot: &Dot) -> bool {
    !body.acks().is_empty() && body.acks().values().all(|ack| ack.contains(dot))
}

/// 정리 한 번(`before` → `after`, 정리 말고는 같은 입력)의 성질.
fn check_collect(before: &VaultBody, after: &VaultBody) {
    assert_eq!(
        live_values(before),
        live_values(after),
        "정리가 현재 값을 바꿈"
    );
    let kept = gc_records(after);
    for dot in gc_records(before).difference(&kept) {
        assert!(
            acked_by_all(after, dot),
            "확인하지 않은 기기가 있는 기록을 정리함: {dot:?}"
        );
    }
    for dot in &kept {
        assert!(
            !after.gc_baseline().contains(dot),
            "기준선이 덮는 기록이 남음: {dot:?}"
        );
    }
}

/// 동기화 병합: 두 기기가 같은 상태, 두 확인 벡터가 합친 `clock`, 파일 경로 병합 결과를 정리한 것.
fn check_sync(
    ours: &VaultBody,
    theirs: &VaultBody,
    a: &VaultBody,
    b: &VaultBody,
    ia: InstallId,
    ib: InstallId,
) {
    assert_eq!(a, b, "두 기기가 같은 입력으로 다른 상태");
    check_sync_side(ours, theirs, a, ia, ib);
}

/// 동기화 병합 한쪽의 결과: 각 기기의 확인 벡터는 두 입력의 값과 그 기기가 **보낸** 상태의
/// `clock`(병합 전)의 최댓값이고, 합친 결과를 파일 경로 병합 결과에서 정리한 것입니다.
fn check_sync_side(
    ours: &VaultBody,
    theirs: &VaultBody,
    after: &VaultBody,
    ia: InstallId,
    ib: InstallId,
) {
    for (device, sent) in [(ia, ours.clock()), (ib, theirs.clock())] {
        let mut want: BTreeMap<InstallId, u64> = BTreeMap::new();
        let inputs = [
            ours.acks().get(&device),
            theirs.acks().get(&device),
            nonempty(sent),
        ];
        for ack in inputs.into_iter().flatten() {
            for (install, n) in ack.iter() {
                let m = want.entry(*install).or_default();
                *m = (*m).max(n);
            }
        }
        let got: BTreeMap<InstallId, u64> = after
            .acks()
            .get(&device)
            .map(|a| a.iter().map(|(i, n)| (*i, n)).collect())
            .unwrap_or_default();
        assert_eq!(got, want, "확인 벡터가 그 기기가 보낸 상태의 clock이 아님");
    }
    let mut plain = ours.clone();
    plain.merge(theirs).unwrap();
    check_collect(&plain, after);
}

/// 파일 경로의 병합: 확인 벡터와 기준선은 두 쪽의 최댓값 그대로입니다.
fn check_file_merge(ours: &VaultBody, theirs: &VaultBody, after: &VaultBody) {
    let mut acks: BTreeMap<InstallId, BTreeMap<InstallId, u64>> = BTreeMap::new();
    for side in [ours, theirs] {
        for (device, ack) in side.acks() {
            let row = acks.entry(*device).or_default();
            for (install, n) in ack.iter() {
                let m = row.entry(*install).or_default();
                *m = (*m).max(n);
            }
        }
    }
    let got: BTreeMap<InstallId, BTreeMap<InstallId, u64>> = after
        .acks()
        .iter()
        .map(|(d, a)| (*d, a.iter().map(|(i, n)| (*i, n)).collect()))
        .collect();
    assert_eq!(got, acks, "파일 경로의 병합이 확인 벡터를 바꿈");
    for (install, n) in after.gc_baseline().iter() {
        let max = ours
            .gc_baseline()
            .get(install)
            .max(theirs.gc_baseline().get(install));
        assert_eq!(n, max, "파일 경로의 병합이 새로 정리함");
    }
}

/// 오래된 사본을 합친 뒤 남은 현재 값은 이 기기에 있던 값이거나 이 기기가 보지 못한 쓰기입니다.
fn check_no_resurrection(before: &VaultBody, after: &VaultBody) {
    let had = live_values(before);
    for (site, dot) in live_values(after) {
        assert!(
            had.contains(&(site.clone(), dot)) || !before.clock().contains(&dot),
            "지운 값이 되살아남: {site:?} {dot:?}"
        );
    }
}

fn merged(states: &[&VaultBody]) -> VaultBody {
    let mut out = states[0].clone();
    for s in &states[1..] {
        out.merge(s).unwrap();
    }
    out
}

fn merge2(a: &VaultBody, b: &VaultBody) -> VaultBody {
    merged(&[a, b])
}

proptest! {
    #![proptest_config(config(CASES))]

    #[test]
    fn crdt_laws_and_no_lost_edits((n, ops) in scenario()) {
        let mut run = Run::new(n);
        for (i, op) in ops.iter().enumerate() {
            run.apply(op, 1_765_152_000 + i as u64);
        }

        // 법칙은 최종 상태와 중간 스냅샷을 섞어 봅니다. 서로 병합할 수 있는(어느 쪽도 상대의
        // 기준선 이전 사본이 아닌) 상태들만 고릅니다. 이 집합은 병합에 닫혀 있습니다.
        let mut states: Vec<&VaultBody> = Vec::new();
        for s in run.replicas.iter().chain(run.snapshots.iter()) {
            if states.iter().all(|t| admissible(s, t) && admissible(t, s)) {
                states.push(s);
            }
        }
        let few = &states[..states.len().min(5)];
        let pairs: Vec<Vec<VaultBody>> = few
            .iter()
            .map(|a| few.iter().map(|b| merge2(a, b)).collect())
            .collect();
        for (i, a) in few.iter().enumerate() {
            prop_assert_eq!(&pairs[i][i], *a, "멱등");
            for (j, b) in few.iter().enumerate() {
                let ab = &pairs[i][j];
                prop_assert_eq!(ab, &pairs[j][i], "교환");
                prop_assert_eq!(&merge2(ab, b), ab, "흡수");
                for k in 0..few.len().min(4) {
                    prop_assert_eq!(
                        merge2(ab, few[k]),
                        merge2(a, &pairs[j][k]),
                        "결합"
                    );
                }
            }
        }

        // 병합 순서와 무관하게 수렴합니다.
        let forward = merged(&states);
        let mut reversed = states.clone();
        reversed.reverse();
        prop_assert_eq!(&forward, &merged(&reversed));
        let mut rotated = states.clone();
        rotated.rotate_left(1);
        prop_assert_eq!(&forward, &merged(&rotated));

        // 어떤 수정도 사라지지 않음.
        // 판정은 합친 결과가 본 쓰기에 대해서만, 그 결과에 들어온 연산의 덮어쓰기·지우기로 합니다.
        let mut sites_by_entry: BTreeMap<EntryId, BTreeMap<Site, BTreeSet<Dot>>> = BTreeMap::new();
        for (site, dot) in &run.oracle.written {
            if !forward.clock().contains(dot) {
                continue;
            }
            let id = site.entry();
            let sites = sites_by_entry
                .entry(id)
                .or_insert_with(|| live_sites(&forward, &id));
            let live = sites.get(site).is_some_and(|dots| dots.contains(dot));
            let superseded = run
                .oracle
                .superseded
                .get(&(site.clone(), *dot))
                .is_some_and(|ops| ops.iter().any(|op| forward.clock().contains(op)));
            // 삭제 기록은 모든 참여 기기가 확인하면 정리됩니다. 정리는 기준선에 남습니다.
            let collected =
                matches!(site, Site::Tombstone(_)) && forward.gc_baseline().contains(dot);
            prop_assert_eq!(
                live,
                !superseded && !collected,
                "{:?} {:?} superseded={} collected={}",
                site,
                dot,
                superseded,
                collected
            );
        }

        // 현재 값이 있는 항목은 종류를 압니다.
        for (_, entry) in forward.entries() {
            prop_assert!(entry.kind().is_some());
        }

        // 본문 JSON으로 그대로 오갑니다.
        for s in states.iter().copied().chain(std::iter::once(&forward)) {
            let bytes = s.to_json().unwrap();
            let back = VaultBody::from_json(&bytes).unwrap();
            prop_assert_eq!(&back, s);
            prop_assert_eq!(back.to_json().unwrap(), bytes);
        }
    }
}
