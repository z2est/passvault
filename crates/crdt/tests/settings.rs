//! 설치마다 보안 설정 기록 쓰기(`record_settings`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 코드"
)]

mod common;

use common::{empty_body, install, record, round_trip};
use passvault_crdt::{CrdtError, Limit};
use passvault_types::InstallId;
use passvault_types::limits::{MAX_SAFE_INTEGER, MAX_VECTOR_ENTRIES};

#[test]
fn record_is_written_raised_and_kept_in_json() {
    let me = install(1);
    let mut body = empty_body();
    body.record_settings(me, record(1, 7)).unwrap();
    assert_eq!(body.device_settings()[&me], record(1, 7));
    // 같은 기록은 그대로입니다(저장을 다시 시도해도 됨).
    let before = body.clone();
    body.record_settings(me, record(1, 7)).unwrap();
    assert_eq!(body, before);
    // 카운터를 올린 기록(설정 바꾸기, 거부 뒤 회복).
    body.record_settings(me, record(3, 2)).unwrap();
    assert_eq!(body.device_settings()[&me], record(3, 2));
    // 시계를 올리지 않습니다(min_app_version처럼 설치마다 큰 쪽으로 합침).
    assert!(body.clock().is_empty());
    round_trip(&body);
}

#[test]
fn older_or_conflicting_record_is_refused() {
    let me = install(1);
    let mut body = empty_body();
    body.record_settings(me, record(3, 2)).unwrap();
    let before = body.clone();
    for stale in [record(2, 9), record(3, 1), record(3, 3)] {
        assert_eq!(
            body.record_settings(me, stale),
            Err(CrdtError::SettingsStale)
        );
        assert_eq!(body, before);
    }
    for out_of_range in [record(0, 1), record(MAX_SAFE_INTEGER + 1, 1)] {
        assert_eq!(
            body.record_settings(me, out_of_range),
            Err(CrdtError::LimitExceeded(Limit::Counter))
        );
        assert_eq!(body, before);
    }
    body.record_settings(me, record(MAX_SAFE_INTEGER, 0))
        .unwrap();
}

#[test]
fn installs_are_capped_at_the_vector_limit() {
    let mut body = empty_body();
    let id = |n: usize| {
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&(n as u64).to_be_bytes());
        InstallId::from_bytes(b)
    };
    for n in 0..MAX_VECTOR_ENTRIES {
        body.record_settings(id(n), record(1, 1)).unwrap();
    }
    let before = body.clone();
    assert_eq!(
        body.record_settings(id(MAX_VECTOR_ENTRIES), record(1, 1)),
        Err(CrdtError::LimitExceeded(Limit::VectorEntries))
    );
    assert_eq!(body, before);
    // 이미 있는 설치의 기록은 올릴 수 있습니다.
    body.record_settings(id(0), record(2, 1)).unwrap();
    round_trip(&body);
}

#[test]
fn written_records_merge_by_install_in_any_order() {
    let (a, b) = (install(1), install(2));
    let mut ours = empty_body();
    ours.record_settings(a, record(2, 1)).unwrap();
    ours.record_settings(b, record(1, 5)).unwrap();
    let mut theirs = empty_body();
    theirs.record_settings(a, record(1, 9)).unwrap();
    theirs.record_settings(b, record(4, 0)).unwrap();

    let mut ab = ours.clone();
    ab.merge(&theirs).unwrap();
    let mut ba = theirs.clone();
    ba.merge(&ours).unwrap();
    assert_eq!(ab, ba);
    assert_eq!(ab.device_settings()[&a], record(2, 1));
    assert_eq!(ab.device_settings()[&b], record(4, 0));
    // 병합으로 받은 높은 기록 밑으로는 쓰지 않습니다(SettingsStale).
    assert_eq!(
        ab.record_settings(b, record(3, 0)),
        Err(CrdtError::SettingsStale)
    );
}
