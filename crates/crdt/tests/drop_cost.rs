//! 본문을 버리는(잠금) 시간: 항목 2만 개. 공개 문자열을 덮는 `Drop`의 비용을 봅니다.
//!
//! 시간은 기계마다 달라 기본 테스트에서 빼고, 잴 때만 돌립니다.
//!
//! ```text
//! cargo test -p passvault-crdt --release --test drop_cost -- --ignored --nocapture
//! ```

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    reason = "테스트 코드, 잰 시간을 출력함"
)]

mod common;

use std::time::{Duration, Instant};

use common::{FakeHasher, NOW, empty_body, install, set_secret, set_text};
use passvault_crdt::{EntryKind, VaultBody, paths};
use passvault_types::EntryId;
use passvault_types::limits::MAX_ENTRIES;

/// 항목마다 공개 칸 셋(제목, 아이디, URL), 태그 둘, 비밀번호가 있는 본문.
fn full_body() -> VaultBody {
    let me = install(1);
    let mut body = empty_body();
    for n in 0..MAX_ENTRIES {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&(n as u64).to_be_bytes());
        let e = EntryId::from_bytes(id);
        body.create_entry(e, EntryKind::Login, me, NOW, &FakeHasher)
            .unwrap();
        set_text(
            &mut body,
            me,
            e,
            &paths::title(),
            &format!("Example Service {n}"),
        );
        set_text(&mut body, me, e, &paths::username(), "dev@example.com");
        let url = format!("https://service-{n}.example.com/login");
        set_text(&mut body, me, e, &paths::url(), &url);
        body.add_tag(e, "work", me, NOW, &FakeHasher).unwrap();
        body.add_tag(e, &format!("team-{}", n % 50), me, NOW, &FakeHasher)
            .unwrap();
        set_secret(
            &mut body,
            me,
            e,
            &paths::password(),
            "correct horse battery",
        );
    }
    body
}

fn timed<T>(f: impl FnOnce() -> T) -> (T, Duration) {
    let start = Instant::now();
    let out = f();
    (out, start.elapsed())
}

#[test]
#[ignore = "시간을 잴 때만 돌립니다(--release --ignored --nocapture)"]
fn drop_full_body() {
    let json = full_body().to_json().unwrap();
    println!("본문 JSON {} 바이트, 항목 {MAX_ENTRIES}개", json.len());
    for round in 1..=5 {
        let (body, parse) = timed(|| VaultBody::from_json(&json).unwrap());
        let ((), dropped) = timed(|| drop(body));
        println!("{round}회: 해석 {parse:?}, 버리기 {dropped:?}");
    }
}
