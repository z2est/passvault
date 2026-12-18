//! 버릴 때 공개 문자열을 0으로 덮기.
//!
//! 이 크레이트와 `crdt`는 `zeroize`에 의존하지 않고 `unsafe`를 쓰지 않습니다. 그래서 안전한 코드로
//! 버퍼를 용량 끝까지 0으로 채우고, 그 버퍼를 [`std::hint::black_box`]에 넘겨 컴파일러가 "곧 해제할
//! 버퍼에 쓰는 일"로 보고 쓰기를 지우지 못하게 합니다.
//!
//! # Security
//!
//! - `black_box`는 표준 문서가 "최선의 노력"이라고 하는 장치이고 `zeroize`의 volatile 쓰기와 같은
//!   보장은 아닙니다. 지금 컴파일러(LLVM)에서는 넘긴 메모리를 읽을 수 있다고 보므로 쓰기가 남습니다.
//! - 덮는 것은 지금 버퍼뿐입니다. 문자열이 자라며 버린 옛 버퍼, 다른 곳에 만든 사본은 덮지 못합니다.

use std::hint::black_box;

/// 버퍼를 용량 끝까지 0으로 채웁니다. 길이는 용량과 같아지고, 버퍼를 옮기거나 다시 할당하지 않습니다.
///
/// 길이 뒤의 남는 용량(앞서 줄인 내용이 남아 있을 수 있음)까지 덮습니다.
pub fn wipe_bytes(bytes: &mut Vec<u8>) {
    #[cfg(test)]
    probe::add(bytes.len());
    bytes.clear();
    // 길이가 0이고 용량까지만 늘리므로 다시 할당하지 않습니다.
    bytes.resize(bytes.capacity(), 0);
    black_box(bytes.as_slice());
}

/// 문자열을 비우고, 그 버퍼를 용량 끝까지 0으로 덮은 뒤 해제합니다. 호출한 뒤 `s`는 빈 문자열입니다.
pub fn wipe_string(s: &mut String) {
    wipe_bytes(&mut std::mem::take(s).into_bytes());
}

/// 이 크레이트 테스트가 덮은 바이트 수(덮기 전 길이)를 셉니다. 스레드마다 따로 셉니다.
#[cfg(test)]
pub(crate) mod probe {
    use std::cell::Cell;

    thread_local!(static WIPED: Cell<usize> = const { Cell::new(0) });

    pub(crate) fn add(n: usize) {
        WIPED.with(|c| c.set(c.get() + n));
    }

    /// `f`가 도는 동안 덮은 바이트 수.
    pub(crate) fn during(f: impl FnOnce()) -> usize {
        let before = WIPED.with(Cell::get);
        f();
        WIPED.with(Cell::get) - before
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wipe_bytes_zeroes_whole_buffer_in_place() {
        let mut v = b"Example Title".to_vec();
        v.reserve(64);
        v.extend_from_slice(b" and more");
        v.truncate(4); // 남는 용량에 옛 내용이 그대로 있습니다.
        let (ptr, cap) = (v.as_ptr(), v.capacity());
        wipe_bytes(&mut v);
        assert_eq!(v.as_ptr(), ptr, "같은 버퍼여야 합니다");
        assert_eq!((v.len(), v.capacity()), (cap, cap));
        assert!(v.iter().all(|&b| b == 0));
    }

    #[test]
    fn wipe_string_empties_and_counts() {
        let mut s = String::from("dev@example.com");
        assert_eq!(probe::during(|| wipe_string(&mut s)), 15);
        assert!(s.is_empty());
        let mut empty = String::new();
        assert_eq!(probe::during(|| wipe_string(&mut empty)), 0);
    }
}
