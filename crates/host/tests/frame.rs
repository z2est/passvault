//! 틀 읽기·쓰기의 공개 API 테스트.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 코드"
)]

use std::io::{self, Cursor, Read};

use passvault_host::frame::{
    AUTH_MAX, FrameError, Framing, NM_INBOUND, NM_OUTBOUND, REQUEST_MAX, RESPONSE_MAX, SOCKET_AUTH,
    SOCKET_REQUEST, SOCKET_RESPONSE,
};

const ALL: [Framing; 5] = [
    NM_INBOUND,
    NM_OUTBOUND,
    SOCKET_REQUEST,
    SOCKET_RESPONSE,
    SOCKET_AUTH,
];

#[test]
fn limits_match_the_document() {
    assert_eq!(NM_INBOUND.max_len(), 4 * 1024);
    assert_eq!(NM_OUTBOUND.max_len(), 64 * 1024);
    assert_eq!(SOCKET_REQUEST.max_len(), REQUEST_MAX);
    assert_eq!(SOCKET_RESPONSE.max_len(), RESPONSE_MAX);
    assert_eq!(SOCKET_AUTH.max_len(), AUTH_MAX);
    assert_eq!(AUTH_MAX, 1024);
}

#[test]
fn frames_round_trip_up_to_the_limit() {
    for framing in ALL {
        let mut wire = Vec::new();
        let payloads = [vec![b'a'], vec![b'b'; framing.max_len()]];
        for p in &payloads {
            framing.write(&mut wire, p).unwrap();
        }
        let mut reader = Cursor::new(wire);
        for p in &payloads {
            assert_eq!(
                framing.read(&mut reader).unwrap().unwrap().as_slice(),
                p.as_slice()
            );
        }
        // 틀 경계에서 끝나면 None
        assert!(framing.read(&mut reader).unwrap().is_none());
    }
}

#[test]
fn byte_order_differs_between_native_messaging_and_socket() {
    let mut nm = Vec::new();
    NM_INBOUND.write(&mut nm, &[b'x'; 0x0102]).unwrap();
    let mut socket = Vec::new();
    SOCKET_REQUEST.write(&mut socket, &[b'x'; 0x0102]).unwrap();
    assert_eq!(&nm[..4], &0x0102u32.to_ne_bytes());
    assert_eq!(&socket[..4], &[0, 0, 1, 2]);
    // 다른 순서로 읽으면 길이가 상한을 넘어 거부됩니다(0x02010000).
    assert_eq!(
        SOCKET_REQUEST.read(&mut Cursor::new(&nm)).unwrap_err(),
        FrameError::Length
    );
}

/// 길이 머리 뒤를 읽으면 실패하는 입력. 상한을 넘는 길이를 할당 전에 거부하는지 봅니다.
struct HeaderOnly {
    header: [u8; 4],
    pos: usize,
}

impl Read for HeaderOnly {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= 4 {
            return Err(io::Error::other("payload must not be read"));
        }
        buf[0] = self.header[self.pos];
        self.pos += 1;
        Ok(1)
    }
}

#[test]
fn zero_and_oversized_lengths_are_rejected_before_reading() {
    for framing in ALL {
        let big = |len: u32| match framing {
            f if f == NM_INBOUND || f == NM_OUTBOUND => len.to_ne_bytes(),
            _ => len.to_be_bytes(),
        };
        let over = u32::try_from(framing.max_len()).unwrap() + 1;
        for len in [0, over, u32::MAX] {
            let mut reader = HeaderOnly {
                header: big(len),
                pos: 0,
            };
            assert_eq!(framing.read(&mut reader).unwrap_err(), FrameError::Length);
        }
    }
}

#[test]
fn truncated_frames_are_errors() {
    // 머리 중간
    assert_eq!(
        SOCKET_REQUEST.read(&mut Cursor::new([0u8, 0])).unwrap_err(),
        FrameError::Truncated
    );
    // 내용 중간
    assert_eq!(
        SOCKET_REQUEST
            .read(&mut Cursor::new([0u8, 0, 0, 3, b'{', b'}']))
            .unwrap_err(),
        FrameError::Truncated
    );
}

/// 한 바이트씩 주고 가끔 `Interrupted`를 내는 입력.
struct Trickle {
    data: Vec<u8>,
    pos: usize,
    interrupted: bool,
}

impl Read for Trickle {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.interrupted = !self.interrupted;
        if self.interrupted {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if self.pos == self.data.len() {
            return Ok(0);
        }
        buf[0] = self.data[self.pos];
        self.pos += 1;
        Ok(1)
    }
}

#[test]
fn short_reads_and_interrupts_are_handled() {
    let mut wire = Vec::new();
    SOCKET_AUTH.write(&mut wire, br#"{"t":"confirm"}"#).unwrap();
    let mut reader = Trickle {
        data: wire,
        pos: 0,
        interrupted: false,
    };
    assert_eq!(
        SOCKET_AUTH.read(&mut reader).unwrap().unwrap().as_slice(),
        br#"{"t":"confirm"}"#
    );
    assert!(SOCKET_AUTH.read(&mut reader).unwrap().is_none());
}

#[test]
fn io_errors_keep_only_the_kind() {
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "/secret/path",
            ))
        }
    }
    let err = SOCKET_REQUEST.read(&mut Broken).unwrap_err();
    assert_eq!(err, FrameError::Io(io::ErrorKind::PermissionDenied));
    assert!(!err.to_string().contains("secret"));
}

#[test]
fn empty_or_oversized_payloads_are_not_written() {
    for framing in ALL {
        let mut wire = Vec::new();
        assert_eq!(
            framing.write(&mut wire, b"").unwrap_err(),
            FrameError::Length
        );
        let over = vec![b'a'; framing.max_len() + 1];
        assert_eq!(
            framing.write(&mut wire, &over).unwrap_err(),
            FrameError::Length
        );
        assert!(wire.is_empty());
    }
}
