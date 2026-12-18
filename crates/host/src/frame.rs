//! 틀(framing) 읽기·쓰기.
//!
//! 틀 하나는 32비트 길이와 그 길이의 UTF-8 JSON입니다. 길이의 바이트 순서와 상한은 구간마다 다르고
//! [`Framing`] 상수가 그 둘을 묶습니다.
//!
//! | 구간 | 상수 | 바이트 순서 | 상한 |
//! |---|---|---|---|
//! | 확장 → 호스트 | [`NM_INBOUND`] | 네이티브 | 4 KiB |
//! | 호스트 → 확장 | [`NM_OUTBOUND`] | 네이티브 | 64 KiB |
//! | 호스트 → 앱 요청 | [`SOCKET_REQUEST`] | big-endian | 4 KiB |
//! | 앱 → 호스트 응답 | [`SOCKET_RESPONSE`] | big-endian | 64 KiB |
//! | 질문-응답(양쪽) | [`SOCKET_AUTH`] | big-endian | 1 KiB |
//!
//! 길이가 0이거나 상한을 넘으면 [`FrameError::Length`]입니다. 받는 쪽은 응답 없이 연결을 닫습니다.

use std::io::{self, Read, Write};

use zeroize::Zeroizing;

/// 확장 → 호스트 틀의 상한(4 KiB). Chrome 자체 상한(64 MiB)보다 좁습니다.
pub const REQUEST_MAX: usize = 4 * 1024;
/// 응답 틀의 상한(64 KiB). 호스트 → 확장, 앱 → 호스트가 같습니다. Chrome 자체 상한은 1 MB입니다.
pub const RESPONSE_MAX: usize = 64 * 1024;
/// 질문-응답 메시지(M1~M3) 틀의 상한(1 KiB).
pub const AUTH_MAX: usize = 1024;

/// 길이 접두의 바이트 순서.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ByteOrder {
    /// Chrome Native Messaging: 네이티브 순서(Apple Silicon과 Intel 모두 little-endian).
    Native,
    /// 호스트 ↔ 앱 소켓.
    Big,
}

/// 한 구간의 틀 규칙: 길이 접두의 바이트 순서와 상한.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Framing {
    order: ByteOrder,
    max: usize,
}

/// 확장 → 호스트(표준 입력). 네이티브 순서, 4 KiB.
pub const NM_INBOUND: Framing = Framing {
    order: ByteOrder::Native,
    max: REQUEST_MAX,
};
/// 호스트 → 확장(표준 출력). 네이티브 순서, 64 KiB.
pub const NM_OUTBOUND: Framing = Framing {
    order: ByteOrder::Native,
    max: RESPONSE_MAX,
};
/// 호스트 → 앱 요청. big-endian, 4 KiB.
pub const SOCKET_REQUEST: Framing = Framing {
    order: ByteOrder::Big,
    max: REQUEST_MAX,
};
/// 앱 → 호스트 응답. big-endian, 64 KiB.
pub const SOCKET_RESPONSE: Framing = Framing {
    order: ByteOrder::Big,
    max: RESPONSE_MAX,
};
/// 질문-응답(M1~M3). big-endian, 1 KiB.
pub const SOCKET_AUTH: Framing = Framing {
    order: ByteOrder::Big,
    max: AUTH_MAX,
};

/// 읽은 틀의 내용(JSON 바이트). 버릴 때 0으로 덮습니다.
///
/// 검색어처럼 비밀값이 잘못 붙여 넣어졌을 수 있는 값이 들어 있으므로 쓰고 나서
/// 그대로 버리면 지워집니다.
pub type Frame = Zeroizing<Vec<u8>>;

/// 틀을 읽거나 쓰지 못함.
///
/// # Security
///
/// 길이 값과 읽은 바이트를 담지 않습니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FrameError {
    /// 길이가 0이거나 그 구간의 상한을 넘습니다. 받은 틀이면 할당 전에 멈춘 것입니다.
    #[error("frame length out of range")]
    Length,
    /// 틀 중간에 입력이 끝났습니다.
    #[error("frame truncated")]
    Truncated,
    /// 입출력 오류.
    #[error("frame i/o error: {0:?}")]
    Io(io::ErrorKind),
}

impl Framing {
    /// 이 구간의 상한(바이트).
    pub const fn max_len(self) -> usize {
        self.max
    }

    /// 틀 하나를 읽습니다. 틀 경계에서 입력이 끝나면 `Ok(None)`입니다(Chrome이 포트를 닫음).
    ///
    /// # Security
    ///
    /// 길이를 상한과 비교한 뒤에 버퍼를 잡습니다. 길이 접두를 읽다가 끝나면
    /// [`FrameError::Truncated`]입니다.
    pub fn read<R: Read>(self, reader: &mut R) -> Result<Option<Frame>, FrameError> {
        let mut header = [0u8; 4];
        let mut filled = 0;
        while filled < header.len() {
            match reader.read(&mut header[filled..]) {
                Ok(0) if filled == 0 => return Ok(None),
                Ok(0) => return Err(FrameError::Truncated),
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(FrameError::Io(e.kind())),
            }
        }
        let len = match self.order {
            ByteOrder::Native => u32::from_ne_bytes(header),
            ByteOrder::Big => u32::from_be_bytes(header),
        };
        let len = usize::try_from(len).map_err(|_| FrameError::Length)?;
        if len == 0 || len > self.max {
            return Err(FrameError::Length);
        }
        let mut payload = Zeroizing::new(vec![0u8; len]);
        reader
            .read_exact(&mut payload)
            .map_err(|e| match e.kind() {
                io::ErrorKind::UnexpectedEof => FrameError::Truncated,
                kind => FrameError::Io(kind),
            })?;
        Ok(Some(payload))
    }

    /// 틀 하나를 쓰고 비웁니다(`flush`).
    ///
    /// 내용이 비었거나 상한을 넘으면 아무것도 쓰지 않고 [`FrameError::Length`]입니다. 응답은
    /// [`crate::protocol::Response::encode`]가 상한 안으로 맞춰 만듭니다.
    pub fn write<W: Write>(self, writer: &mut W, payload: &[u8]) -> Result<(), FrameError> {
        if payload.is_empty() || payload.len() > self.max {
            return Err(FrameError::Length);
        }
        let len = u32::try_from(payload.len()).map_err(|_| FrameError::Length)?;
        let header = match self.order {
            ByteOrder::Native => len.to_ne_bytes(),
            ByteOrder::Big => len.to_be_bytes(),
        };
        let io = |e: io::Error| FrameError::Io(e.kind());
        writer.write_all(&header).map_err(io)?;
        writer.write_all(payload).map_err(io)?;
        writer.flush().map_err(io)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_endian = "little")]
    fn native_order_is_little_endian_on_supported_macs() {
        // Apple Silicon과 Intel Mac 모두 little-endian입니다. 다른 대상에서 이 테스트가 실패하면
        // Native Messaging 틀의 바이트 순서를 다시 봅니다.
        let mut out = Vec::new();
        NM_OUTBOUND.write(&mut out, b"{}").unwrap();
        assert_eq!(out, [2, 0, 0, 0, b'{', b'}']);
    }

    #[test]
    fn socket_order_is_big_endian() {
        let mut out = Vec::new();
        SOCKET_REQUEST.write(&mut out, b"{}").unwrap();
        assert_eq!(out, [0, 0, 0, 2, b'{', b'}']);
    }
}
