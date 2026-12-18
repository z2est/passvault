//! 병합 전 스냅샷 `snapshots/`.
//!
//! 이름은 `<순번 20자리 10진수>-<key_id 32자리 소문자 16진수>.passvault`입니다. 순번은 폴더 안의
//! 가장 큰 순번 + 1이고(시계를 쓰지 않음), key_id는 봉인한 키 세대입니다. 형식이 다른 이름은 이
//! 모듈이 만든 것이 아니므로 목록에 넣지 않고 지우지도 않습니다.

use std::path::Path;

use passvault_types::KeyId;

use super::fs::{list_files, remove_all};
use crate::CoreError;
use crate::limits::MAX_SNAPSHOTS;

/// 스냅샷 파일 확장자.
const EXT: &str = ".passvault";
/// 순번 자릿수(`u64` 최댓값의 10진수 자릿수).
const SEQ_DIGITS: usize = 20;

/// 스냅샷 하나. [`crate::VaultDir::snapshots`]가 순번 오름차순으로 돌려줍니다.
///
/// # Security
///
/// 파일 이름에서 읽은 값입니다. 이름의 key_id는 정리(옛 키 세대 지우기, 개수 상한)에만 쓰고, 내용을
/// 믿는 데 쓰지 않습니다. 내용은 [`crate::VaultFile::parse`]와 잠금 해제로 확인합니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SnapshotId {
    seq: u64,
    key_id: KeyId,
}

impl SnapshotId {
    /// 순번. 클수록 나중에 만든 스냅샷입니다.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// 봉인한 키 세대의 key_id(파일 이름의 값).
    pub fn key_id(&self) -> KeyId {
        self.key_id
    }

    pub(super) fn new(seq: u64, key_id: KeyId) -> Self {
        Self { seq, key_id }
    }

    /// 파일 이름.
    pub(super) fn file_name(&self) -> String {
        format!(
            "{:0width$}-{}{EXT}",
            self.seq,
            self.key_id.to_hex(),
            width = SEQ_DIGITS
        )
    }

    /// 파일 이름을 엄격하게 읽습니다. 형식이 다르면 `None`. key_id는 `KeyId::from_hex`가 소문자
    /// 16진수 32자리만 받습니다.
    fn parse(name: &str) -> Option<Self> {
        let stem = name.strip_suffix(EXT)?;
        let (seq, key_id) = stem.split_once('-')?;
        if seq.len() != SEQ_DIGITS || !seq.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some(Self {
            seq: seq.parse().ok()?,
            key_id: KeyId::from_hex(key_id).ok()?,
        })
    }
}

/// `dir`의 스냅샷 목록(순번 오름차순). 일반 파일만 셉니다. 폴더가 없으면 비어 있습니다.
pub(super) fn list(dir: &Path) -> Result<Vec<SnapshotId>, CoreError> {
    list_files(dir, SnapshotId::parse)
}

/// 다음 순번. 가장 큰 순번이 `u64` 최댓값이면 `Malformed("snapshots.seq")`입니다.
pub(super) fn next_seq(existing: &[SnapshotId]) -> Result<u64, CoreError> {
    existing
        .iter()
        .map(|s| s.seq)
        .max()
        .unwrap_or(0)
        .checked_add(1)
        .ok_or(CoreError::Malformed("snapshots.seq"))
}

/// `all`(`dir`의 [`list`] 결과) 중 `current` 키 세대가 아닌 스냅샷을 모두 지우고, `current`의
/// 스냅샷은 순번이 큰 것부터 [`MAX_SNAPSHOTS`]개만 남깁니다. 폴더 fsync는 한 번입니다.
pub(super) fn prune(dir: &Path, all: &[SnapshotId], current: KeyId) -> Result<(), CoreError> {
    let mut kept = 0;
    let mut doomed = Vec::new();
    for id in all.iter().rev() {
        if id.key_id == current && kept < MAX_SNAPSHOTS {
            kept += 1;
        } else {
            doomed.push(id.file_name());
        }
    }
    remove_all(dir, doomed).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip_and_reject_other_shapes() {
        let kid = KeyId::from_bytes([0xab; 16]);
        let id = SnapshotId::new(7, kid);
        let name = id.file_name();
        assert_eq!(
            name,
            "00000000000000000007-abababababababababababababababab.passvault"
        );
        assert_eq!(SnapshotId::parse(&name), Some(id));
        for bad in [
            "0000000000000000007-abababababababababababababababab.passvault",
            "00000000000000000007-ABABABABABABABABABABABABABABABAB.passvault",
            "00000000000000000007-ababababababababababababababab.passvault",
            "00000000000000000007-abababababababababababababababab.enc",
            "99999999999999999999-abababababababababababababababab.passvault",
            "../00000000000000000007-abababababababababababababababab.passvault",
            "+0000000000000000007-abababababababababababababababab.passvault",
        ] {
            assert_eq!(SnapshotId::parse(bad), None, "{bad}");
        }
        let max = SnapshotId::new(u64::MAX, kid);
        assert_eq!(SnapshotId::parse(&max.file_name()), Some(max));
        assert!(next_seq(&[max]).is_err());
    }
}
