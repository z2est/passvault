//! 공개 API: 키 헤더 순서와 진 쪽 분류(V19), 공개 해시 값의 모양, 구조 검사(`prev_key_ids`의
//! 구조 부분), 블롭 파일·옛 키 보관의 입력 검사.
//!
//! 키가 필요한 알려진 답 테스트(V0 XChaCha, V7, V8, V10~V14, V17)와 봉인 음성 테스트는 wrap과
//! 잠금 해제 부품이 크레이트 안에만 공개되어 있어 `src/kat_seal.rs`에 있습니다.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 코드"
)]

use std::cmp::Ordering;

use passvault_core::limits::{KDF_ALG, MAX_BLOB_FILE};
use passvault_core::{
    BlobFile, CoreError, Epoch, Generation, HeaderChange, KdfParams, KeyHeader, KeyId, LegacyKeys,
    PublicValue, VaultId, Wrapped,
};

const fn run(start: u8) -> [u8; 16] {
    let mut a = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        a[i] = start + i as u8;
        i += 1;
    }
    a
}

const VID: VaultId = VaultId::from_bytes(run(0xa0));
const KID1: KeyId = KeyId::from_bytes(run(0x90));
const KID2: KeyId = KeyId::from_bytes(run(0x80));
const KID2B: KeyId = KeyId::from_bytes(run(0x70));
const KID3: KeyId = KeyId::from_bytes(run(0x50));

/// 키 없이 비교만 하는 헤더. `pw`는 비밀번호 wrap, `mac`은 MAC의 첫 바이트입니다.
fn header(
    epoch: u64,
    generation: u64,
    key_id: KeyId,
    prev: &[KeyId],
    pw: u8,
    mac: u8,
) -> KeyHeader {
    let mut m = [0u8; 32];
    m[0] = mac;
    KeyHeader {
        generation: Generation::new(generation).unwrap(),
        epoch: Epoch::new(epoch).unwrap(),
        key_id,
        prev_key_ids: prev.to_vec(),
        kdf: KdfParams::from_file_values(KDF_ALG, 65536, 1, 1, &[0x40; 32]).unwrap(),
        recovery_salt: [0x60; 32],
        wrapped_by_password: Wrapped {
            nonce: [0x11; 24],
            ct: [pw; 48],
        },
        wrapped_by_recovery: Wrapped {
            nonce: [0x12; 24],
            ct: [0x22; 48],
        },
        mac: m,
    }
}

/// 같은 (epoch, generation)에서 다이제스트가 작은 것(d0)과 큰 것(d1).
fn d0_d1(epoch: u64, generation: u64) -> (KeyHeader, KeyHeader) {
    let a = header(epoch, generation, KID1, &prev_for(epoch), 1, 0);
    let b = header(epoch, generation, KID1, &prev_for(epoch), 1, 1);
    if a.digest(&VID) < b.digest(&VID) {
        (a, b)
    } else {
        (b, a)
    }
}

/// 구조 검사를 통과하는 계보(길이 min(epoch − 1, 16)).
fn prev_for(epoch: u64) -> Vec<KeyId> {
    (1..epoch.min(17))
        .map(|i| KeyId::from_bytes([i as u8; 16]))
        .collect()
}

// ---- V19: 헤더 순서 ---------------------------------------------------------------------

#[test]
fn v19_header_order() {
    let (_, h_1_5_d1) = d0_d1(1, 5);
    let (h_1_6_d0, _) = d0_d1(1, 6);
    let (h_2_1_d0, _) = d0_d1(2, 1);
    for h in [&h_1_5_d1, &h_1_6_d0, &h_2_1_d0] {
        h.check_structure().unwrap();
    }
    // (1, 5, d1) < (1, 6, d0) < (2, 1, d0): generation이 다이제스트보다, epoch가 generation보다 먼저.
    assert_eq!(KeyHeader::order(&h_1_5_d1, &h_1_6_d0, &VID), Ordering::Less);
    assert_eq!(KeyHeader::order(&h_1_6_d0, &h_2_1_d0, &VID), Ordering::Less);
    assert_eq!(
        KeyHeader::order(&h_2_1_d0, &h_1_5_d1, &VID),
        Ordering::Greater
    );
    assert!(std::ptr::eq(
        KeyHeader::winner(&h_1_5_d1, &h_1_6_d0, &VID),
        &h_1_6_d0
    ));
    assert!(std::ptr::eq(
        KeyHeader::winner(&h_2_1_d0, &h_1_6_d0, &VID),
        &h_2_1_d0
    ));

    // 같은 epoch·generation이면 다이제스트가 큰 쪽이 이기고, 넘기는 순서와 무관합니다.
    let (d0, d1) = d0_d1(3, 7);
    assert!(d0.digest(&VID) < d1.digest(&VID));
    assert!(std::ptr::eq(KeyHeader::winner(&d0, &d1, &VID), &d1));
    assert!(std::ptr::eq(KeyHeader::winner(&d1, &d0, &VID), &d1));

    // 같은 헤더 둘이면 같습니다.
    let copy = d1.clone();
    assert_eq!(KeyHeader::order(&d1, &copy, &VID), Ordering::Equal);
    assert_eq!(d1.digest(&VID), copy.digest(&VID));
    assert!(std::ptr::eq(KeyHeader::winner(&d1, &copy, &VID), &d1));

    // 다이제스트는 볼트 ID에 묶입니다.
    assert_ne!(d1.digest(&VID), d1.digest(&VaultId::from_bytes([0; 16])));
}

// ---- V19: change_for_loser -------------------------------------------

#[test]
fn v19_change_for_loser() {
    let l = header(1, 3, KID1, &[], 1, 0);

    // (1) 같은 키 세대, 같은 비밀번호 wrap
    let w = header(1, 4, KID1, &[], 1, 9);
    assert_eq!(KeyHeader::change_for_loser(&l, &w), HeaderChange::None);
    // (2) 같은 키 세대, 다른 비밀번호 wrap
    let w = header(1, 4, KID1, &[], 2, 9);
    assert_eq!(
        KeyHeader::change_for_loser(&l, &w),
        HeaderChange::PasswordReplaced
    );
    // (3) L = (1, KID1), W = (2, KID2, prev [KID1])
    let w = header(2, 4, KID2, &[KID1], 1, 0);
    assert_eq!(KeyHeader::change_for_loser(&l, &w), HeaderChange::Rotated);
    // (4) L epoch 1, W epoch 18에 prev 16개(KID1 없음)
    let w = header(18, 20, KID3, &prev_for(18), 1, 0);
    w.check_structure().unwrap();
    assert!(!w.prev_key_ids.contains(&KID1));
    assert_eq!(
        KeyHeader::change_for_loser(&l, &w),
        HeaderChange::RotationUnknown
    );
    // 경계: L epoch 2면 2 < 18 − 16이 아니므로 판단할 수 있고 계보에 없어 5번입니다.
    let l2 = header(2, 1, KID2B, &[KID1], 1, 0);
    assert_eq!(
        KeyHeader::change_for_loser(&l2, &w),
        HeaderChange::RotationReplaced
    );
    // (5a) 같은 epoch 동시 교체
    let l = header(2, 2, KID2B, &[KID1], 1, 0);
    let w = header(2, 2, KID2, &[KID1], 1, 0);
    assert_eq!(
        KeyHeader::change_for_loser(&l, &w),
        HeaderChange::RotationReplaced
    );
    // (5b) 엇갈린 교체: W의 epoch가 크지만 KID2B가 계보에 없음
    let w = header(3, 3, KID3, &[KID2, KID1], 1, 0);
    assert_eq!(
        KeyHeader::change_for_loser(&l, &w),
        HeaderChange::RotationReplaced
    );
    // (5c) 대조: KID2B에서 이어진 교체
    let w = header(3, 3, KID3, &[KID2B, KID1], 1, 0);
    assert_eq!(KeyHeader::change_for_loser(&l, &w), HeaderChange::Rotated);
}

// ---- 공개 해시 핸들은 비밀 값 종류를 만들 수 없음 ---------------------------------------------

/// `PublicValue`의 변형이 정확히 이 넷임을 컴파일 단계에서 확인합니다. `secret`·`file` 변형이
/// 생기면 이 `match`가 모든 경우를 덮지 못해 컴파일되지 않습니다.
#[test]
fn n19_public_value_has_no_secret_kinds() {
    fn kind(v: &PublicValue<'_>) -> &'static str {
        match v {
            PublicValue::Text(_) => "text",
            PublicValue::Kind(_) => "kind",
            PublicValue::Tag(_) => "tag",
            PublicValue::Tombstone => "tombstone",
        }
    }
    assert_eq!(kind(&PublicValue::Tombstone), "tombstone");
}

// ---- `prev_key_ids`의 구조 부분, 블롭·옛 키 입력 검사 ---------------------------------------------------------

#[test]
fn header_structure() {
    let malformed = Some(CoreError::Malformed("key_header.prev_key_ids"));
    header(1, 1, KID1, &[], 1, 0).check_structure().unwrap();
    header(2, 1, KID2, &[KID1], 1, 0).check_structure().unwrap();
    assert_eq!(
        header(1, 1, KID1, &[KID2], 1, 0).check_structure().err(),
        malformed
    );
    assert_eq!(
        header(2, 1, KID2, &[], 1, 0).check_structure().err(),
        malformed
    );
    assert_eq!(
        header(3, 1, KID2, &[KID1, KID1], 1, 0)
            .check_structure()
            .err(),
        malformed
    );
    assert_eq!(
        header(2, 1, KID2, &[KID2], 1, 0).check_structure().err(),
        malformed
    );
    // epoch가 아무리 커도 16개입니다.
    let mut h = header(100, 1, KID3, &prev_for(100), 1, 0);
    assert_eq!(h.prev_key_ids.len(), 16);
    h.check_structure().unwrap();
    h.prev_key_ids.push(KID2B);
    assert_eq!(h.check_structure().err(), malformed);
}

#[test]
fn blob_file_parse_rejects() {
    assert_eq!(
        BlobFile::parse(vec![0; MAX_BLOB_FILE + 1]).err(),
        Some(CoreError::TooLarge {
            limit: MAX_BLOB_FILE as u64
        })
    );
    let mut bytes = b"PVBLOB\x00\x01".to_vec();
    bytes.extend(1u64.to_be_bytes());
    bytes.extend(KID1.as_bytes());
    bytes.extend([0u8; 24 + 16]);
    let file = BlobFile::parse(bytes.clone()).unwrap();
    assert_eq!(file.key_ref().key_id, KID1);
    assert_eq!(file.as_bytes(), &bytes[..]);
    assert_eq!(
        BlobFile::parse(bytes[..71].to_vec()).err(),
        Some(CoreError::Malformed("blob.length"))
    );
    bytes[6] = 1;
    assert_eq!(
        BlobFile::parse(bytes).err(),
        Some(CoreError::Malformed("blob.magic"))
    );
}

#[test]
fn legacy_keys_empty() {
    let none = LegacyKeys::new(Vec::new()).unwrap();
    assert!(none.as_slice().is_empty());
    assert_eq!(none, LegacyKeys::default());
}
