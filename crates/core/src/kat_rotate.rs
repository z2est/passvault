//! 키 교체와 `legacy_keys`, 다시 읽은 파일과 받은 헤더:
//! `rotate`의 KDF 범위, 파일로 들어온 다른 키 세대, 같은 키 세대 불변식을 받아들이는 흐름마다 거치는지.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 코드"
)]

use passvault_types::{
    AppVersion, EntryId, Epoch, FieldPath, FieldRekey, Generation, InstallId, Location, Sealed,
};

use crate::kat::{exposed, secret_string};
use crate::kat_vault::{
    NEW_PW, NO_BASELINE, PW, V1_0_0, out_of_range_costs, password, reparse, secret, test_vault,
};
use crate::kdf::hook;
use crate::limits::{Limit, MAX_PREV_KEY_IDS};
use crate::vault_file::format;
use crate::{
    CoreError, FieldContext, FieldValue, HeaderChange, KdfGate, KdfParams, KeyHeader, LegacyKey,
    LegacyKeys, RecoveryPhrase, Unlocked, VaultFile,
};

const APP: AppVersion = V1_0_0;
const GATE: KdfGate = NO_BASELINE;
const COST: crate::KdfCost = KdfParams::INSECURE_TEST_COST;

fn unlock(file: &VaultFile, pw: &str) -> Unlocked {
    file.unlock_with_password(&password(pw), APP, GATE).unwrap()
}

/// 본문에 넣을 `legacy_keys` 값(`rotation_clock`은 core가 보지 않음).
fn body_with(keys: &[LegacyKey]) -> crate::SecretBytes {
    let entries: Vec<String> = keys
        .iter()
        .map(|k| {
            let s = k.to_sealed().unwrap();
            format!(
                r#""{}":{{"epoch":{},"nonce":"{}","ct":"{}","rotation_clock":{{"c0c1c2c3c4c5c6c7c8c9cacbcccdcecf":1}}}}"#,
                k.key.key_id,
                k.key.epoch.get(),
                crate::json::b64_encode(s.nonce()),
                crate::json::b64_encode(s.ciphertext()),
            )
        })
        .collect();
    secret(
        format!(
            r#"{{"min_app_version":"1.0.0","legacy_keys":{{{}}}}}"#,
            entries.join(",")
        )
        .as_bytes(),
    )
}

fn words(rk: &RecoveryPhrase) -> RecoveryPhrase {
    rk.words()
        .expose(|w| RecoveryPhrase::parse(secret_string(w)))
        .unwrap()
}

// ---- 키 교체 ----------------------------------------------------------------------------------------

#[test]
fn rotate_replaces_key_generation() {
    let (mut u, rk1) = test_vault();
    let old = u.header.clone();
    let old_file = reparse(&u);

    // 교체 전 키로 봉인한 비밀 칸.
    let entry = EntryId::from_bytes([0xb0; 16]);
    let path = FieldPath::new(vec!["password".into()]).unwrap();
    let install = InstallId::from_bytes([0xc0; 16]);
    let ctx = FieldContext {
        entry_id: &entry,
        path: &path,
        dot_install: &install,
        dot_counter: 9,
    };
    let value = FieldValue::Secret(secret_string("test-secret-0003"));
    let (sealed, hash) = u.keys.seal_field(&ctx, &value).unwrap();

    let (mut rekeyer, rk2) = u.rotate(&password(NEW_PW), COST).unwrap();
    let h = &u.header;
    assert_eq!(h.epoch, Epoch::new(2).unwrap());
    assert_eq!(h.generation, Generation::new(2).unwrap());
    assert_ne!(h.key_id, old.key_id);
    assert_eq!(h.prev_key_ids, vec![old.key_id]);
    assert_ne!(h.recovery_salt, old.recovery_salt);
    assert_ne!(h.kdf.salt(), old.kdf.salt());
    assert_eq!(u.keys.key_ref(), h.key_ref());
    assert_eq!(rekeyer.from_key(), old.key_ref());
    assert_eq!(rekeyer.to_key(), h.key_ref());
    assert_eq!(KeyHeader::change_for_loser(&old, h), HeaderChange::Rotated);

    // 비밀 칸을 새 키 세대로 옮기면 새 키로 열립니다.
    let loc = Location::Field {
        entry,
        path: path.clone(),
    };
    let (resealed, new_hash) = rekeyer.reseal(&loc, (install, 9), &hash, &sealed).unwrap();
    match u.keys.open_field(&ctx, &new_hash, &resealed).unwrap() {
        FieldValue::Secret(s) => assert!(s.expose(|t| t == "test-secret-0003")),
        FieldValue::File { .. } => panic!("secret expected"),
    }

    // 물러난 키를 legacy_keys에 넣고 저장하면 새 비밀번호·새 복구 키로 열리고 옛 키를 엽니다.
    let retired = rekeyer.retired_key().unwrap();
    assert_eq!(retired.key, old.key_ref());
    let body = body_with(&[retired]);
    let file = VaultFile::insecure_parse_for_tests(&u.seal_file(&body).unwrap()).unwrap();
    let opened = unlock(&file, NEW_PW);
    let legacy = opened.legacy_keys().unwrap();
    let old_keys = legacy.open(&opened.keys, old.key_ref()).unwrap();
    old_keys.verify_header(&old).unwrap();
    file.unlock_with_recovery(&words(&rk2), APP, GATE).unwrap();

    // 옛 비밀번호와 옛 복구 키는 새 키 세대를 열지 못합니다. 옛 파일은 옛 키 세대를 계속 엽니다.
    assert_eq!(
        file.unlock_with_password(&password(PW), APP, GATE).err(),
        Some(CoreError::UnlockFailed)
    );
    assert_eq!(
        file.unlock_with_recovery(&rk1, APP, GATE).err(),
        Some(CoreError::UnlockFailed)
    );
    unlock(&old_file, PW);
}

#[test]
fn rotate_keeps_sixteen_prev_key_ids() {
    let (mut u, _) = test_vault();
    let mut lineage = vec![u.header.key_id];
    for epoch in 2..=MAX_PREV_KEY_IDS as u64 + 3 {
        u.rotate(&password(PW), COST).unwrap();
        let h = &u.header;
        assert_eq!(h.epoch.get(), epoch);
        let expected: Vec<_> = lineage
            .iter()
            .rev()
            .take(MAX_PREV_KEY_IDS)
            .copied()
            .collect();
        assert_eq!(h.prev_key_ids, expected);
        lineage.push(h.key_id);
    }
    unlock(&reparse(&u), PW);
}

#[test]
fn legacy_keys_move_to_the_new_generation() {
    let (mut u, _) = test_vault();
    let k1 = u.header.key_ref();
    let (r12, _) = u.rotate(&password(PW), COST).unwrap();
    let l1 = r12.retired_key().unwrap();
    let k2 = u.header.key_ref();
    let (r23, _) = u.rotate(&password(PW), COST).unwrap();

    // 2번 키 세대가 보관하던 1번 키를 3번 키 세대로 옮기고 2번 키를 더합니다.
    let l1_moved = r23.reseal_legacy(&l1).unwrap();
    let l2 = r23.retired_key().unwrap();
    assert_eq!(l1_moved.key, k1);
    assert_ne!(l1_moved.sealed, l1.sealed);
    let legacy = LegacyKeys::new(vec![l1_moved, l2]).unwrap();
    assert_eq!(legacy.open(&u.keys, k1).unwrap().key_ref(), k1);
    assert_eq!(legacy.open(&u.keys, k2).unwrap().key_ref(), k2);
    // 옮기지 않은 값은 3번 키로 열리지 않고, 다른 키 세대의 값은 다시 봉인하지 못합니다.
    assert_eq!(
        LegacyKeys::new(vec![l1]).unwrap().open(&u.keys, k1).err(),
        Some(CoreError::SealAuth)
    );
    assert_eq!(
        r23.reseal_legacy(&l1_moved).err(),
        Some(CoreError::SealAuth)
    );

    // crdt의 legacy_keys 값(Sealed)과 오갑니다.
    let s = l2.to_sealed().unwrap();
    assert_eq!(LegacyKey::from_sealed(k2, &s).unwrap(), l2);
    let longer = Sealed::from_parts(*s.nonce(), vec![0; 49]).unwrap();
    assert_eq!(
        LegacyKey::from_sealed(k2, &longer).err(),
        Some(CoreError::Malformed("wrap.ct"))
    );
}

#[test]
fn n5_rotate_rejects_before_argon2_and_keeps_state() {
    let (mut u, _) = test_vault();
    let before = u.header.clone();
    for cost in out_of_range_costs() {
        let calls = hook::argon2_calls();
        assert_eq!(
            u.rotate(&password(PW), cost).err(),
            Some(CoreError::KdfOutOfRange),
            "{cost:?}"
        );
        assert_eq!(hook::argon2_calls(), calls);
        assert_eq!(u.header, before);
        assert_eq!(u.keys.key_ref(), before.key_ref());
    }
    // legacy_keys가 이미 4개면 넣을 자리가 없어 교체하지 않습니다.
    let mut full = Vec::new();
    for _ in 0..4 {
        let (mut other, _) = test_vault();
        full.push(
            other
                .rotate(&password(PW), COST)
                .unwrap()
                .0
                .retired_key()
                .unwrap(),
        );
    }
    u.body = body_with(&full);
    let calls = hook::argon2_calls();
    assert_eq!(
        u.rotate(&password(PW), COST).err(),
        Some(CoreError::LimitExceeded(Limit::LegacyKeys))
    );
    assert_eq!(hook::argon2_calls(), calls);
    assert_eq!(u.header, before);
}

/// `Unlocked`의 필드는 공개라 앱이 맞지 않는 헤더를 넣을 수 있습니다. 비밀번호 변경과 키 교체는 그
/// 헤더의 복구 wrap·`prev_key_ids`를 지금 키로 새로 서명하므로, `seal_file`처럼 먼저 헤더를 키로
/// 검증합니다. 실패하면 Argon2를 돌리지 않고 상태를 바꾸지 않습니다.
#[test]
fn change_password_and_rotate_verify_the_header_first() {
    let (other, _) = test_vault();
    let (mut u, _) = test_vault();
    let mut tampered = u.header.clone();
    tampered.recovery_salt[0] ^= 1;
    for (header, err) in [
        (other.header.clone(), CoreError::UnknownKey),
        (tampered, CoreError::HeaderAuth),
    ] {
        u.header = header.clone();
        let key_ref = u.keys.key_ref();
        let calls = hook::argon2_calls();
        assert_eq!(u.change_password(&password(NEW_PW), COST).err(), Some(err));
        assert_eq!(u.rotate(&password(NEW_PW), COST).err(), Some(err));
        assert_eq!(hook::argon2_calls(), calls);
        assert_eq!(u.header, header);
        assert_eq!(u.keys.key_ref(), key_ref);
    }
}

// ---- 파일로 들어온 다른 키 세대 ---------------------------------------------------------------------

#[test]
fn n14_old_generation_from_file() {
    let (u, _) = test_vault();
    let epoch1_bytes = u
        .seal_file(&secret(
            br#"{"min_app_version":"1.0.0","clock":{"c0c1c2c3c4c5c6c7c8c9cacbcccdcecf":99}}"#,
        ))
        .unwrap();
    let epoch1 = VaultFile::insecure_parse_for_tests(&epoch1_bytes).unwrap();
    let mut device_a = unlock(&epoch1, PW);
    let device_b = unlock(&epoch1, PW);
    device_a.rotate(&password(PW), COST).unwrap();

    // (1, KID1) 키로 만든 본문을 (2, KID2) 기기에 파일로 넣음: 자동 병합하지 않습니다.
    assert_eq!(
        device_a.reopen(&epoch1, APP).err(),
        Some(CoreError::OldKeyFromFile)
    );
    // 원래 파일은 그대로입니다(이 API는 파일을 빌리기만 합니다).
    assert_eq!(
        VaultFile::insecure_parse_for_tests(&epoch1_bytes).unwrap(),
        epoch1
    );
    // 반대로 교체 소식을 모르는 기기에 새 키 세대 파일이 들어오면 새 키를 받는 절차가
    // 먼저입니다.
    let epoch2 = reparse(&device_a);
    assert_eq!(
        device_b.reopen(&epoch2, APP).err(),
        Some(CoreError::UnknownKey)
    );
    // 다른 볼트.
    let (other, _) = test_vault();
    assert_eq!(
        device_b.reopen(&reparse(&other), APP).err(),
        Some(CoreError::VaultMismatch)
    );
}

// ---- 같은 키 세대의 파일과 헤더 ----------------------------------------------------------------------

#[test]
fn reopen_and_accept_same_generation_changes() {
    let (u, _) = test_vault();
    let base = reparse(&u);
    let mut device_a = unlock(&base, PW);
    let mut device_b = unlock(&base, PW);
    device_a.change_password(&password(NEW_PW), COST).unwrap();
    let body = secret(br#"{"min_app_version":"1.0.0","clock":{}}"#);
    let changed = VaultFile::insecure_parse_for_tests(&device_a.seal_file(&body).unwrap()).unwrap();

    assert_eq!(
        crate::protected::fail_new_slots(|| device_b.reopen(&changed, APP)).err(),
        Some(CoreError::OutOfMemory)
    );
    let theirs = device_b.reopen(&changed, APP).unwrap();
    assert_eq!(theirs.header, changed.header);
    assert_eq!(exposed(&theirs.body), exposed(&body));
    assert_eq!(theirs.keys.key_ref(), device_b.keys.key_ref());

    assert_eq!(
        device_b.accept_header(&theirs.header),
        Ok(HeaderChange::PasswordReplaced)
    );
    assert_eq!(device_b.header, changed.header);
    // 이미 받은 헤더, 진 헤더는 바꾸지 않습니다.
    assert_eq!(
        device_b.accept_header(&changed.header),
        Ok(HeaderChange::None)
    );
    assert_eq!(device_b.accept_header(&base.header), Ok(HeaderChange::None));
    assert_eq!(device_b.header, changed.header);
    // 고른 헤더로 저장하면 새 비밀번호로 열립니다.
    unlock(&reparse(&device_b), NEW_PW);
}

/// MAC은 맞지만 같은 키 세대에서 복구 salt와 복구 wrap을 바꾼 헤더.
fn recovery_swapped(u: &Unlocked) -> KeyHeader {
    let h = &u.header;
    let rk = RecoveryPhrase::from_entropy_for_tests([3; 32]);
    let salt = [0x55; 32];
    KeyHeader::new_signed(
        &u.keys,
        h.generation.next().unwrap(),
        h.prev_key_ids.clone(),
        h.kdf.clone(),
        salt,
        h.wrapped_by_password,
        u.keys.wrap_recovery(&rk, &salt).unwrap(),
    )
    .unwrap()
}

#[test]
fn accepted_headers_check_the_same_generation_invariant() {
    let (mut u, _) = test_vault();
    let swapped = recovery_swapped(&u);
    u.keys.verify_header(&swapped).unwrap();

    // 동기화로 받은 헤더.
    let before = u.header.clone();
    assert_eq!(u.accept_header(&swapped), Err(CoreError::HeaderInvariant));
    assert_eq!(u.header, before);

    // MAC이 틀린 헤더, 다른 키 세대의 헤더.
    let mut forged = u.header.clone();
    forged.generation = forged.generation.next().unwrap();
    assert_eq!(u.accept_header(&forged), Err(CoreError::HeaderAuth));
    let (other, _) = test_vault();
    assert_eq!(u.accept_header(&other.header), Err(CoreError::UnknownKey));
}

#[test]
fn reopened_files_check_the_same_generation_invariant() {
    let (u, _) = test_vault();
    let swapped = recovery_swapped(&u);
    // 다시 읽은 파일. 본문은 그 헤더와 짝이 맞게 봉인합니다.
    let digest = swapped.digest(u.keys.vault_id());
    let (nonce, ct) = u.keys.seal_body(1, &digest, &u.body).unwrap();
    let bytes = format::write(u.keys.vault_id(), &swapped, &nonce, &ct).unwrap();
    let file = VaultFile::insecure_parse_for_tests(&bytes).unwrap();
    assert_eq!(u.reopen(&file, APP).err(), Some(CoreError::HeaderInvariant));
}
