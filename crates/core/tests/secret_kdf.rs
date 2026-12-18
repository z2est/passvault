//! 공개 API: 비밀 타입, 마스터 비밀번호, KDF 설정, 복구 키.
//!
//! 바이트 단위 알려진 답 테스트(V0, V2~V6)는 KEK·파생 키 함수가 크레이트 안에만 공개되어
//! 있어 `src/kat.rs`에 있습니다.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 코드"
)]

use passvault_core::limits::{
    KDF_ALG, KDF_M_KIB_MAX, KDF_M_KIB_MIN, KDF_P_MAX, KDF_P_MIN, KDF_T_MAX, KDF_T_MIN, Limit,
    MAX_MASTER_PASSWORD_INPUT, SALT_LEN, shared,
};
use passvault_core::{
    CoreError, KdfCost, KdfParams, MasterPassword, RecoveryPhrase, SecretBytes, SecretString,
    TypesError, VaultId,
};
use proptest::prelude::*;

fn secret_string(s: &str) -> SecretString {
    SecretString::copy_from(&mut s.to_owned())
}

#[test]
fn secret_bytes_copy_from_clears_source() {
    let mut src = vec![1u8, 2, 3];
    let s = SecretBytes::copy_from(&mut src);
    assert!(src.is_empty(), "원본은 지우고 비웁니다");
    assert_eq!(s.len(), 3);
    s.expose(|b| assert_eq!(b, [1, 2, 3]));
}

#[test]
fn secret_bytes_fixed_size_buffer() {
    let mut s = SecretBytes::zeroed(4);
    assert!(!s.is_empty());
    s.expose_mut(|b| b.copy_from_slice(&[9, 8, 7, 6]));
    s.expose(|b| assert_eq!(b, [9, 8, 7, 6]));
    assert!(SecretBytes::zeroed(0).is_empty());

    let a = SecretBytes::random(32).unwrap();
    let b = SecretBytes::random(32).unwrap();
    assert_eq!(a.len(), 32);
    assert!(a.expose(|x| b.expose(|y| x != y)));
}

#[test]
fn secret_string_copy_from_clears_source() {
    let mut src = String::from("test-secret-0001");
    let s = SecretString::copy_from(&mut src);
    assert!(src.is_empty());
    assert_eq!(s.len(), 16);
    s.expose(|v| assert_eq!(v, "test-secret-0001"));
}

#[test]
fn master_password_limits() {
    // 1024·1025바이트 경계와 빈 입력은 V4 벡터(src/kat.rs)에 있습니다. 상한은 정규화 전 바이트로
    // 셉니다. 3바이트 글자 342개(1026바이트)는 글자 수로는 상한 안이지만 거부합니다.
    let hangul = "한".repeat(MAX_MASTER_PASSWORD_INPUT / 3 + 1);
    assert_eq!(
        MasterPassword::new(secret_string(&hangul)).err(),
        Some(CoreError::LimitExceeded(Limit::MasterPasswordInput))
    );
    // 공백만 있는 비밀번호는 정규화 뒤에도 비지 않으므로 받습니다.
    assert!(MasterPassword::new(secret_string(" ")).is_ok());
}

#[test]
fn kdf_cost_range() {
    assert!(KdfCost::DEFAULT.validate().is_ok());
    for ok in [
        KdfCost {
            m_kib: KDF_M_KIB_MIN,
            t: KDF_T_MIN,
            p: KDF_P_MIN,
        },
        KdfCost {
            m_kib: KDF_M_KIB_MAX,
            t: KDF_T_MAX,
            p: KDF_P_MAX,
        },
    ] {
        assert!(ok.validate().is_ok(), "{ok:?}");
    }
}

#[test]
fn kdf_params_from_file_values() {
    let salt = [0x40u8; SALT_LEN];
    let kdf = KdfParams::from_file_values(KDF_ALG, 262_144, 3, 4, &salt).unwrap();
    assert_eq!(kdf.cost(), KdfCost::DEFAULT);
    assert_eq!(kdf.salt(), &salt);
    assert!(kdf.validate().is_ok());
    for alg in ["argon2i", "argon2d", "Argon2id", "argon2id ", ""] {
        assert_eq!(
            KdfParams::from_file_values(alg, 262_144, 3, 4, &salt).err(),
            Some(CoreError::KdfOutOfRange),
            "{alg:?}"
        );
    }
}

#[test]
fn kdf_heavier_than() {
    let kdf = KdfParams::from_file_values(KDF_ALG, 262_144, 3, 4, &[0; SALT_LEN]).unwrap();
    assert!(!kdf.heavier_than(&KdfCost::DEFAULT));
    let lighter = [
        KdfCost {
            m_kib: 262_143,
            ..KdfCost::DEFAULT
        },
        KdfCost {
            t: 2,
            ..KdfCost::DEFAULT
        },
        KdfCost {
            p: 3,
            ..KdfCost::DEFAULT
        },
    ];
    for base in lighter {
        assert!(kdf.heavier_than(&base), "{base:?}");
    }
    let heavier = KdfCost {
        m_kib: KDF_M_KIB_MAX,
        t: KDF_T_MAX,
        p: KDF_P_MAX,
    };
    assert!(!kdf.heavier_than(&heavier));
}

#[test]
fn recovery_phrase_too_many_words() {
    // 왕복, 1KiB 경계, 23·25단어는 V6 벡터(src/kat.rs)에 있습니다. 상한 안에서 단어가 아주 많아도
    // 24개를 넘는 순간 거부합니다.
    let many = "abandon ".repeat(100);
    assert_eq!(
        RecoveryPhrase::parse(secret_string(&many)).err(),
        Some(CoreError::InvalidRecoveryPhrase)
    );
}

#[test]
fn types_errors_convert_without_values() {
    let e: CoreError = VaultId::from_hex("ABC").unwrap_err().into();
    assert_eq!(e, CoreError::Malformed("vault_id"));
    let e: CoreError = TypesError::Rng.into();
    assert_eq!(e, CoreError::Rng);
    let e: CoreError = TypesError::LimitExceeded(shared::Limit::SafeInteger).into();
    assert_eq!(
        e,
        CoreError::LimitExceeded(Limit::Shared(shared::Limit::SafeInteger))
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// 상한 안의 비지 않은 입력은 언제나 받습니다(정규화 버퍼 입력 × 18이 모자라지 않음).
    #[test]
    fn nfkc_buffer_never_overflows(s in "\\PC{1,64}") {
        let pw = MasterPassword::new(secret_string(&s));
        prop_assert!(pw.is_ok() || s.len() > MAX_MASTER_PASSWORD_INPUT);
    }

    /// 아무 입력이든 복구 키 해석은 패닉 없이 끝나고, 오류는 정해진 두 종류뿐입니다.
    #[test]
    fn recovery_parse_total(s in "\\PC{0,200}") {
        match RecoveryPhrase::parse(secret_string(&s)) {
            Ok(rp) => prop_assert_eq!(rp.words().expose(|w| w.split(' ').count()), 24),
            Err(e) => prop_assert!(matches!(
                e,
                CoreError::InvalidRecoveryPhrase | CoreError::LimitExceeded(_)
            )),
        }
    }
}
