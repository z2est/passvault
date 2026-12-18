//! 알려진 답 테스트: V0(KDF·MAC 계열), V2~V6, KDF 범위.
//!
//! 벡터 파일은 `crates/core/tests/vectors/`에 있습니다. KEK와 파생 키 함수는 크레이트 밖에
//! 공개하지 않으므로 이 테스트는 크레이트 안에 둡니다. 기대값은 저장소 밖 독립 구현으로 다시
//! 계산해 맞춘 값입니다(V2·V3·V4·V6은 파이썬 표준 라이브러리, V5는 argon2-cffi).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 코드"
)]

use argon2::{Argon2, AssociatedData, ParamsBuilder};
use passvault_types::{Epoch, KeyId, KeyRef, VaultId};
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

use crate::crypto::{hkdf_sha256, hmac_sha256};
use crate::kdf::{ARGON2_ALGORITHM, ARGON2_VERSION, hook, password_kek};
use crate::keys::{Purpose, derive_info, derive_key};
use crate::limits::{
    KDF_ALG, KDF_M_KIB_MAX, KDF_M_KIB_MIN, KDF_P_MAX, KDF_P_MIN, KDF_T_MAX, KDF_T_MIN, KEY_LEN,
    Limit, SALT_LEN,
};
use crate::{
    CoreError, KdfCost, KdfParams, MasterPassword, RecoveryPhrase, SecretBytes, SecretString,
};

pub(super) fn vector(name: &str) -> Json {
    let path = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).expect(&path)).expect(&path)
}

pub(super) fn hex_of(j: &Json) -> Vec<u8> {
    hex::decode(j.as_str().expect("hex string")).expect("hex")
}

fn u32_of(j: &Json) -> u32 {
    u32::try_from(j.as_u64().expect("integer")).expect("u32")
}

pub(super) fn exposed(s: &SecretBytes) -> String {
    s.expose(|b| hex::encode(b))
}

pub(super) fn secret_string(s: &str) -> SecretString {
    SecretString::copy_from_str(s)
}

pub(super) fn key_ref(epoch: u64, key_id: &[u8]) -> KeyRef {
    KeyRef {
        epoch: Epoch::new(epoch).unwrap(),
        key_id: KeyId::from_bytes(key_id.try_into().unwrap()),
    }
}

fn repeated(case: &Json) -> String {
    let input = case["input"].as_str().unwrap();
    let n = case.get("repeat").and_then(Json::as_u64).unwrap_or(1);
    input.repeat(usize::try_from(n).unwrap())
}

fn padded(case: &Json) -> String {
    let mut s = case["input"].as_str().unwrap().to_owned();
    if let Some(n) = case.get("pad_to").and_then(Json::as_u64) {
        let n = usize::try_from(n).unwrap();
        s.push_str(&" ".repeat(n - s.len()));
        assert_eq!(s.len(), n);
    }
    s
}

/// 벡터의 `reject` 사례마다 `error` 이름에 맞는 오류로 거부되는지 봅니다.
fn assert_rejects(
    cases: &Json,
    run: impl Fn(&Json) -> Option<CoreError>,
    errors: &[(&str, CoreError)],
) {
    for case in cases.as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let kind = case["error"].as_str().unwrap();
        let want = errors.iter().find(|(k, _)| *k == kind).map(|(_, e)| *e);
        assert!(want.is_some(), "{name}: 모르는 오류 이름 {kind}");
        assert_eq!(run(case), want, "{name}");
    }
}

// ---- V0 --------------------------------------------------------------------

#[test]
fn v0_hkdf_rfc5869() {
    for case in vector("v00-standard.json")["hkdf_sha256"]
        .as_array()
        .unwrap()
    {
        let (ikm, salt, info) = (
            hex_of(&case["ikm"]),
            hex_of(&case["salt"]),
            hex_of(&case["info"]),
        );
        let len = usize::try_from(case["length"].as_u64().unwrap()).unwrap();
        let okm = hkdf_sha256(&salt, &ikm, &info, len).unwrap();
        assert_eq!(
            exposed(&okm),
            case["okm"].as_str().unwrap(),
            "{}",
            case["name"]
        );

        // PRK = HMAC(salt, ikm)(RFC 5869 2.2).
        assert_eq!(
            hex::encode(hmac_sha256(&salt, &ikm).unwrap()),
            case["prk"].as_str().unwrap()
        );
        // 연결 오류: salt와 info가 뒤바뀌면 벡터가 깨집니다.
        let swapped = hkdf_sha256(&info, &ikm, &salt, len).unwrap();
        assert_ne!(exposed(&swapped), case["okm"].as_str().unwrap());
    }
}

#[test]
fn v0_hmac_rfc4231() {
    for case in vector("v00-standard.json")["hmac_sha256"]
        .as_array()
        .unwrap()
    {
        let mac = hmac_sha256(&hex_of(&case["key"]), &hex_of(&case["data"])).unwrap();
        assert_eq!(
            hex::encode(mac),
            case["mac"].as_str().unwrap(),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn v0_argon2id_rfc9106() {
    for case in vector("v00-standard.json")["argon2id"].as_array().unwrap() {
        let ad = hex_of(&case["associated_data"]);
        let secret = hex_of(&case["secret"]);
        let mut builder = ParamsBuilder::new();
        builder
            .m_cost(u32_of(&case["m_kib"]))
            .t_cost(u32_of(&case["t"]))
            .p_cost(u32_of(&case["p"]))
            .output_len(KEY_LEN)
            .data(AssociatedData::new(&ad).unwrap());
        let params = builder.build().unwrap();
        let mut blocks = vec![argon2::Block::default(); params.block_count()];

        // password_kek가 쓰는 알고리즘·버전 상수로 계산합니다.
        let argon2 =
            Argon2::new_with_secret(&secret, ARGON2_ALGORITHM, ARGON2_VERSION, params.clone())
                .unwrap();
        let mut tag = [0u8; KEY_LEN];
        argon2
            .hash_password_into_with_memory(
                &hex_of(&case["password"]),
                &hex_of(&case["salt"]),
                &mut tag,
                &mut blocks,
            )
            .unwrap();
        assert_eq!(
            hex::encode(tag),
            case["tag"].as_str().unwrap(),
            "{}",
            case["name"]
        );

        // 연결 오류: 버전 0x10이면 벡터가 깨집니다.
        let old =
            Argon2::new_with_secret(&secret, ARGON2_ALGORITHM, argon2::Version::V0x10, params)
                .unwrap();
        old.hash_password_into_with_memory(
            &hex_of(&case["password"]),
            &hex_of(&case["salt"]),
            &mut tag,
            &mut blocks,
        )
        .unwrap();
        assert_ne!(hex::encode(tag), case["tag"].as_str().unwrap());
    }
}

/// Argon2 초기 해시 H0가 남는 Blake2b 상태가 `Drop`에서 지워지는지 컴파일 단계에서 확인합니다.
///
/// argon2의 `initial_hash`가 쓰는 `Blake2b512`는 `core`(안에 `Blake2bVarCore`, 체이닝 값 `h`가
/// 마지막에 H0)와 `buffer`(입력 블록) 두 필드만 가진 래퍼라, drop하면 두 필드가 각자 지워집니다.
/// `blake2`의 `zeroize` 기능이 꺼지면 `Blake2bVarCore`가, `digest`의 `zeroize` 기능이 꺼지면
/// 블록 버퍼가 `ZeroizeOnDrop`이 아니게 되어 이 테스트가 컴파일되지 않습니다.
#[test]
fn argon2_initial_hash_state_zeroizes_on_drop() {
    fn zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    zeroize_on_drop::<blake2::Blake2bVarCore>();
    zeroize_on_drop::<blake2::digest::block_api::Buffer<blake2::Blake2bVarCore>>();
}

// ---- V2, V3 ----------------------------------------------------------------

#[test]
fn v2_hkdf_info() {
    let v = vector("v02-hkdf-info.json");
    assert_eq!(v["purpose"], Purpose::Field.label());
    let info = derive_info(
        Purpose::Field,
        key_ref(v["epoch"].as_u64().unwrap(), &hex_of(&v["key_id"])),
    )
    .unwrap();
    assert_eq!(info.len(), 67);
    assert_eq!(hex::encode(info), v["hex"].as_str().unwrap());
}

#[test]
fn v3_derived_keys() {
    let v = vector("v03-derived-keys.json");
    let vault_id = VaultId::from_bytes(hex_of(&v["vault_id"]).try_into().unwrap());
    let mut seen = Vec::new();
    for case in v["cases"].as_array().unwrap() {
        let vk = SecretBytes::take_from(&mut hex_of(&case["vault_key"]));
        let key = key_ref(case["epoch"].as_u64().unwrap(), &hex_of(&case["key_id"]));
        let keys = case["keys"].as_object().unwrap();
        assert_eq!(keys.len(), Purpose::ALL.len());
        for purpose in Purpose::ALL {
            let got = exposed(&derive_key(&vk, &vault_id, key, purpose).unwrap());
            assert_eq!(
                got,
                keys[purpose.label()].as_str().unwrap(),
                "{}",
                purpose.label()
            );
            seen.push(got);
        }
    }
    // 16개 키가 모두 다릅니다(용도와 키 세대가 분리됨).
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), 2 * Purpose::ALL.len());
}

// ---- V4 --------------------------------------------------------------------

#[test]
fn v4_nfkc() {
    let v = vector("v04-nfkc.json");
    for case in v["accept"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let pw = MasterPassword::new(secret_string(&repeated(case)))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        pw.expose(|b| {
            if let Some(nfkc) = case.get("nfkc") {
                assert_eq!(b, nfkc.as_str().unwrap().as_bytes(), "{name}");
            } else {
                assert_eq!(b.len() as u64, case["nfkc_len"].as_u64().unwrap(), "{name}");
                assert_eq!(
                    hex::encode(Sha256::digest(b)),
                    case["nfkc_sha256"].as_str().unwrap(),
                    "{name}"
                );
            }
        });
    }
    assert_rejects(
        &v["reject"],
        |case| MasterPassword::new(secret_string(&repeated(case))).err(),
        &[
            (
                "limit",
                CoreError::LimitExceeded(Limit::MasterPasswordInput),
            ),
            ("empty", CoreError::Malformed("master_password")),
        ],
    );
}

// ---- V5 --------------------------------------------------------------------

/// V5의 `index`번째 설정. 두 설정을 테스트 둘로 나눠 병렬로 돌립니다.
fn v5_case(index: usize) {
    let v = vector("v05-password-kek.json");
    let pw = MasterPassword::new(secret_string(v["password"].as_str().unwrap())).unwrap();
    let case = &v["cases"][index];
    let kdf = KdfParams::from_file_values(
        KDF_ALG,
        case["m_kib"].as_u64().unwrap(),
        case["t"].as_u64().unwrap(),
        case["p"].as_u64().unwrap(),
        &hex_of(&v["salt"]),
    )
    .unwrap();
    let kek = password_kek(&pw, &kdf).unwrap();
    assert_eq!(exposed(&kek), case["kek"].as_str().unwrap(), "{case}");
}

#[test]
fn v5_password_kek_64mib() {
    v5_case(0);
}

#[test]
fn v5_password_kek_256mib() {
    v5_case(1);
}

#[test]
fn password_kek_uses_nfkc_and_salt() {
    // 전각 입력은 정규화 뒤 같은 KEK, salt가 다르면 다른 KEK입니다(test-params 설정으로 빠르게).
    let a = MasterPassword::new(secret_string("test-secret-0001")).unwrap();
    let b = MasterPassword::new(secret_string("ｔｅｓｔ-secret-0001")).unwrap();
    let kdf = KdfParams::insecure_for_tests([0x40; 32]);
    let other = KdfParams::insecure_for_tests([0x41; 32]);
    let ka = exposed(&password_kek(&a, &kdf).unwrap());
    assert_eq!(ka, exposed(&password_kek(&b, &kdf).unwrap()));
    assert_ne!(ka, exposed(&password_kek(&a, &other).unwrap()));
}

// ---- V6 --------------------------------------------------------------------

#[test]
fn v6_recovery_phrase() {
    let v = vector("v06-recovery.json");
    for case in v["entropy_words"].as_array().unwrap() {
        let entropy: [u8; 32] = hex_of(&case["entropy"]).try_into().unwrap();
        let rp = RecoveryPhrase::from_entropy_for_tests(entropy);
        let words = case["words"].as_str().unwrap();
        rp.words().expose(|w| assert_eq!(w, words));
        // 표시한 단어를 다시 해석하면 같은 엔트로피입니다.
        let back = RecoveryPhrase::parse(secret_string(words)).unwrap();
        back.expose_entropy(|e| assert_eq!(e, entropy));
    }
    for case in v["accept"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let rp = RecoveryPhrase::parse(secret_string(&padded(case)))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        rp.expose_entropy(|e| {
            assert_eq!(hex::encode(e), case["entropy"].as_str().unwrap(), "{name}")
        });
    }
    assert_rejects(
        &v["reject"],
        |case| RecoveryPhrase::parse(secret_string(&padded(case))).err(),
        &[
            (
                "limit",
                CoreError::LimitExceeded(Limit::RecoveryPhraseInput),
            ),
            ("invalid", CoreError::InvalidRecoveryPhrase),
        ],
    );

    let k = &v["kek"];
    let rp = RecoveryPhrase::from_entropy_for_tests(hex_of(&k["entropy"]).try_into().unwrap());
    let kek = rp
        .kek(
            &hex_of(&k["recovery_salt"]).try_into().unwrap(),
            &VaultId::from_bytes(hex_of(&k["vault_id"]).try_into().unwrap()),
            key_ref(k["epoch"].as_u64().unwrap(), &hex_of(&k["key_id"])),
        )
        .unwrap();
    assert_eq!(exposed(&kek), k["kek"].as_str().unwrap());
}

#[test]
fn generated_recovery_phrase_round_trips() {
    let rp = RecoveryPhrase::generate().unwrap();
    let words = rp.words();
    assert_eq!(words.expose(|w| w.split(' ').count()), 24);
    let back = RecoveryPhrase::parse(words).unwrap();
    rp.expose_entropy(|a| back.expose_entropy(|b| assert_eq!(a, b)));
}

// ---- KDF 범위 --------------------------------------------------------------

/// 범위 밖 KDF 값(파일 값, `KdfCost`)은 Argon2를 부르기 전에 `KdfOutOfRange`입니다.
#[test]
fn n5_kdf_out_of_range_before_argon2() {
    let salt = [0x40u8; SALT_LEN];
    let before = hook::argon2_calls();

    let (m, t, p) = (KDF_M_KIB_MIN, KDF_T_MIN, KDF_P_MIN);
    // 비용이 범위 밖인 경우: 파일 값과 KdfCost 모두.
    let cost_cases = [
        (m - 1, t, p),
        (KDF_M_KIB_MAX + 1, t, p),
        (m, t - 1, p),
        (m, KDF_T_MAX + 1, p),
        (m, t, p - 1),
        (m, t, KDF_P_MAX + 1),
    ]
    .map(|(m_kib, t, p)| KdfCost { m_kib, t, p });
    // 파일 값에만 있는 경우: alg, salt 길이, u32를 넘는 정수.
    let file_cases: [(&str, u64, &[u8]); 4] = [
        ("argon2i", m.into(), &salt),
        (KDF_ALG, m.into(), &salt[..SALT_LEN - 1]),
        (KDF_ALG, m.into(), &[0x40; SALT_LEN + 1]),
        (KDF_ALG, u64::from(u32::MAX) + u64::from(m), &salt),
    ];
    let file_values = cost_cases
        .iter()
        .map(|c| {
            (
                KDF_ALG,
                u64::from(c.m_kib),
                u64::from(c.t),
                u64::from(c.p),
                &salt[..],
            )
        })
        .chain(file_cases.map(|(alg, m, s)| (alg, m, u64::from(t), u64::from(p), s)));
    for (alg, m, t, p, s) in file_values {
        assert_eq!(
            KdfParams::from_file_values(alg, m, t, p, s).err(),
            Some(CoreError::KdfOutOfRange),
            "{alg} {m} {t} {p} salt {}",
            s.len()
        );
    }

    let pw = MasterPassword::new(secret_string("test-secret-0001")).unwrap();
    for cost in cost_cases {
        assert_eq!(cost.validate(), Err(CoreError::KdfOutOfRange), "{cost:?}");
        assert_eq!(
            KdfParams::fresh(cost).err(),
            Some(CoreError::KdfOutOfRange),
            "{cost:?}"
        );
        // 검사를 건너뛰고 만든 설정이 와도 password_kek가 Argon2 전에 다시 거부합니다.
        let forged = KdfParams::unchecked_for_tests(cost, salt);
        assert_eq!(
            password_kek(&pw, &forged).err(),
            Some(CoreError::KdfOutOfRange),
            "{cost:?}"
        );
    }
    assert_eq!(hook::argon2_calls(), before, "Argon2가 불렸습니다");

    // 대조: 범위 안 설정은 Argon2를 부릅니다(훅이 실제로 세는지).
    password_kek(&pw, &KdfParams::insecure_for_tests(salt)).unwrap();
    assert_eq!(hook::argon2_calls(), before + 1);
}

#[test]
fn kdf_params_fresh_salt() {
    let fresh = KdfParams::fresh(KdfCost::DEFAULT).unwrap();
    let again = KdfParams::fresh(KdfCost::DEFAULT).unwrap();
    assert_ne!(fresh.salt(), again.salt(), "새 salt는 매번 다릅니다");
}
