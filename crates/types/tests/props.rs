//! `canon`과 `CoreFields`의 성질.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 코드와 그 도우미 함수"
)]

mod common;

use std::collections::BTreeMap;

use common::{Owned, body_with_settings};
use passvault_types::body::CoreFields;
use passvault_types::canon;
use passvault_types::limits::{MAX_SAFE_INTEGER, MAX_VECTOR_ENTRIES};
use proptest::prelude::*;
use proptest::test_runner::FileFailurePersistence;

/// 통합 테스트 폴더에서는 proptest가 `lib.rs`를 찾지 못해 실패 사례를 저장하지 않으므로
/// 저장 위치를 직접 정합니다. 찾은 실패 사례는 커밋합니다.
fn config(cases: u32) -> ProptestConfig {
    ProptestConfig {
        cases,
        failure_persistence: Some(Box::new(FileFailurePersistence::Direct(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/proptest-regressions/props.txt"
        )))),
        ..ProptestConfig::default()
    }
}

fn enc(o: &Owned) -> Vec<u8> {
    o.as_value().encode().unwrap()
}

/// 정규형: MAP은 키 바이트 순, SET은 원소 인코딩 순이고 중복이 없습니다. 정규형끼리는
/// 구조가 같은 것과 뜻이 같은 것이 일치합니다.
fn canonical(o: Owned) -> Owned {
    match o {
        Owned::List(v) => Owned::List(v.into_iter().map(canonical).collect()),
        Owned::Map(v) => {
            let m: BTreeMap<String, Owned> =
                v.into_iter().map(|(k, v)| (k, canonical(v))).collect();
            Owned::Map(m.into_iter().collect())
        }
        Owned::Set(v) => {
            let m: BTreeMap<Vec<u8>, Owned> =
                v.into_iter().map(canonical).map(|e| (enc(&e), e)).collect();
            Owned::Set(m.into_values().collect())
        }
        leaf => leaf,
    }
}

/// `small`이면 값의 종류를 좁혀 서로 같은 값이 자주 나오게 합니다(단사성 확인용).
fn arb_owned(small: bool) -> impl Strategy<Value = Owned> {
    let (max_uint, max_len, text) = if small {
        (2u64, 2usize, "[ab]{0,2}")
    } else {
        (u64::MAX, 8, "[a-zA-Z0-9é한\u{1112}\u{1161}]{0,6}")
    };
    let leaf = prop_oneof![
        (0..=max_uint).prop_map(Owned::Uint),
        prop::collection::vec(0u8..=if small { 1 } else { 255 }, 0..=max_len)
            .prop_map(Owned::Bytes),
        text.prop_map(Owned::Text),
        any::<bool>().prop_map(Owned::Bool),
    ];
    leaf.prop_recursive(3, 24, 4, move |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Owned::List),
            prop::collection::vec((text, inner.clone()), 0..4).prop_map(Owned::Map),
            prop::collection::vec(inner, 0..4).prop_map(Owned::Set),
        ]
    })
    .prop_map(canonical)
}

/// MAP·SET 순서를 섞습니다(뜻은 같음).
fn shuffled(o: &Owned, seed: &mut u64) -> Owned {
    fn permute<T>(mut v: Vec<T>, seed: &mut u64) -> Vec<T> {
        for i in (1..v.len()).rev() {
            *seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let j = ((*seed >> 33) % (i as u64 + 1)) as usize;
            v.swap(i, j);
        }
        v
    }
    match o {
        Owned::List(v) => Owned::List(v.iter().map(|e| shuffled(e, seed)).collect()),
        Owned::Map(v) => {
            let inner: Vec<_> = v
                .iter()
                .map(|(k, e)| (k.clone(), shuffled(e, seed)))
                .collect();
            Owned::Map(permute(inner, seed))
        }
        Owned::Set(v) => {
            let inner: Vec<_> = v.iter().map(|e| shuffled(e, seed)).collect();
            Owned::Set(permute(inner, seed))
        }
        leaf => leaf.clone(),
    }
}

/// 정렬하지 않고 주어진 순서대로 쓰는 인코더. 정렬·중복 규칙을 어긴 입력을 만드는 데 씁니다.
fn raw(o: &Owned, out: &mut Vec<u8>) {
    let head = |out: &mut Vec<u8>, tag: u8, n: usize| {
        out.push(tag);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    };
    match o {
        Owned::Uint(n) => {
            out.push(1);
            out.extend_from_slice(&n.to_be_bytes());
        }
        Owned::Bytes(b) => {
            head(out, 2, b.len());
            out.extend_from_slice(b);
        }
        Owned::Text(s) => {
            head(out, 3, s.len());
            out.extend_from_slice(s.as_bytes());
        }
        Owned::Bool(b) => out.extend_from_slice(&[6, u8::from(*b)]),
        Owned::List(v) => {
            head(out, 4, v.len());
            v.iter().for_each(|e| raw(e, out));
        }
        Owned::Map(v) => {
            head(out, 5, v.len());
            for (k, e) in v {
                head(out, 3, k.len());
                out.extend_from_slice(k.as_bytes());
                raw(e, out);
            }
        }
        Owned::Set(v) => {
            head(out, 7, v.len());
            v.iter().for_each(|e| raw(e, out));
        }
    }
}

proptest! {
    #![proptest_config(config(256))]

    /// 서로 다른 값은 다른 바이트, 같은 값은 같은 바이트입니다.
    #[test]
    fn canon_injective(a in arb_owned(true), b in arb_owned(true)) {
        prop_assert_eq!(a == b, enc(&a) == enc(&b));
    }

    /// 인코딩 → 엄격 디코딩 → 같은 값, 다시 인코딩하면 같은 바이트.
    #[test]
    fn canon_round_trip(v in arb_owned(false)) {
        let bytes = enc(&v);
        prop_assert_eq!(v.as_value().encoded_len().unwrap(), bytes.len());
        let decoded = canon::decode(&bytes).unwrap();
        prop_assert_eq!(Owned::from_value(&decoded), v.clone());
        prop_assert_eq!(decoded.encode().unwrap(), bytes.clone());
        // 정규 순서로 쓴 비정렬 인코더 결과와도 같습니다.
        let mut plain = Vec::new();
        raw(&v, &mut plain);
        prop_assert_eq!(plain, bytes);
    }

    /// MAP 원소와 SET 원소의 순서는 결과에 영향을 주지 않습니다.
    #[test]
    fn canon_order_independent(v in arb_owned(false), seed in any::<u64>()) {
        let mut seed = seed;
        prop_assert_eq!(enc(&shuffled(&v, &mut seed)), enc(&v));
    }

    /// 같은 MAP 키, 같은 SET 원소는 인코딩을 거부하고, 그런 바이트는 디코딩도 거부합니다.
    #[test]
    fn canon_rejects_duplicates(v in arb_owned(false), other in arb_owned(false), pick in any::<prop::sample::Index>()) {
        let dup_map = match &v {
            Owned::Map(m) if !m.is_empty() => {
                let mut m = m.clone();
                let key = m[pick.index(m.len())].0.clone();
                m.push((key, other.clone()));
                Some(Owned::Map(m))
            }
            _ => None,
        };
        let dup_set = match &v {
            Owned::Set(s) if !s.is_empty() => {
                let mut s = s.clone();
                let e = s[pick.index(s.len())].clone();
                s.push(e);
                Some(Owned::Set(s))
            }
            _ => None,
        };
        for dup in [dup_map, dup_set].into_iter().flatten() {
            prop_assert!(dup.as_value().encode().is_err());
            let mut bytes = Vec::new();
            raw(&dup, &mut bytes);
            prop_assert!(canon::decode(&bytes).is_err());
        }
    }

    /// 정렬 순서를 어긴 MAP·SET 바이트는 디코딩을 거부합니다.
    #[test]
    fn canon_decoder_rejects_unsorted(v in arb_owned(false), seed in any::<u64>()) {
        let mut seed = seed;
        let mixed = shuffled(&v, &mut seed);
        let mut bytes = Vec::new();
        raw(&mixed, &mut bytes);
        if bytes == enc(&v) {
            prop_assert!(canon::decode(&bytes).is_ok());
        } else {
            prop_assert!(canon::decode(&bytes).is_err());
        }
    }

    /// 아무 바이트나: 거부하거나, 받으면 다시 인코딩한 바이트가 입력과 같습니다.
    #[test]
    fn canon_decoder_total(bytes in prop::collection::vec(any::<u8>(), 0..64)) {
        if let Ok(v) = canon::decode(&bytes) {
            prop_assert_eq!(v.encode().unwrap(), bytes);
        }
    }

    /// 정규 인코딩의 바이트 하나를 바꾸면: 거부하거나, 받으면 정규 인코딩입니다.
    #[test]
    fn canon_decoder_mutation(v in arb_owned(false), at in any::<prop::sample::Index>(), x in any::<u8>()) {
        let mut bytes = enc(&v);
        let i = at.index(bytes.len());
        bytes[i] ^= x;
        if let Ok(d) = canon::decode(&bytes) {
            prop_assert_eq!(d.encode().unwrap(), bytes);
        }
    }

    /// 설정 카운터는 1 ~ 2^53 - 1만 받습니다.
    #[test]
    fn core_fields_counter_range(n in prop_oneof![any::<u64>(), 0..4u64, MAX_SAFE_INTEGER - 2..MAX_SAFE_INTEGER + 3]) {
        let body = body_with_settings(1, &n.to_string());
        let ok = (1..=MAX_SAFE_INTEGER).contains(&n);
        prop_assert_eq!(CoreFields::parse(body.as_bytes()).is_ok(), ok);
    }

    /// 최소 앱 버전의 각 부분은 0 ~ 65535입니다.
    #[test]
    fn core_fields_version_range(a in 0u32..70000, b in 0u32..70000, c in 0u32..70000) {
        let body = format!(r#"{{"min_app_version":"{a}.{b}.{c}"}}"#);
        let parsed = CoreFields::parse(body.as_bytes());
        let ok = [a, b, c].iter().all(|&p| p <= 65535);
        prop_assert_eq!(parsed.is_ok(), ok);
        if let Ok(f) = parsed {
            prop_assert_eq!(f.min_app_version.to_string(), format!("{a}.{b}.{c}"));
        }
    }
}

proptest! {
    #![proptest_config(config(16))]

    /// `device_settings`는 256개까지입니다.
    #[test]
    fn core_fields_device_settings_count(n in prop_oneof![0..8usize, MAX_VECTOR_ENTRIES - 2..MAX_VECTOR_ENTRIES + 3]) {
        let body = body_with_settings(n, "1");
        let parsed = CoreFields::parse(body.as_bytes());
        prop_assert_eq!(parsed.is_ok(), n <= MAX_VECTOR_ENTRIES);
        if let Ok(f) = parsed {
            prop_assert_eq!(f.device_settings.len(), n);
        }
    }
}
