//! 알려진 답 테스트(V0의 XChaCha20-Poly1305, V7, V8, V10~V14, V17)와 음성 테스트.
//!
//! wrap, 헤더 MAC 계산, 본문 봉인, 잠금 해제 부품은 크레이트 밖에 공개하지 않으므로 이 테스트는
//! 크레이트 안에 둡니다. 기대값(`crates/core/tests/vectors/`)은 저장소 밖 독립 구현(PyNaCl,
//! argon2-cffi, 파이썬 `hashlib`·`hmac`, `canon`을 옮긴 인코더)으로 계산한 값입니다. 공개 API만 쓰는
//! V19와 공개 해시 핸들 테스트는 `tests/header_seal.rs`에 있습니다.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 코드"
)]

use passvault_types::canon::{self, Value};
use passvault_types::limits::Limit as SharedLimit;
use passvault_types::{
    BlobId, ContentHash, ContentHashing, EntryId, Epoch, FieldPath, FieldRekey, Generation,
    InstallId, KeyId, KeyRef, Location, PublicValue, RekeyError, Sealed, StateHashing, VaultId,
};
use serde_json::Value as Json;

use crate::crypto::{aead_open, aead_seal, canon_list_header, hmac_key32, hmac_sha256, probe};
use crate::hash::content_hash;
use crate::header::{wrap_password_aad, wrap_recovery_aad};
use crate::kat::{exposed, hex_of, secret_string, vector};
use crate::kdf::hook;
use crate::keys::{Purpose, derive_info};
use crate::limits::{KDF_ALG, Limit, MAX_BLOB_FILE, MAX_BLOB_PLAINTEXT};
use crate::seal::{field_plaintext, parse_plaintext};
use crate::testing::with_nonce;
use crate::{
    BlobFile, CoreError, FieldContext, FieldValue, KdfParams, KeyHeader, LegacyKey, LegacyKeys,
    MasterPassword, RecoveryPhrase, Rekeyer, SecretBytes, VaultKeys, Wrapped,
};

// ---- 공통 고정 값 --------------------------------------------------------

pub(super) const fn run<const N: usize>(start: u8) -> [u8; N] {
    let mut a = [0u8; N];
    let mut i = 0;
    while i < N {
        a[i] = start + i as u8;
        i += 1;
    }
    a
}

pub(super) const VID: VaultId = VaultId::from_bytes(run(0xa0));
pub(super) const KID1: KeyId = KeyId::from_bytes(run(0x90));
const KID2: KeyId = KeyId::from_bytes(run(0x80));
const KID2B: KeyId = KeyId::from_bytes(run(0x70));
const EID: EntryId = EntryId::from_bytes(run(0xb0));
const IID: InstallId = InstallId::from_bytes(run(0xc0));
const BID: BlobId = BlobId::from_bytes(run(0xe0));
pub(super) const VK1: [u8; 32] = run(0x00);
const VK2: [u8; 32] = run(0x20);
const SALT: [u8; 32] = run(0x40);
const RSALT: [u8; 32] = run(0x60);
pub(super) const PW: &str = "test-secret-0001";

const fn n(k: u8) -> [u8; 24] {
    [k; 24]
}

fn kr(epoch: u64, key_id: KeyId) -> KeyRef {
    KeyRef {
        epoch: Epoch::new(epoch).unwrap(),
        key_id,
    }
}

fn keys(vid: VaultId, epoch: u64, key_id: KeyId, vk: [u8; 32]) -> VaultKeys {
    VaultKeys::insecure_from_parts(vid, kr(epoch, key_id), vk).unwrap()
}

pub(super) fn keys1() -> VaultKeys {
    keys(VID, 1, KID1, VK1)
}

fn keys2() -> VaultKeys {
    keys(VID, 2, KID2, VK2)
}

fn path(parts: &[&str]) -> FieldPath {
    FieldPath::new(parts.iter().map(|p| (*p).to_owned()).collect()).unwrap()
}

fn arr<const N: usize>(j: &Json) -> [u8; N] {
    hex_of(j).try_into().unwrap()
}

fn hash_of(j: &Json) -> ContentHash {
    ContentHash::from_bytes(arr(j))
}

fn secret(s: &str) -> FieldValue {
    FieldValue::Secret(secret_string(s))
}

fn secret_text(v: &FieldValue) -> String {
    match v {
        FieldValue::Secret(s) => s.expose(str::to_owned),
        FieldValue::File { .. } => panic!("파일 참조가 나옴"),
    }
}

/// 벡터 `cases`에서 `name` 사례.
fn case<'a>(v: &'a Json, name: &str) -> &'a Json {
    v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap()
}

/// V10의 문맥(AAD 예): `EID`, `path`, 도트 `(IID, 9)`.
struct Ctx {
    path: FieldPath,
    entry: EntryId,
    install: InstallId,
    counter: u64,
}

impl Ctx {
    fn new(p: &[&str]) -> Self {
        Self {
            path: path(p),
            entry: EID,
            install: IID,
            counter: 9,
        }
    }

    fn get(&self) -> FieldContext<'_> {
        FieldContext {
            entry_id: &self.entry,
            path: &self.path,
            dot_install: &self.install,
            dot_counter: self.counter,
        }
    }
}

/// V10의 봉인 값과 내용 해시.
fn v10_sealed() -> (Sealed, ContentHash) {
    let v = vector("v10-secret-field.json");
    let sealed = Sealed::from_parts(arr(&v["nonce"]), hex_of(&v["ct"])).unwrap();
    let hash = hash_of(&case(&vector("v14-content-hash.json"), "secret")["hash"]);
    (sealed, hash)
}

// ---- V0: draft-irtf-cfrg-xchacha-03 부록 A.3.1 --------------------------------------------

#[test]
fn v0_xchacha20poly1305_draft_a31() {
    for c in vector("v00-standard.json")["xchacha20poly1305"]
        .as_array()
        .unwrap()
    {
        let (key, nonce, aad, pt) = (
            hex_of(&c["key"]),
            arr::<24>(&c["nonce"]),
            hex_of(&c["aad"]),
            hex_of(&c["plaintext"]),
        );
        let mut expect = hex_of(&c["ciphertext"]);
        expect.extend(hex_of(&c["tag"]));
        let sealed = aead_seal(&[], &key, &nonce, &aad, &pt).unwrap();
        assert_eq!(hex::encode(&sealed), hex::encode(&expect), "{}", c["name"]);
        let opened = aead_open(&key, &nonce, &aad, &sealed).unwrap();
        assert_eq!(exposed(&opened), hex::encode(&pt));

        // 태그·AAD·nonce 하나만 바뀌어도 열리지 않습니다.
        let mut bad = sealed.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(aead_open(&key, &nonce, &aad, &bad).is_none());
        assert!(aead_open(&key, &nonce, &aad[1..], &sealed).is_none());
        assert!(aead_open(&key, &n(0), &aad, &sealed).is_none());
        assert!(aead_open(&key, &nonce, &aad, &sealed[..15]).is_none());
    }
}

/// AEAD 안의 키와 키스트림이 남는 상태가 `Drop`에서 지워지는지 컴파일 단계에서 확인합니다.
///
/// - `XChaCha20Poly1305: ZeroizeOnDrop`은 `chacha20poly1305`의 `zeroize` 기능이 켜져야 있고, 그
///   기능이 `chacha20/zeroize`(ChaCha 상태, HChaCha `XChaChaCore`)를 켭니다.
/// - `cipher::zeroize`는 `cipher`의 `zeroize` 기능이 켜져야 있습니다. 그 기능이
///   `block-buffer/zeroize`를 켜고, `cipher`가 스트림 래퍼의 키스트림 버퍼 `ReadBuffer`가
///   `ZeroizeOnDrop`인지 스스로 컴파일 단계에서 확인합니다(`cipher` 0.5.2 `stream/wrapper.rs`).
///
/// `poly1305` 0.9.1은 `zeroize` 기능을 `Drop` 안의 `cfg`로만 쓰고 타입에 드러내지 않아(공개
/// `ZeroizeOnDrop` 구현이 없음) 컴파일 확인을 둘 수 없습니다. `cargo tree -e features -i poly1305`로
/// 확인합니다.
#[test]
fn aead_state_zeroizes_on_drop() {
    fn zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    zeroize_on_drop::<chacha20poly1305::XChaCha20Poly1305>();
    use cipher::zeroize as _;
}

// ---- canon 틀과 조각 HMAC이 한 번에 인코딩한 것과 같은지 ------------------------------------

#[test]
fn templates_match_canon_encoder() {
    assert_eq!(
        canon_list_header(4).to_vec(),
        Value::List(vec![Value::Uint(1); 4]).encode().unwrap()[..5].to_vec()
    );
    for text in ["", "test-secret-0001", "한글 비밀값", &"x".repeat(70_000)] {
        let pt = field_plaintext(&secret(text)).unwrap();
        let want = Value::List(vec![Value::Text("secret"), Value::Text(text)])
            .encode()
            .unwrap();
        pt.expose(|p| assert_eq!(p, want));
        assert_eq!(secret_text(&pt.expose(parse_plaintext).unwrap()), text);
    }
    for size in [0, 5, 0x0102_0304, MAX_BLOB_PLAINTEXT as u64] {
        let v = FieldValue::File { blob_id: BID, size };
        let pt = field_plaintext(&v).unwrap();
        let want = Value::List(vec![
            Value::Text("file"),
            Value::Map(vec![
                ("blob_id", Value::Bytes(BID.as_bytes())),
                ("size", Value::Uint(size)),
            ]),
        ])
        .encode()
        .unwrap();
        pt.expose(|p| assert_eq!(p, want));
        match pt.expose(parse_plaintext).unwrap() {
            FieldValue::File { blob_id, size: s } => assert_eq!((blob_id, s), (BID, size)),
            FieldValue::Secret(_) => panic!("비밀 칸이 나옴"),
        }
    }
}

#[test]
fn hmac_key32_matches_hmac() {
    let k = keys1();
    let key = k.key(Purpose::StateHash).expose(|k| *k);
    let mut mac = hmac_key32(&key);
    hmac::Mac::update(&mut mac, b"Hi There");
    let got: [u8; 32] = hmac::Mac::finalize(mac).into_bytes().into();
    assert_eq!(got, hmac_sha256(&key, b"Hi There").unwrap());

    // 상태 해시 핸들: 나눠 넣어도 한 번에 넣은 것과 같습니다.
    let mut a = Box::new(k.state_hasher());
    a.update(b"Hi ");
    a.update(b"There");
    assert_eq!(a.finish().as_bytes(), &got);
}

// ---- V7: wrap ---------------------------------------------------------------------------

#[test]
fn v7_wrap() {
    let v = vector("v07-wrap.json");
    let k = keys1();
    let kdf = KdfParams::from_file_values(KDF_ALG, 65536, 1, 1, &SALT).unwrap();
    let pw = MasterPassword::new(secret_string(PW)).unwrap();
    let rk = RecoveryPhrase::from_entropy_for_tests([0; 32]);

    let aad = wrap_password_aad(&VID, k.key_ref(), &kdf).unwrap();
    assert_eq!(hex::encode(aad), v["wrapped_by_password"]["aad"]);
    let wp = with_nonce(n(0x11), || k.wrap_password(&pw, &kdf)).unwrap();
    assert_eq!(hex::encode(wp.nonce), v["wrapped_by_password"]["nonce"]);
    assert_eq!(hex::encode(wp.ct), v["wrapped_by_password"]["ct"]);

    let aad = wrap_recovery_aad(&VID, k.key_ref(), &RSALT).unwrap();
    assert_eq!(hex::encode(aad), v["wrapped_by_recovery"]["aad"]);
    let wr = with_nonce(n(0x12), || k.wrap_recovery(&rk, &RSALT)).unwrap();
    assert_eq!(hex::encode(wr.nonce), v["wrapped_by_recovery"]["nonce"]);
    assert_eq!(hex::encode(wr.ct), v["wrapped_by_recovery"]["ct"]);

    // 봉인할 때마다 새 nonce입니다.
    let a = k.wrap_recovery(&rk, &RSALT).unwrap();
    let b = k.wrap_recovery(&rk, &RSALT).unwrap();
    assert_ne!(a.nonce, b.nonce);
}

// ---- V8: 헤더 MAC·다이제스트, 그 헤더로 잠금 해제 ------------------------------------------------

fn v8_header(c: &Json) -> (VaultKeys, KeyHeader) {
    let v = vector("v08-header.json");
    let k = keys(
        VID,
        c["epoch"].as_u64().unwrap(),
        KeyId::from_bytes(arr(&c["key_id"])),
        arr(&c["vault_key"]),
    );
    let wrapped = |w: &Json| Wrapped::from_slices(&hex_of(&w["nonce"]), &hex_of(&w["ct"])).unwrap();
    let h = KeyHeader::new_signed(
        &k,
        Generation::new(c["generation"].as_u64().unwrap()).unwrap(),
        c["prev_key_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|id| KeyId::from_bytes(arr(id)))
            .collect(),
        KdfParams::from_file_values(KDF_ALG, 65536, 1, 1, &arr::<32>(&v["kdf"]["salt"])).unwrap(),
        arr(&v["recovery_salt"]),
        wrapped(&v["wrapped_by_password"]),
        wrapped(&v["wrapped_by_recovery"]),
    )
    .unwrap();
    (k, h)
}

#[test]
fn v8_header_mac_and_digest() {
    let v = vector("v08-header.json");
    for c in v["cases"].as_array().unwrap() {
        let (k, h) = v8_header(c);
        assert_eq!(hex::encode(h.mac_input(&VID).unwrap()), c["mac_input"]);
        assert_eq!(hex::encode(h.mac), c["mac"], "epoch {}", c["epoch"]);
        assert_eq!(hex::encode(h.digest(&VID).as_bytes()), c["digest"]);
        k.verify_header(&h).unwrap();
    }
}

#[test]
fn v8_header_unlocks_with_password_and_recovery() {
    let (_, h) = v8_header(&vector("v08-header.json")["cases"][0]);
    let pw = MasterPassword::new(secret_string(PW)).unwrap();
    let k = h.open_with_password(&VID, &pw).unwrap();
    assert_eq!(k.key_ref(), kr(1, KID1));
    k.vault_key().expose(|vk| assert_eq!(vk, &VK1));
    let rk = RecoveryPhrase::from_entropy_for_tests([0; 32]);
    let k = h.open_with_recovery(&VID, &rk).unwrap();
    k.vault_key().expose(|vk| assert_eq!(vk, &VK1));

    let wrong = RecoveryPhrase::from_entropy_for_tests([1; 32]);
    assert_eq!(
        h.open_with_recovery(&VID, &wrong).err(),
        Some(CoreError::UnlockFailed)
    );
}

// ---- V10, V11: 비밀 칸, 파일 참조 --------------------------------------------------------------

#[test]
fn v10_v11_seal_field() {
    let hashes = vector("v14-content-hash.json");
    for (file, value, hash_case) in [
        ("v10-secret-field.json", secret(PW), "secret"),
        (
            "v11-file-ref.json",
            FieldValue::File {
                blob_id: BID,
                size: 5,
            },
            "file",
        ),
    ] {
        let v = vector(file);
        let p: Vec<&str> = v["path"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        let ctx = Ctx::new(&p);
        let k = keys1();
        assert_eq!(hex::encode(ctx.get().aad(&k).unwrap()), v["aad"], "{file}");
        field_plaintext(&value)
            .unwrap()
            .expose(|pt| assert_eq!(hex::encode(pt), v["plaintext"]));

        let (sealed, hash) =
            with_nonce(arr(&v["nonce"]), || k.seal_field(&ctx.get(), &value)).unwrap();
        assert_eq!(hex::encode(sealed.ciphertext()), v["ct"], "{file}");
        assert_eq!(hash, hash_of(&case(&hashes, hash_case)["hash"]));

        match (k.open_field(&ctx.get(), &hash, &sealed).unwrap(), &value) {
            (FieldValue::Secret(s), FieldValue::Secret(_)) => s.expose(|s| assert_eq!(s, PW)),
            (FieldValue::File { blob_id, size }, FieldValue::File { .. }) => {
                assert_eq!((blob_id, size), (BID, 5));
            }
            _ => panic!("{file}: 모양이 바뀜"),
        }
    }
}

#[test]
fn seal_field_limits() {
    let k = keys1();
    let ctx = Ctx::new(&["note"]);
    // canon(value) = 17 + 4 + 글자 수. 1MiB까지 받습니다.
    let max = 1024 * 1024 - 21;
    assert!(k.seal_field(&ctx.get(), &secret(&"a".repeat(max))).is_ok());
    assert_eq!(
        k.seal_field(&ctx.get(), &secret(&"a".repeat(max + 1)))
            .err(),
        Some(CoreError::LimitExceeded(Limit::SecretFieldPlaintext))
    );
    let big = FieldValue::File {
        blob_id: BID,
        size: MAX_BLOB_PLAINTEXT as u64 + 1,
    };
    assert_eq!(
        k.seal_field(&ctx.get(), &big).err(),
        Some(CoreError::LimitExceeded(Limit::BlobPlaintext))
    );
}

// ---- V12: 블롭 ----------------------------------------------------------------------------

#[test]
fn v12_blob() {
    let v = vector("v12-blob.json");
    let k = keys1();
    let plain = SecretBytes::copy_from_slice(b"hello");
    let file = with_nonce(n(0x16), || k.seal_blob(&BID, &plain)).unwrap();
    assert_eq!(hex::encode(file.as_bytes()), v["file"]);
    assert_eq!(file.key_ref(), kr(1, KID1));

    let parsed = BlobFile::parse(hex_of(&v["file"])).unwrap();
    assert_eq!(parsed, file);
    let opened = k.open_blob(&BID, 5, &parsed).unwrap();
    assert_eq!(exposed(&opened), hex::encode(b"hello"));
}

#[test]
fn blob_limits() {
    let k = keys1();
    let big = SecretBytes::zeroed(MAX_BLOB_PLAINTEXT + 1);
    assert_eq!(
        k.seal_blob(&BID, &big).err(),
        Some(CoreError::LimitExceeded(Limit::BlobPlaintext))
    );
    let max = k
        .seal_blob(&BID, &SecretBytes::zeroed(MAX_BLOB_PLAINTEXT))
        .unwrap();
    assert_eq!(max.as_bytes().len(), MAX_BLOB_FILE);
    let mut bytes = max.into_bytes();
    assert!(BlobFile::parse(bytes.clone()).is_ok());
    bytes.push(0);
    assert_eq!(
        BlobFile::parse(bytes).err(),
        Some(CoreError::TooLarge {
            limit: MAX_BLOB_FILE as u64
        })
    );
    // 빈 첨부도 봉인하고 엽니다(머리 56 + 태그 16).
    let empty = k.seal_blob(&BID, &SecretBytes::zeroed(0)).unwrap();
    assert_eq!(empty.as_bytes().len(), 72);
    assert_eq!(k.open_blob(&BID, 0, &empty).unwrap().len(), 0);
    assert_eq!(
        BlobFile::parse(empty.as_bytes()[..71].to_vec()).err(),
        Some(CoreError::Malformed("blob.length"))
    );
}

// ---- V13: 옛 키 ---------------------------------------------------------------------------

#[test]
fn v13_legacy_key() {
    let v = vector("v13-legacy-key.json");
    let (old, cur) = (keys1(), keys2());
    let lk = with_nonce(n(0x17), || cur.seal_legacy(&old)).unwrap();
    assert_eq!(lk.key, kr(1, KID1));
    assert_eq!(hex::encode(lk.sealed.nonce), v["nonce"]);
    assert_eq!(hex::encode(lk.sealed.ct), v["ct"]);

    let opened = cur.open_legacy(&lk).unwrap();
    assert_eq!(opened.key_ref(), kr(1, KID1));
    opened.vault_key().expose(|vk| assert_eq!(vk, &VK1));
    let all = LegacyKeys::new(vec![lk]).unwrap();
    let opened = all.open(&cur, kr(1, KID1)).unwrap();
    opened.vault_key().expose(|vk| assert_eq!(vk, &VK1));

    // 옛 키 보관 키는 봉인한 키 세대의 것이라 다른 키 세대로는 열리지 않습니다.
    let third = keys(VID, 3, KID2B, VK2);
    assert_eq!(third.open_legacy(&lk).err(), Some(CoreError::SealAuth));
    assert_eq!(
        old.open_legacy(&lk).err(),
        Some(CoreError::Malformed("legacy_key"))
    );
    // 자리(옛 키 세대)를 바꾸면 열리지 않습니다.
    let moved = LegacyKey {
        key: kr(1, KID2B),
        ..lk
    };
    assert_eq!(cur.open_legacy(&moved).err(), Some(CoreError::SealAuth));
    // 같은 키 세대, 다른 볼트는 거부합니다.
    assert_eq!(
        cur.seal_legacy(&keys(VID, 2, KID2, VK1)).err(),
        Some(CoreError::Malformed("legacy_key"))
    );
    let other = VaultId::from_bytes([0xff; 16]);
    assert_eq!(
        cur.seal_legacy(&keys(other, 1, KID1, VK1)).err(),
        Some(CoreError::VaultMismatch)
    );
}

// ---- V14: 도트 해시 ------------------------------------------------------------------------

/// V14·V17의 사례 하나를 그 키 세대의 키로 처음부터 계산합니다.
fn hash_from_scratch(k: &VaultKeys, c: &Json) -> ContentHash {
    let raw = hex_of(&c["value"]);
    let Value::List(items) = canon::decode(&raw).unwrap() else {
        panic!("value 모양")
    };
    let field_path = || {
        let parts: Vec<&str> = c["path"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap())
            .collect();
        Ctx::new(&parts)
    };
    let seal = |v: FieldValue| {
        let ctx = field_path();
        k.seal_field(&ctx.get(), &v).unwrap().1
    };
    let public = |loc: Location, v: PublicValue<'_>| k.content_hasher().hash_public(&loc, &v);
    let title = || Location::Field {
        entry: EID,
        path: field_path().path,
    };
    match (c["name"].as_str().unwrap(), items.as_slice()) {
        ("secret", [_, Value::Text(s)]) => seal(secret(s)),
        ("file", _) => seal(FieldValue::File {
            blob_id: BID,
            size: 5,
        }),
        ("text", [_, Value::Text(s)]) => public(title(), PublicValue::Text(s)),
        ("kind", [_, Value::Text(s)]) => public(Location::Entry(EID), PublicValue::Kind(s)),
        ("tag", [_, Value::Text(s)]) => public(Location::Tag(EID), PublicValue::Tag(s)),
        ("tombstone", _) => public(Location::Tombstone(EID), PublicValue::Tombstone),
        (other, _) => panic!("{other}"),
    }
}

#[test]
fn v14_content_hash() {
    let v = vector("v14-content-hash.json");
    let k = keys1();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    let mut seen = Vec::new();
    for c in cases {
        let got = hash_from_scratch(&k, c);
        assert_eq!(got, hash_of(&c["hash"]), "{}", c["name"]);
        seen.push(got);
    }
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), 6);
}

// ---- V17: 키 교체가 처음부터 만든 해시와 같음 -------------------------------------------------------

#[test]
fn v17_rekey_matches_fresh_hashes() {
    let v17 = vector("v17-rekey.json");
    let v14 = vector("v14-content-hash.json");
    let (old, new) = (keys1(), keys2());
    let mut rk = Rekeyer::new(&old, &new).unwrap();
    assert_eq!((rk.from_key(), rk.to_key()), (kr(1, KID1), kr(2, KID2)));

    // VK2로 처음부터 만든 해시가 독립 구현의 값과 같습니다.
    for c in v17["cases"].as_array().unwrap() {
        assert_eq!(
            hash_from_scratch(&new, c),
            hash_of(&c["hash"]),
            "{}",
            c["name"]
        );
    }

    // 비밀 칸(V10)과 파일 참조(V11)를 다시 봉인합니다.
    for (file, name) in [
        ("v10-secret-field.json", "secret"),
        ("v11-file-ref.json", "file"),
    ] {
        let v = vector(file);
        let p = case(&v14, name)["path"][0].as_str().unwrap().to_owned();
        let loc = Location::Field {
            entry: EID,
            path: path(&[&p]),
        };
        let sealed = Sealed::from_parts(arr(&v["nonce"]), hex_of(&v["ct"])).unwrap();
        let (resealed, hash) = rk
            .reseal(&loc, (IID, 9), &hash_of(&case(&v14, name)["hash"]), &sealed)
            .unwrap();
        assert_eq!(hash, hash_of(&case(&v17, name)["hash"]), "{name}");
        assert_ne!(resealed.ciphertext(), sealed.ciphertext());

        // 연 평문으로 비교합니다(nonce가 달라 봉인은 비교하지 않음).
        let ctx = Ctx::new(&[&p]);
        let opened = new.open_field(&ctx.get(), &hash, &resealed).unwrap();
        let expect = old
            .open_field(&ctx.get(), &hash_of(&case(&v14, name)["hash"]), &sealed)
            .unwrap();
        match (opened, expect) {
            (FieldValue::Secret(a), FieldValue::Secret(b)) => {
                a.expose(|a| b.expose(|b| assert_eq!(a, b)));
            }
            (
                FieldValue::File {
                    blob_id: a,
                    size: x,
                },
                FieldValue::File {
                    blob_id: b,
                    size: y,
                },
            ) => {
                assert_eq!((a, x), (b, y));
            }
            _ => panic!("{name}: 모양이 바뀜"),
        }
        // 옛 키 세대로는 새 봉인이 열리지 않습니다.
        assert!(old.open_field(&ctx.get(), &hash, &resealed).is_err());
    }

    // 공개 값은 해시만 다시 계산합니다.
    for (name, value, loc) in [
        (
            "text",
            PublicValue::Text("Example"),
            Location::Field {
                entry: EID,
                path: path(&["title"]),
            },
        ),
        ("kind", PublicValue::Kind("login"), Location::Entry(EID)),
        ("tag", PublicValue::Tag("dev"), Location::Tag(EID)),
        (
            "tombstone",
            PublicValue::Tombstone,
            Location::Tombstone(EID),
        ),
    ] {
        assert_eq!(
            rk.rehash_public(&loc, &value),
            hash_of(&case(&v17, name)["hash"]),
            "{name}"
        );
    }
}

// ---- 공개 값·칸 경로 인코딩 덮기 ----------------------------

/// `content_hash`가 원소마다 인코딩해 덮는 앞 세 원소(라벨, 볼트 ID, 자리)의 길이.
fn content_hash_head_len(loc: &Location) -> usize {
    [
        Value::Text("passvault/v1/content-hash"),
        Value::Bytes(VID.as_bytes()),
        loc.to_canon(),
    ]
    .iter()
    .map(|v| v.encoded_len().unwrap())
    .sum()
}

#[test]
fn public_hash_wipes_value_and_location_encodings() {
    let k = keys1();
    let env = Location::Field {
        entry: EID,
        path: path(&["env", "API_KEY"]),
    };
    let tag = Location::Tag(EID);
    for (loc, value) in [
        (&env, PublicValue::Text("dev@example.com")),
        (&tag, PublicValue::Tag("work")),
    ] {
        let (wiped, hash) = probe::during(|| k.content_hasher().hash_public(loc, &value));
        // 공개 값 평문 인코딩 하나와 자리(칸 경로 포함) 인코딩을 모두 덮습니다.
        let value_len = value.to_canon().encoded_len().unwrap();
        assert_eq!(wiped, content_hash_head_len(loc) + value_len);
        // 덮기는 HMAC에 넣은 뒤라 해시 값을 바꾸지 않습니다(값은 V14가 확인).
        assert_eq!(hash, k.content_hasher().hash_public(loc, &value));
    }
    // 칸 경로 `["env", "API_KEY"]`의 인코딩 `LIST[TEXT "env", TEXT "API_KEY"]` 25바이트가 자리 안에 있습니다.
    assert_eq!(
        content_hash_head_len(&env) - content_hash_head_len(&Location::Entry(EID)),
        25
    );
}

#[test]
fn field_aad_and_rekey_wipe_their_encodings() {
    let (old, new) = (keys1(), keys2());
    let ctx = Ctx::new(&["env", "API_KEY"]);
    let loc = ctx.get().location();
    let aad_len = ctx.get().aad(&old).unwrap().len();
    let per_hash = content_hash_head_len(&loc);

    // 봉인: 칸 경로가 든 AAD와 내용 해시의 앞 세 원소(비밀 평문은 비밀 버퍼에만 있음).
    let secret = FieldValue::Secret(secret_string("correct horse battery"));
    let (wiped, (sealed, hash)) = probe::during(|| old.seal_field(&ctx.get(), &secret).unwrap());
    assert_eq!(wiped, aad_len + per_hash);

    // 열기도 같습니다.
    let (wiped, opened) = probe::during(|| old.open_field(&ctx.get(), &hash, &sealed));
    assert!(opened.is_ok());
    assert_eq!(wiped, aad_len + per_hash);

    // 키 교체: 다시 봉인은 열기와 봉인을 한 번씩, 공개 값은 해시 한 번만큼 덮습니다.
    let mut rk = Rekeyer::new(&old, &new).unwrap();
    let (wiped, resealed) = probe::during(|| rk.reseal(&loc, (IID, 9), &hash, &sealed));
    assert!(resealed.is_ok());
    assert_eq!(wiped, 2 * (aad_len + per_hash));
    let title = Location::Field {
        entry: EID,
        path: path(&["title"]),
    };
    let value = PublicValue::Text("Example Service");
    let (wiped, _) = probe::during(|| rk.rehash_public(&title, &value));
    assert_eq!(
        wiped,
        content_hash_head_len(&title) + value.to_canon().encoded_len().unwrap()
    );
}

#[test]
fn hkdf_info_is_wiped() {
    // 볼트 키 하나에서 파생 키 여덟 개를 만들며 `info`(V2)를 하나씩 덮습니다.
    let (wiped, _) = probe::during(keys1);
    let infos: usize = Purpose::ALL
        .iter()
        .map(|&p| derive_info(p, kr(1, KID1)).unwrap().len())
        .sum();
    assert_eq!(wiped, infos);
}

#[test]
fn rekeyer_rejects() {
    let (old, new) = (keys1(), keys2());
    assert_eq!(
        Rekeyer::new(&old, &keys1()).err(),
        Some(CoreError::Malformed("rekey"))
    );
    let other = keys(VaultId::from_bytes([0xff; 16]), 2, KID2, VK2);
    assert_eq!(
        Rekeyer::new(&old, &other).err(),
        Some(CoreError::VaultMismatch)
    );

    assert_eq!(
        crate::protected::fail_new_slots(|| Rekeyer::new(&old, &new)).err(),
        Some(CoreError::OutOfMemory)
    );

    let mut rk = Rekeyer::new(&old, &new).unwrap();
    let (sealed, hash) = v10_sealed();
    let loc = Location::Field {
        entry: EID,
        path: path(&["password"]),
    };
    // 옛 해시가 다르거나, 자리·도트가 다르거나, 칸이 아니면 SealAuth입니다.
    let wrong = ContentHash::from_bytes([0; 32]);
    assert_eq!(
        rk.reseal(&loc, (IID, 9), &wrong, &sealed).err(),
        Some(RekeyError::SealAuth)
    );
    assert_eq!(
        rk.reseal(&loc, (IID, 10), &hash, &sealed).err(),
        Some(RekeyError::SealAuth)
    );
    assert_eq!(
        rk.reseal(&Location::Entry(EID), (IID, 9), &hash, &sealed)
            .err(),
        Some(RekeyError::SealAuth)
    );
    assert_eq!(
        rk.reseal(&loc, (IID, 0), &hash, &sealed).err(),
        Some(RekeyError::LimitExceeded(SharedLimit::SafeInteger))
    );
    assert!(rk.reseal(&loc, (IID, 9), &hash, &sealed).is_ok());
}

// ---- AAD 값을 하나씩 바꿈 ---------------------------------------------------------------

#[test]
fn n1_field_aad_tamper() {
    let (sealed, hash) = v10_sealed();
    let base = Ctx::new(&["password"]);
    let k = keys1();
    assert!(k.open_field(&base.get(), &hash, &sealed).is_ok());

    let other_vid = VaultId::from_bytes([0xa1; 16]);
    for (name, k) in [
        ("vault_id", keys(other_vid, 1, KID1, VK1)),
        ("epoch", keys(VID, 2, KID1, VK1)),
        ("key_id", keys(VID, 1, KID2, VK1)),
    ] {
        assert_eq!(
            k.open_field(&base.get(), &hash, &sealed).err(),
            Some(CoreError::SealAuth),
            "{name}"
        );
    }
    let ctxs = [
        (
            "entry_id",
            Ctx {
                entry: EntryId::from_bytes(run(0xb1)),
                ..Ctx::new(&["password"])
            },
        ),
        ("path", Ctx::new(&["env", "password"])),
        (
            "dot_install",
            Ctx {
                install: InstallId::from_bytes(run(0xd0)),
                ..Ctx::new(&["password"])
            },
        ),
        (
            "dot_counter",
            Ctx {
                counter: 10,
                ..Ctx::new(&["password"])
            },
        ),
    ];
    for (name, ctx) in ctxs {
        assert_eq!(
            k.open_field(&ctx.get(), &hash, &sealed).err(),
            Some(CoreError::SealAuth),
            "{name}"
        );
    }
}

// ---- 비밀 칸 암호문을 다른 자리로 옮김 ----------------------------------------------------------

#[test]
fn n2_field_ciphertext_moved() {
    let (sealed, _) = v10_sealed();
    let k = keys1();
    let (_, h) = v8_header(&vector("v08-header.json")["cases"][0]);

    // body 자리
    assert_eq!(
        k.open_body(1, &h.digest(&VID), sealed.nonce(), sealed.ciphertext())
            .err(),
        Some(CoreError::BodyAuth)
    );
    // blob 자리(같은 키 세대 머리, 같은 nonce)
    let mut bytes = b"PVBLOB\x00\x01".to_vec();
    bytes.extend(1u64.to_be_bytes());
    bytes.extend(KID1.as_bytes());
    bytes.extend(sealed.nonce());
    bytes.extend(sealed.ciphertext());
    let blob = BlobFile::parse(bytes).unwrap();
    let size = (sealed.ciphertext().len() - 16) as u64;
    assert_eq!(
        k.open_blob(&BID, size, &blob).err(),
        Some(CoreError::SealAuth)
    );
    // legacy-key 자리: 옛 키 보관은 정확히 48바이트라 붙일 수 없고, 앞 48바이트를 붙여도 열리지 않습니다.
    assert_eq!(
        Wrapped::from_slices(sealed.nonce(), sealed.ciphertext()).err(),
        Some(CoreError::Malformed("wrap.ct"))
    );
    let cut = LegacyKey {
        key: kr(1, KID2B),
        sealed: Wrapped::from_slices(sealed.nonce(), &sealed.ciphertext()[..48]).unwrap(),
    };
    assert_eq!(k.open_legacy(&cut).err(), Some(CoreError::SealAuth));
}

// ---- 본문 봉인(볼트 파일이 쓰는 부품) -------------------------------------------------------------------

#[test]
fn body_round_trip_and_header_binding() {
    let k = keys1();
    let cases = vector("v08-header.json");
    let (_, h) = v8_header(&cases["cases"][0]);
    let body = SecretBytes::copy_from_slice(br#"{"min_app_version":"1.0.0"}"#);
    let (nonce, ct) = k.seal_body(1, &h.digest(&VID), &body).unwrap();
    let opened = k.open_body(1, &h.digest(&VID), &nonce, &ct).unwrap();
    assert_eq!(exposed(&opened), exposed(&body));

    // 다른 헤더(다른 generation), 다른 포맷 버전과는 짝이 맞지 않습니다.
    let mut h2 = h.clone();
    h2.generation = Generation::new(2).unwrap();
    h2.mac = k.header_mac(&h2).unwrap();
    assert_eq!(
        k.open_body(1, &h2.digest(&VID), &nonce, &ct).err(),
        Some(CoreError::BodyAuth)
    );
    assert_eq!(
        k.open_body(2, &h.digest(&VID), &nonce, &ct).err(),
        Some(CoreError::BodyAuth)
    );
}

// ---- 헤더 값을 하나씩 바꾸고 엶 -----------------------------------------------------------------

/// 낮은 KDF 설정(test-params)으로 만든 (1, KID1) 헤더.
fn test_header() -> (VaultKeys, KeyHeader, MasterPassword, RecoveryPhrase) {
    let k = keys1();
    let pw = MasterPassword::new(secret_string(PW)).unwrap();
    let rk = RecoveryPhrase::from_entropy_for_tests([0; 32]);
    let kdf = KdfParams::insecure_for_tests(SALT);
    let wp = k.wrap_password(&pw, &kdf).unwrap();
    let wr = k.wrap_recovery(&rk, &RSALT).unwrap();
    let h = KeyHeader::new_signed(&k, Generation::FIRST, Vec::new(), kdf, RSALT, wp, wr).unwrap();
    (k, h, pw, rk)
}

/// 헤더 값 바꾸기: (이름, 볼트 ID, 바꾼 헤더).
fn n4_mutations(h: &KeyHeader) -> Vec<(&'static str, VaultId, KeyHeader)> {
    let flip = |mut w: Wrapped, ct: bool| {
        if ct {
            w.ct[0] ^= 1;
        } else {
            w.nonce[0] ^= 1;
        }
        w
    };
    let with = |f: &dyn Fn(&mut KeyHeader)| {
        let mut m = h.clone();
        f(&mut m);
        m
    };
    vec![
        ("vault_id", VaultId::from_bytes([0xa1; 16]), h.clone()),
        (
            // 구조 검사를 통과하도록 prev_key_ids 길이도 맞춥니다.
            "epoch",
            VID,
            with(&|m| {
                m.epoch = Epoch::new(2).unwrap();
                m.prev_key_ids = vec![KID2B];
            }),
        ),
        ("key_id", VID, with(&|m| m.key_id = KID2)),
        (
            "kdf.salt",
            VID,
            with(&|m| m.kdf = KdfParams::insecure_for_tests([0x41; 32])),
        ),
        (
            "kdf.cost",
            VID,
            with(&|m| m.kdf = KdfParams::from_file_values(KDF_ALG, 65536, 1, 1, &SALT).unwrap()),
        ),
        (
            "wrapped_by_password.nonce",
            VID,
            with(&|m| m.wrapped_by_password = flip(m.wrapped_by_password, false)),
        ),
        (
            "wrapped_by_password.ct",
            VID,
            with(&|m| m.wrapped_by_password = flip(m.wrapped_by_password, true)),
        ),
        (
            "generation",
            VID,
            with(&|m| m.generation = Generation::new(2).unwrap()),
        ),
        ("recovery_salt", VID, with(&|m| m.recovery_salt[0] ^= 1)),
        (
            "wrapped_by_recovery.nonce",
            VID,
            with(&|m| m.wrapped_by_recovery = flip(m.wrapped_by_recovery, false)),
        ),
        (
            "wrapped_by_recovery.ct",
            VID,
            with(&|m| m.wrapped_by_recovery = flip(m.wrapped_by_recovery, true)),
        ),
        ("mac", VID, with(&|m| m.mac[31] ^= 1)),
    ]
}

#[test]
fn n4_header_tamper() {
    let (_, h, pw, rk) = test_header();
    let by_password = |m: &KeyHeader, vid: &VaultId| m.open_with_password(vid, &pw).err();
    let by_recovery = |m: &KeyHeader, vid: &VaultId| m.open_with_recovery(vid, &rk).err();
    type Open<'a> = &'a dyn Fn(&KeyHeader, &VaultId) -> Option<CoreError>;
    let cases: [(&str, Open<'_>, &[&str]); 2] = [
        (
            "비밀번호",
            &by_password,
            &[
                "vault_id",
                "epoch",
                "key_id",
                "kdf.salt",
                "kdf.cost",
                "wrapped_by_password.nonce",
                "wrapped_by_password.ct",
            ],
        ),
        (
            "복구 키",
            &by_recovery,
            &[
                "vault_id",
                "recovery_salt",
                "epoch",
                "key_id",
                "wrapped_by_recovery.nonce",
                "wrapped_by_recovery.ct",
            ],
        ),
    ];
    for (how, open, unlock_failed) in cases {
        assert_eq!(open(&h, &VID), None, "{how}");
        for (name, vid, m) in n4_mutations(&h) {
            let want = if unlock_failed.contains(&name) {
                CoreError::UnlockFailed
            } else {
                CoreError::HeaderAuth
            };
            assert_eq!(open(&m, &vid), Some(want), "{how}: {name}");
        }
    }
}

// ---- 블롭 파일 변조 -------------------------------------------------------------------------

#[test]
fn n10_blob_tamper() {
    let v = vector("v12-blob.json");
    let file = hex_of(&v["file"]);
    let k = keys1();
    let edit = |at: usize, b: u8| {
        let mut f = file.clone();
        f[at] = b;
        f
    };

    // epoch 칸(8..16): 다른 키 세대를 가리키므로 이 키로 열지 않습니다.
    let epoch2 = BlobFile::parse(edit(15, 2)).unwrap();
    assert_eq!(epoch2.key_ref(), kr(2, KID1));
    assert_eq!(
        k.open_blob(&BID, 5, &epoch2).err(),
        Some(CoreError::UnknownKey)
    );
    // 그 키 세대의 키가 있어도(같은 볼트 키) AAD와 파생 키가 달라 열리지 않습니다.
    let k_e2 = keys(VID, 2, KID1, VK1);
    assert_eq!(
        k_e2.open_blob(&BID, 5, &epoch2).err(),
        Some(CoreError::SealAuth)
    );
    // key_id 칸(16..32)
    let kid = BlobFile::parse(edit(16, 0x80)).unwrap();
    assert_eq!(
        k.open_blob(&BID, 5, &kid).err(),
        Some(CoreError::UnknownKey)
    );
    let k_kid = keys(VID, 1, kid.key_ref().key_id, VK1);
    assert_eq!(
        k_kid.open_blob(&BID, 5, &kid).err(),
        Some(CoreError::SealAuth)
    );
    // magic
    assert_eq!(
        BlobFile::parse(edit(0, b'X')).err(),
        Some(CoreError::Malformed("blob.magic"))
    );
    assert_eq!(
        BlobFile::parse(edit(7, 2)).err(),
        Some(CoreError::Malformed("blob.magic"))
    );
    // 다른 블롭 ID로 이름을 바꿈(AAD의 blob_id는 본문의 참조에서 옴)
    let good = BlobFile::parse(file.clone()).unwrap();
    let other = BlobId::from_bytes(run(0xe1));
    assert_eq!(
        k.open_blob(&other, 5, &good).err(),
        Some(CoreError::SealAuth)
    );
    // 참조 size ≠ 실제 길이
    for size in [0, 4, 6, u64::MAX] {
        assert_eq!(
            k.open_blob(&BID, size, &good).err(),
            Some(CoreError::BlobSize)
        );
    }
    // nonce·암호문 변조
    for at in [32, 55, 56, file.len() - 1] {
        let f = BlobFile::parse(edit(at, file[at] ^ 1)).unwrap();
        assert_eq!(
            k.open_blob(&BID, 5, &f).err(),
            Some(CoreError::SealAuth),
            "{at}"
        );
    }
}

// ---- legacy_keys 개수, 모르는 키 세대 -------------------------------------------------------

#[test]
fn n16_legacy_limit_and_unknown_key() {
    let cur = keys(VID, 6, KID2, VK2);
    let lks: Vec<LegacyKey> = (1..=5u8)
        .map(|e| {
            let old = keys(VID, u64::from(e), KeyId::from_bytes([e; 16]), VK1);
            cur.seal_legacy(&old).unwrap()
        })
        .collect();
    assert_eq!(
        LegacyKeys::new(lks.clone()).err(),
        Some(CoreError::LimitExceeded(Limit::LegacyKeys))
    );
    let four = LegacyKeys::new(lks[..4].to_vec()).unwrap();
    assert_eq!(four.as_slice().len(), 4);
    assert!(four.open(&cur, kr(1, KeyId::from_bytes([1; 16]))).is_ok());
    // 보관하지 않은(유예가 끝난, 모르는) 키 세대
    assert_eq!(
        four.open(&cur, kr(5, KeyId::from_bytes([5; 16]))).err(),
        Some(CoreError::UnknownKey)
    );
    assert_eq!(
        four.open(&cur, kr(2, KeyId::from_bytes([1; 16]))).err(),
        Some(CoreError::UnknownKey)
    );
    // 같은 옛 key_id가 둘
    assert_eq!(
        LegacyKeys::new(vec![lks[0], lks[0]]).err(),
        Some(CoreError::Malformed("legacy_keys"))
    );

    // 모르는 키 세대의 블롭, (2, KID2B) 블롭을 (2, KID2) 기기가 엶
    let b = keys(VID, 2, KID2B, VK1)
        .seal_blob(&BID, &SecretBytes::zeroed(3))
        .unwrap();
    assert_eq!(
        keys2().open_blob(&BID, 3, &b).err(),
        Some(CoreError::UnknownKey)
    );
    assert_eq!(
        keys1().open_blob(&BID, 3, &b).err(),
        Some(CoreError::UnknownKey)
    );
}

// ---- 길이와 범위 ------------------------------------------------------------------------

#[test]
fn n17_lengths_and_ranges() {
    assert!(Sealed::from_parts([0; 24], vec![0; 15]).is_err());
    assert!(Sealed::from_parts([0; 24], vec![0; 16]).is_ok());
    for len in [23, 25] {
        assert_eq!(
            Wrapped::from_slices(&vec![0; len], &[0; 48]).err(),
            Some(CoreError::Malformed("wrap.nonce"))
        );
    }
    for len in [47, 49] {
        assert_eq!(
            Wrapped::from_slices(&[0; 24], &vec![0; len]).err(),
            Some(CoreError::Malformed("wrap.ct"))
        );
    }
    for bad in [0, 1u64 << 53] {
        assert!(Epoch::new(bad).is_err());
        assert!(Generation::new(bad).is_err());
        let ctx = Ctx {
            counter: bad,
            ..Ctx::new(&["password"])
        };
        assert_eq!(
            keys1().seal_field(&ctx.get(), &secret(PW)).err(),
            Some(CoreError::LimitExceeded(Limit::Shared(
                SharedLimit::SafeInteger
            )))
        );
        // 블롭 머리의 epoch
        let mut f = hex_of(&vector("v12-blob.json")["file"]);
        f[8..16].copy_from_slice(&bad.to_be_bytes());
        assert_eq!(
            BlobFile::parse(f).err(),
            Some(CoreError::LimitExceeded(Limit::Shared(
                SharedLimit::SafeInteger
            )))
        );
    }
}

// ---- 비밀 칸 평문의 모양, 엄격성, 내용 해시 ---------------------------------------------------

/// 임의 평문을 V10 문맥으로 봉인하고, 그 평문의 내용 해시와 함께 돌려줍니다.
fn seal_raw(k: &VaultKeys, ctx: &Ctx, pt: &[u8]) -> (Sealed, ContentHash) {
    let aad = ctx.get().aad(k).unwrap();
    let nonce = [7; 24];
    let ct = k
        .key(Purpose::Field)
        .expose(|key| aead_seal(&[], key, &nonce, &aad, pt))
        .unwrap();
    let hash = content_hash(k, &ctx.get().location(), pt);
    (Sealed::from_parts(nonce, ct).unwrap(), hash)
}

#[test]
fn n18_plaintext_shape_and_hash() {
    let k = keys1();
    let ctx = Ctx::new(&["password"]);
    let enc = |v: Value<'_>| v.encode().unwrap();
    let text = |s| Value::Text(s);
    let id = BID;

    let mut bad: Vec<(&str, Vec<u8>)> = vec![
        ("text 종류", enc(Value::List(vec![text("text"), text(PW)]))),
        (
            "kind 종류",
            enc(Value::List(vec![text("kind"), text("login")])),
        ),
        (
            "원소 셋",
            enc(Value::List(vec![text("secret"), text(PW), text("x")])),
        ),
        ("원소 하나", enc(Value::List(vec![text("secret")]))),
        (
            "내용이 BYTES",
            enc(Value::List(vec![text("secret"), Value::Bytes(b"x")])),
        ),
        ("바깥이 MAP", enc(Value::Map(vec![("secret", text(PW))]))),
        (
            "file의 size가 TEXT",
            enc(Value::List(vec![
                text("file"),
                Value::Map(vec![
                    ("blob_id", Value::Bytes(id.as_bytes())),
                    ("size", text("5")),
                ]),
            ])),
        ),
        (
            "file의 blob_id가 15바이트",
            enc(Value::List(vec![
                text("file"),
                Value::Map(vec![
                    ("blob_id", Value::Bytes(&id.as_bytes()[..15])),
                    ("size", Value::Uint(5)),
                ]),
            ])),
        ),
        (
            "file의 size가 20MiB 초과",
            enc(Value::List(vec![
                text("file"),
                Value::Map(vec![
                    ("blob_id", Value::Bytes(id.as_bytes())),
                    ("size", Value::Uint(MAX_BLOB_PLAINTEXT as u64 + 1)),
                ]),
            ])),
        ),
        (
            "file에 키가 더 있음",
            enc(Value::List(vec![
                text("file"),
                Value::Map(vec![
                    ("blob_id", Value::Bytes(id.as_bytes())),
                    ("name", text("x")),
                    ("size", Value::Uint(5)),
                ]),
            ])),
        ),
        (
            "file의 내용이 SET",
            enc(Value::List(vec![
                text("file"),
                Value::Set(vec![Value::Bytes(id.as_bytes()), Value::Uint(5)]),
            ])),
        ),
        (
            "secret의 내용이 SET",
            enc(Value::List(vec![
                text("secret"),
                Value::Set(vec![text(PW)]),
            ])),
        ),
    ];
    // 엄격성 위반: 끝에 남는 바이트, 길이 초과, 잘못된 UTF-8, 정렬 안 된 MAP 키.
    let good = field_plaintext(&secret(PW)).unwrap().expose(<[u8]>::to_vec);
    let mut trailing = good.clone();
    trailing.push(0);
    bad.push(("끝에 남는 바이트", trailing));
    let mut long = good.clone();
    long[20] += 1;
    bad.push(("길이 초과", long));
    let mut utf8 = good.clone();
    utf8[21] = 0xff;
    bad.push(("잘못된 UTF-8", utf8));
    let file = field_plaintext(&FieldValue::File {
        blob_id: id,
        size: 5,
    })
    .unwrap()
    .expose(<[u8]>::to_vec);
    let mut unsorted = file[..14].to_vec();
    unsorted.extend(&file[14..19]); // MAP 머리
    unsorted.extend(&file[52..70]); // "size" 먼저
    unsorted.extend(&file[19..52]); // 그다음 "blob_id"
    assert_eq!(unsorted.len(), file.len());
    bad.push(("정렬 안 된 MAP 키", unsorted));

    for (name, pt) in &bad {
        assert!(parse_plaintext(pt).is_none(), "{name}");
        let (sealed, hash) = seal_raw(&k, &ctx, pt);
        assert_eq!(
            k.open_field(&ctx.get(), &hash, &sealed).err(),
            Some(CoreError::SealAuth),
            "{name}"
        );
    }

    // 모양은 맞지만 내용 해시가 다름: 다른 값의 해시, 다른 자리의 해시.
    let (sealed, hash) = seal_raw(&k, &ctx, &good);
    assert!(k.open_field(&ctx.get(), &hash, &sealed).is_ok());
    let (_, other) = k
        .seal_field(&ctx.get(), &secret("test-secret-0002"))
        .unwrap();
    assert_eq!(
        k.open_field(&ctx.get(), &other, &sealed).err(),
        Some(CoreError::SealAuth)
    );
    let elsewhere = content_hash(&k, &Location::Entry(EID), &good);
    assert_eq!(
        k.open_field(&ctx.get(), &elsewhere, &sealed).err(),
        Some(CoreError::SealAuth)
    );
}

// ---- 같은 키 세대의 복구 wrap 불변식 ------------------------------------------------------------

#[test]
fn n20_header_invariant() {
    let (k, h, pw, rk) = test_header();
    // generation만 다르고 MAC이 맞으면 받습니다.
    let mut next = h.clone();
    next.generation = Generation::new(2).unwrap();
    next.wrapped_by_password = k.wrap_password(&pw, &h.kdf).unwrap();
    next.mac = k.header_mac(&next).unwrap();
    k.verify_header(&next).unwrap();
    KeyHeader::check_same_generation(&h, &next).unwrap();

    // MAC이 맞아도 recovery_salt나 wrapped_by_recovery가 다르면 HeaderInvariant입니다.
    let mut salt = next.clone();
    salt.recovery_salt = [0x61; 32];
    salt.wrapped_by_recovery = k.wrap_recovery(&rk, &salt.recovery_salt).unwrap();
    salt.mac = k.header_mac(&salt).unwrap();
    let mut wrap = next.clone();
    wrap.wrapped_by_recovery = k.wrap_recovery(&rk, &RSALT).unwrap();
    wrap.mac = k.header_mac(&wrap).unwrap();
    for changed in [&salt, &wrap] {
        k.verify_header(changed).unwrap();
        assert_eq!(
            KeyHeader::check_same_generation(&h, changed).err(),
            Some(CoreError::HeaderInvariant)
        );
    }

    // 다른 키 세대면 불변식과 무관하고, 그 헤더의 MAC은 이 키로 검증하지 않습니다(UnknownKey).
    let mut other_gen = next.clone();
    other_gen.key_id = KID2B;
    KeyHeader::check_same_generation(&h, &other_gen).unwrap();
    assert_eq!(
        k.verify_header(&other_gen).err(),
        Some(CoreError::UnknownKey)
    );
    assert_eq!(
        keys2().verify_header(&next).err(),
        Some(CoreError::UnknownKey)
    );
    // MAC이 맞지 않으면 HeaderAuth입니다.
    let mut forged = next.clone();
    forged.generation = Generation::new(9).unwrap();
    assert_eq!(k.verify_header(&forged).err(), Some(CoreError::HeaderAuth));
}

// ---- prev_key_ids ------------------------------------------------------------------

#[test]
fn n23_prev_key_ids() {
    let cases = vector("v08-header.json");
    let (k2, h2) = v8_header(&cases["cases"][1]);
    assert_eq!(h2.prev_key_ids, vec![KID1]);
    h2.check_structure().unwrap();

    // 원소 하나를 바꿈(MAC 그대로): 구조는 맞고 MAC이 잡습니다.
    let mut swapped = h2.clone();
    swapped.prev_key_ids = vec![KID2B];
    swapped.check_structure().unwrap();
    assert_eq!(
        k2.verify_header(&swapped).err(),
        Some(CoreError::HeaderAuth)
    );

    // 구조 위반은 KDF 전에 Malformed입니다.
    let malformed = Some(CoreError::Malformed("key_header.prev_key_ids"));
    let mut variants = Vec::new();
    let mut long = h2.clone();
    long.prev_key_ids = vec![KID1, KID2B];
    variants.push(("길이 2", long));
    let mut empty = h2.clone();
    empty.prev_key_ids.clear();
    variants.push(("길이 0", empty));
    let mut dup = h2.clone();
    dup.epoch = Epoch::new(3).unwrap();
    dup.prev_key_ids = vec![KID1, KID1];
    variants.push(("중복", dup));
    let mut own = h2.clone();
    own.prev_key_ids = vec![KID2];
    variants.push(("key_id와 같음", own));
    let mut first = h2.clone();
    first.epoch = Epoch::FIRST;
    variants.push(("epoch 1인데 비어 있지 않음", first));

    let pw = MasterPassword::new(secret_string(PW)).unwrap();
    for (name, h) in variants {
        assert_eq!(h.check_structure().err(), malformed, "{name}");
        let before = hook::argon2_calls();
        assert_eq!(h.open_with_password(&VID, &pw).err(), malformed, "{name}");
        assert_eq!(hook::argon2_calls(), before, "{name}: Argon2 전에 거부");
    }

    // 16개에서 멈춥니다: epoch 18이면 정확히 16개.
    let k18 = keys(VID, 18, KID2, VK2);
    let ids: Vec<KeyId> = (0..16u8).map(|i| KeyId::from_bytes([i + 1; 16])).collect();
    let (_, h, _, _) = test_header();
    let h18 = KeyHeader::new_signed(
        &k18,
        Generation::FIRST,
        ids.clone(),
        h.kdf.clone(),
        RSALT,
        h.wrapped_by_password,
        h.wrapped_by_recovery,
    )
    .unwrap();
    assert_eq!(h18.prev_key_ids.len(), 16);
    let mut seventeen = ids;
    seventeen.push(KID1);
    assert_eq!(
        KeyHeader::new_signed(
            &k18,
            Generation::FIRST,
            seventeen,
            h.kdf.clone(),
            RSALT,
            h.wrapped_by_password,
            h.wrapped_by_recovery,
        )
        .err(),
        malformed
    );
}

// ---- 핸들과 키 묶음 -----------------------------------------------------------------------

#[test]
fn vault_keys_derive_v3_keys() {
    let v = vector("v03-derived-keys.json");
    for c in v["cases"].as_array().unwrap() {
        let k = keys(
            VID,
            c["epoch"].as_u64().unwrap(),
            KeyId::from_bytes(arr(&c["key_id"])),
            arr(&c["vault_key"]),
        );
        for p in Purpose::ALL {
            let got = k.key(p).expose(|b| hex::encode(b));
            assert_eq!(got, c["keys"][p.label()].as_str().unwrap(), "{}", p.label());
        }
        assert_eq!(
            crate::protected::fail_new_slots(|| k.duplicate()).err(),
            Some(CoreError::OutOfMemory)
        );
        let dup = k.duplicate().unwrap();
        assert_eq!(dup.key_ref(), k.key_ref());
        assert_eq!(
            dup.key(Purpose::Field).expose(|a| *a),
            k.key(Purpose::Field).expose(|a| *a)
        );
    }
    let a = VaultKeys::generate(VID, kr(1, KID1)).unwrap();
    let b = VaultKeys::generate(VID, kr(1, KID1)).unwrap();
    assert_ne!(a.vault_key().expose(|k| *k), b.vault_key().expose(|k| *k));
}

#[test]
fn random_nonce_without_override() {
    let k = keys1();
    let ctx = Ctx::new(&["password"]);
    let (a, ha) = k.seal_field(&ctx.get(), &secret(PW)).unwrap();
    let (b, hb) = k.seal_field(&ctx.get(), &secret(PW)).unwrap();
    assert_ne!(a.nonce(), b.nonce());
    assert_eq!(ha, hb, "같은 자리·값이면 같은 내용 해시");
    // with_nonce가 끝나면 다시 난수입니다.
    let (c, _) = with_nonce(n(1), || k.seal_field(&ctx.get(), &secret(PW))).unwrap();
    assert_eq!(c.nonce(), &n(1));
    let (d, _) = k.seal_field(&ctx.get(), &secret(PW)).unwrap();
    assert_ne!(d.nonce(), &n(1));
}
