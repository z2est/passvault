//! 테스트 공용: 가짜 해시 핸들, 가짜 봉인, ID.
//!
//! 실제 키로 봉인하는 시나리오는 `crates/crdt-scenarios/tests/scenarios/`에 있습니다. 여기의 해시와 봉인은
//! 결정적인 가짜이고 암호 성질이 없습니다.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 도우미, 테스트 파일마다 쓰는 함수가 다름"
)]

use passvault_crdt::{Dot, EntryKind, VaultBody, paths};
use passvault_types::body::SettingsRecord;
use passvault_types::canon::Value;
use passvault_types::{
    AppVersion, ContentHash, ContentHashing, EntryId, Epoch, FieldPath, FieldRekey, InstallId,
    KeyId, KeyRef, Location, PublicValue, RekeyError, Sealed, StateHash, StateHashing,
};

/// `canon(LIST[location, value])`를 FNV-1a 네 갈래로 32바이트로 늘린 가짜 내용 해시.
pub struct FakeHasher;

fn fake_hash(bytes: &[u8]) -> ContentHash {
    let mut out = [0u8; 32];
    for (lane, chunk) in out.chunks_mut(8).enumerate() {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ (lane as u64);
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        chunk.copy_from_slice(&h.to_be_bytes());
    }
    ContentHash::from_bytes(out)
}

impl ContentHashing for FakeHasher {
    fn hash_public(&self, loc: &Location, v: &PublicValue<'_>) -> ContentHash {
        let input = Value::List(vec![loc.to_canon(), v.to_canon()]);
        fake_hash(&input.encode().unwrap())
    }
}

/// 비밀 값 `secret`을 그 칸과 도트로 "봉인"한 가짜 값과 그 내용 해시.
pub fn fake_seal(
    entry: &EntryId,
    path: &FieldPath,
    dot: Dot,
    secret: &str,
) -> (Sealed, ContentHash) {
    let loc = Location::Field {
        entry: *entry,
        path: path.clone(),
    };
    let hash = fake_hash(
        &Value::List(vec![loc.to_canon(), secret_value(secret)])
            .encode()
            .unwrap(),
    );
    let mut nonce = [0u8; 24];
    nonce[..16].copy_from_slice(dot.install().as_bytes());
    nonce[16..].copy_from_slice(&dot.counter().to_be_bytes());
    (Sealed::from_parts(nonce, fake_ct(secret)).unwrap(), hash)
}

/// `fake_seal`의 암호문: 평문 바이트 ‖ 0 16바이트.
pub fn fake_ct(secret: &str) -> Vec<u8> {
    let mut ct = secret.as_bytes().to_vec();
    ct.extend_from_slice(&[0u8; 16]);
    ct
}

pub fn install(n: u8) -> InstallId {
    InstallId::from_bytes([0xa0 | n; 16])
}

pub fn entry_id(n: u8) -> EntryId {
    let mut b = [0xb0; 16];
    b[15] = n;
    EntryId::from_bytes(b)
}

pub fn empty_body() -> VaultBody {
    VaultBody::new(AppVersion::new(1, 0, 0))
}

/// 가짜 키 교체: 해시는 원래 입력에 `"rekeyed"`를 붙여 다시 계산하고, 봉인 값은 암호문 바이트를
/// 하나씩 뒤집습니다. 넘긴 옛 해시가 [`fake_seal`]의 해시와 맞지 않으면 실패합니다.
pub struct FakeRekeyer;

pub fn rekeyed_hash(loc: &Location, value: Value<'_>) -> ContentHash {
    let input = Value::List(vec![loc.to_canon(), value, Value::Text("rekeyed")]);
    fake_hash(&input.encode().unwrap())
}

impl FieldRekey for FakeRekeyer {
    fn reseal(
        &mut self,
        loc: &Location,
        _dot: (InstallId, u64),
        expected: &ContentHash,
        s: &Sealed,
    ) -> Result<(Sealed, ContentHash), RekeyError> {
        let value = secret_value(fake_open(s));
        let old = fake_hash(
            &Value::List(vec![loc.to_canon(), value.clone()])
                .encode()
                .unwrap(),
        );
        if &old != expected {
            return Err(RekeyError::SealAuth);
        }
        let flipped: Vec<u8> = s.ciphertext().iter().map(|b| !b).collect();
        Ok((
            Sealed::from_parts(*s.nonce(), flipped).unwrap(),
            rekeyed_hash(loc, value),
        ))
    }

    fn rehash_public(&mut self, loc: &Location, v: &PublicValue<'_>) -> ContentHash {
        rekeyed_hash(loc, v.to_canon())
    }

    fn from_key(&self) -> KeyRef {
        KeyRef {
            epoch: Epoch::FIRST,
            key_id: KeyId::from_bytes([0x90; 16]),
        }
    }

    fn to_key(&self) -> KeyRef {
        KeyRef {
            epoch: Epoch::FIRST.next().unwrap(),
            key_id: KeyId::from_bytes([0x80; 16]),
        }
    }
}

/// 받은 바이트를 그대로 모으는 가짜 상태 해시. `finish`는 모은 바이트의 가짜 해시입니다.
#[derive(Default)]
pub struct Recorder {
    pub bytes: std::rc::Rc<std::cell::RefCell<Vec<u8>>>,
    pub chunks: std::rc::Rc<std::cell::Cell<usize>>,
}

impl StateHashing for Recorder {
    fn update(&mut self, canon_bytes: &[u8]) {
        self.bytes.borrow_mut().extend_from_slice(canon_bytes);
        self.chunks.set(self.chunks.get() + 1);
    }

    fn finish(self: Box<Self>) -> StateHash {
        StateHash::from_bytes(*fake_hash(&self.bytes.borrow()).as_bytes())
    }
}

/// 테스트의 표시용 시각.
pub const NOW: u64 = 1_765_152_000;

/// 공개 칸에 값을 씁니다.
pub fn set_text(body: &mut VaultBody, r: InstallId, e: EntryId, path: &FieldPath, text: &str) {
    let dot = body.next_dot(r).unwrap();
    body.set_text(e, path, dot, text, NOW, &FakeHasher).unwrap();
}

/// 제목이 `title`인 로그인 항목을 만듭니다.
pub fn titled(body: &mut VaultBody, r: InstallId, e: EntryId, title: &str) {
    body.create_entry(e, EntryKind::Login, r, NOW, &FakeHasher)
        .unwrap();
    set_text(body, r, e, &paths::title(), title);
}

/// 본문 전체의 지운 도트(`removed`) 수.
pub fn removed_dots(body: &VaultBody) -> usize {
    body.all_entries()
        .map(|(_, e)| {
            e.kind_register().removed().count()
                + e.all_fields()
                    .map(|(_, r)| r.removed().count())
                    .sum::<usize>()
                + e.removed_tag_dots().count()
        })
        .sum()
}

/// 설치 기록 `(counter, 바이트 digest로 채운 다이제스트)`.
pub fn record(counter: u64, digest: u8) -> SettingsRecord {
    SettingsRecord {
        counter,
        digest: [digest; 32],
    }
}

/// 비밀 칸에 [`fake_seal`]로 봉인한 값을 씁니다.
pub fn set_secret(body: &mut VaultBody, r: InstallId, e: EntryId, path: &FieldPath, secret: &str) {
    let dot = body.next_dot(r).unwrap();
    let (sealed, hash) = fake_seal(&e, path, dot, secret);
    body.set_sealed(e, path, dot, hash, sealed, NOW, &FakeHasher)
        .unwrap();
}

/// 바이트 `b`로 채운 봉인 값(옛 키 자리 등).
pub fn sealed(b: u8) -> Sealed {
    Sealed::from_parts([b; 24], vec![b; 48]).unwrap()
}

/// 두 기기가 동기화합니다. 양쪽이 같은 결과가 되는지도 봅니다.
pub fn sync(a: &mut VaultBody, ia: InstallId, b: &mut VaultBody, ib: InstallId) {
    let (a0, b0) = (a.clone(), b.clone());
    a.merge_sync(&b0, ia, ib).unwrap();
    b.merge_sync(&a0, ib, ia).unwrap();
    assert_eq!(a, b);
}

/// 본문 JSON으로 쓰고 다시 읽으면 같은 상태인지.
pub fn round_trip(body: &VaultBody) {
    let back = VaultBody::from_json(&body.to_json().unwrap()).unwrap();
    assert_eq!(&back, body);
}

/// [`fake_seal`]의 평문 값 `LIST[TEXT "secret", TEXT 평문]`.
pub fn secret_value(secret: &str) -> Value<'_> {
    Value::List(vec![Value::Text("secret"), Value::Text(secret)])
}

/// [`fake_seal`]로 "봉인"한 값의 평문.
pub fn fake_open(sealed: &Sealed) -> &str {
    let ct = sealed.ciphertext();
    std::str::from_utf8(&ct[..ct.len() - 16]).unwrap()
}
