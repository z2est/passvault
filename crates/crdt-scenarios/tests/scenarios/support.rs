//! 시나리오 공용: 기기 하나(설치 ID, core 잠금 해제 상태, crdt 본문)와 그 흐름.

use std::collections::{BTreeMap, BTreeSet};

use passvault_core::{
    AppVersion, CoreError, EntryId, FieldContext, FieldPath, FieldValue, InstallId, KdfCost,
    KdfGate, KdfParams, KeyId, KeyRef, MasterPassword, SecretBytes, SecretString, Unlocked,
    VaultDir, VaultFile, VaultKeys, VaultStamp,
};
use passvault_crdt::{Dot, EntryKind, FieldContent, VaultBody, VersionVector};

/// 표시용 시각(병합에 쓰지 않음).
pub const NOW: u64 = 1_765_152_000;
/// 이 시나리오들의 앱 버전.
pub const APP: AppVersion = AppVersion::new(1, 0, 0);
/// 테스트 마스터 비밀번호.
pub const PW: &str = "test-secret-0000";

pub fn password() -> MasterPassword {
    MasterPassword::new(SecretString::copy_from(&mut PW.to_owned())).unwrap()
}

/// `test-params`의 낮은 Argon2 비용.
pub const COST: KdfCost = KdfParams::INSECURE_TEST_COST;

pub fn install(n: u8) -> InstallId {
    InstallId::from_bytes([0xc0 | n; 16])
}

pub fn entry(n: u8) -> EntryId {
    let mut b = [0xb0; 16];
    b[15] = n;
    EntryId::from_bytes(b)
}

/// 본문 JSON을 core 비밀 버퍼로 옮깁니다.
pub fn body_bytes(body: &VaultBody) -> SecretBytes {
    SecretBytes::copy_from(&mut body.to_json().unwrap())
}

/// core가 연 본문을 crdt로 읽습니다.
pub fn parse_body(unlocked: &Unlocked) -> VaultBody {
    unlocked.body.expose(VaultBody::from_json).unwrap()
}

/// 기기 하나: 설치 ID, core 잠금 해제 상태, crdt 본문.
pub struct Device {
    pub install: InstallId,
    pub unlocked: Unlocked,
    pub body: VaultBody,
}

impl Device {
    /// 새 볼트를 만들고 본문의 최소 앱 버전을 이 앱 버전으로 올립니다.
    pub fn create(install: InstallId) -> Self {
        let (unlocked, _recovery) = VaultFile::create(&password(), COST).unwrap();
        let mut body = parse_body(&unlocked);
        body.raise_min_app_version(APP);
        Self {
            install,
            unlocked,
            body,
        }
    }

    /// 볼트 파일 바이트를 비밀번호로 엽니다(다른 기기, 복사한 기기).
    pub fn open(bytes: &[u8], install: InstallId) -> Self {
        Self::open_as(bytes, install, APP).unwrap()
    }

    /// 앱 버전 `app`으로 엽니다.
    pub fn open_as(bytes: &[u8], install: InstallId, app: AppVersion) -> Result<Self, CoreError> {
        let unlocked = VaultFile::insecure_parse_for_tests(bytes)?.unlock_with_password(
            &password(),
            app,
            KdfGate::Baseline(None),
        )?;
        let body = parse_body(&unlocked);
        Ok(Self {
            install,
            unlocked,
            body,
        })
    }

    pub fn keys(&self) -> &VaultKeys {
        &self.unlocked.keys
    }

    pub fn key_ref(&self) -> KeyRef {
        self.unlocked.keys.key_ref()
    }

    pub fn create_entry(&mut self, id: EntryId, kind: EntryKind) {
        let hasher = self.unlocked.keys.content_hasher();
        self.body
            .create_entry(id, kind, self.install, NOW, &hasher)
            .unwrap();
    }

    pub fn set_text(&mut self, id: EntryId, path: &FieldPath, text: &str) {
        let hasher = self.unlocked.keys.content_hasher();
        let dot = self.body.next_dot(self.install).unwrap();
        self.body
            .set_text(id, path, dot, text, NOW, &hasher)
            .unwrap();
    }

    /// 비밀 칸: 다음 도트로 core가 봉인하고 해시한 값을 crdt에 넣습니다.
    pub fn set_secret(&mut self, id: EntryId, path: &FieldPath, text: &str) {
        let value = FieldValue::Secret(SecretString::copy_from(&mut text.to_owned()));
        self.set_value(id, path, &value);
    }

    /// 비밀 칸·파일 참조 `value`를 다음 도트로 봉인해 넣습니다.
    pub fn set_value(&mut self, id: EntryId, path: &FieldPath, value: &FieldValue) {
        let dot = self.body.next_dot(self.install).unwrap();
        let keys = &self.unlocked.keys;
        let (sealed, hash) = with_ctx(&id, path, &dot, |ctx| keys.seal_field(ctx, value)).unwrap();
        self.body
            .set_sealed(id, path, dot, hash, sealed, NOW, &keys.content_hasher())
            .unwrap();
    }

    pub fn add_tag(&mut self, id: EntryId, tag: &str) {
        let hasher = self.unlocked.keys.content_hasher();
        self.body
            .add_tag(id, tag, self.install, NOW, &hasher)
            .unwrap();
    }

    pub fn delete_entry(&mut self, id: EntryId) {
        let hasher = self.unlocked.keys.content_hasher();
        self.body.delete_entry(id, self.install, &hasher).unwrap();
    }

    /// 칸의 비밀 값을 이 기기의 키로 열어 평문을 정렬해 돌려줍니다(열 때 내용 해시 확인).
    pub fn secrets(&self, id: EntryId, path: &FieldPath) -> Vec<String> {
        open_secrets(&self.body, &self.unlocked.keys, id, path)
    }

    /// 칸의 공개 값을 정렬해 돌려줍니다.
    pub fn texts(&self, id: EntryId, path: &FieldPath) -> Vec<String> {
        texts(&self.body, id, path)
    }

    /// 지금 본문으로 만든 볼트 파일 바이트.
    pub fn file_bytes(&self) -> Vec<u8> {
        self.unlocked.seal_file(&body_bytes(&self.body)).unwrap()
    }

    /// 볼트 폴더에 저장하고(`save_vault`), 성공하면 잠금 해제 상태의 본문을 저장한 본문으로
    /// 바꿉니다.
    pub fn save(
        &mut self,
        dir: &VaultDir,
        expected: Option<VaultStamp>,
    ) -> Result<VaultStamp, CoreError> {
        self.save_as(dir, APP, expected)
    }

    /// 앱 버전 `app`으로 [`Device::save`]를 합니다.
    pub fn save_as(
        &mut self,
        dir: &VaultDir,
        app: AppVersion,
        expected: Option<VaultStamp>,
    ) -> Result<VaultStamp, CoreError> {
        let body = body_bytes(&self.body);
        let stamp = dir.save_vault(&self.unlocked, &body, app, expected)?;
        self.unlocked.body = body;
        Ok(stamp)
    }

    /// 키 교체 뒤 첫 저장(`save_rotated_vault`).
    pub fn save_rotated(
        &mut self,
        dir: &VaultDir,
        expected: Option<VaultStamp>,
    ) -> Result<VaultStamp, CoreError> {
        let body = body_bytes(&self.body);
        let stamp = dir.save_rotated_vault(&self.unlocked, &body, APP, expected)?;
        self.unlocked.body = body;
        Ok(stamp)
    }

    /// 이미 잠금 해제한 키로 다시 읽은 파일 바이트를 KDF 없이 열어 본문을 읽습니다
    /// (`Unlocked::reopen`).
    pub fn reread(&self, bytes: &[u8]) -> Result<VaultBody, CoreError> {
        let file = VaultFile::insecure_parse_for_tests(bytes)?;
        Ok(parse_body(&self.unlocked.reopen(&file, APP)?))
    }

    /// 자기 키 교체: `rotate` → crdt `rekey` → 아직 유예 중인
    /// 옛 키를 새 키로 다시 봉인해 넣음 → 물러난 키를 `record_rotation`으로 기록. 물러난 키 ID를
    /// 돌려줍니다. 앱 흐름이 이 순서를 함수로 두면 이 도우미를 그 함수로 바꿉니다.
    pub fn rotate(&mut self) -> KeyId {
        let old = self.key_ref();
        let (mut rekeyer, _recovery) = self.unlocked.rotate(&password(), COST).unwrap();
        let carried = self.body.rekey(&mut rekeyer).unwrap();
        for (key_id, mut item) in carried {
            let core_item = passvault_core::LegacyKey::from_sealed(
                KeyRef {
                    epoch: item.epoch,
                    key_id,
                },
                &item.sealed,
            )
            .unwrap();
            item.sealed = rekeyer
                .reseal_legacy(&core_item)
                .unwrap()
                .to_sealed()
                .unwrap();
            self.body.insert_legacy_key(key_id, item).unwrap();
        }
        let retired = rekeyer.retired_key().unwrap().to_sealed().unwrap();
        self.body
            .record_rotation(old.key_id, old.epoch, retired, self.install)
            .unwrap();
        old.key_id
    }
}

/// 비밀 칸 봉인의 문맥(AAD)으로 `f`를 부릅니다.
pub fn with_ctx<R>(
    id: &EntryId,
    path: &FieldPath,
    dot: &Dot,
    f: impl FnOnce(&FieldContext<'_>) -> R,
) -> R {
    let install = dot.install();
    f(&FieldContext {
        entry_id: id,
        path,
        dot_install: &install,
        dot_counter: dot.counter(),
    })
}

/// `body`의 칸 비밀 값을 `keys`로 열어 평문을 정렬해 돌려줍니다.
pub fn open_secrets(
    body: &VaultBody,
    keys: &VaultKeys,
    id: EntryId,
    path: &FieldPath,
) -> Vec<String> {
    let Some(register) = body.entry(&id).and_then(|e| e.field(path)) else {
        return Vec::new();
    };
    let mut out: Vec<String> = register
        .values()
        .map(|(dot, v)| {
            let sealed = v.value.as_sealed().unwrap();
            match with_ctx(&id, path, dot, |ctx| keys.open_field(ctx, &v.hash, sealed)) {
                Ok(FieldValue::Secret(s)) => s.expose(str::to_owned),
                Ok(FieldValue::File { .. }) => panic!("파일 참조"),
                Err(e) => panic!("열지 못함: {e}"),
            }
        })
        .collect();
    out.sort();
    out
}

/// `body`의 칸 공개 값을 정렬해 돌려줍니다.
pub fn texts(body: &VaultBody, id: EntryId, path: &FieldPath) -> Vec<String> {
    let mut out: Vec<String> = body
        .entry(&id)
        .and_then(|e| e.field(path))
        .map(|r| {
            r.values()
                .filter_map(|(_, v)| match &v.value {
                    FieldContent::Text(t) => Some(t.clone()),
                    FieldContent::Sealed(_) => None,
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

/// 파일 동기화 도구가 다른 사본을 볼트 폴더에 덮어쓴 것을 흉내냅니다(앱 밖 변경).
pub fn overwrite_vault(dir: &VaultDir, bytes: &[u8]) {
    std::fs::write(dir.path().join("vault.passvault"), bytes).unwrap();
}

/// 두 기기의 동기화 병합. 두 쪽이 같은 상태가 되는지도 봅니다.
pub fn sync(a: &mut Device, b: &mut Device) {
    let (a0, b0) = (a.body.clone(), b.body.clone());
    a.body.merge_sync(&b0, a.install, b.install).unwrap();
    b.body.merge_sync(&a0, b.install, a.install).unwrap();
    assert_eq!(a.body, b.body);
}

/// 확인 화면의 요약 재료: 받은 상태에서 `rotation_clock`이
/// 덮지 않는 현재 값의 자리(항목, 칸 경로; 존재·태그·삭제 기록은 `None`). 공개 API(`entries`,
/// `all_fields`, `kind_register`, `tag_dots`, `tombstones`)만으로 만듭니다.
///
/// 지우기만 한 연산은 값을 남기지 않으므로 여기에 나오지 않습니다. 그런 연산도
/// `check_old_generation`은 `clock`으로 확인에 보냅니다.
pub fn changes_after(
    rotation_clock: &VersionVector,
    incoming: &VaultBody,
) -> BTreeSet<(EntryId, Option<FieldPath>)> {
    let mut out = BTreeSet::new();
    let new = |dot: &Dot| !rotation_clock.contains(dot);
    for (id, e) in incoming.all_entries() {
        if e.kind_register().values().any(|(d, _)| new(d)) {
            out.insert((*id, None));
        }
        for (path, register) in e.all_fields() {
            if register.values().any(|(d, _)| new(d)) {
                out.insert((*id, Some(path.clone())));
            }
        }
        if e.tag_dots().any(|(_, dots)| dots.keys().any(new)) {
            out.insert((*id, None));
        }
    }
    for (id, register) in incoming.tombstones() {
        if register.values().any(|(d, _)| new(d)) {
            out.insert((*id, None));
        }
    }
    out
}

/// 옛 키 세대 `key`로 된 받은 상태를 이 기기의 `legacy_keys`의 옛 키로 열어 지금 키 세대로 바꿉니다
/// (동기화 경로 전용). 받은 상태가 들고 온 옛 키 목록은 버립니다(이 기기 본문에
/// 같은 키들이 새 키로 봉인되어 있음). 앱 흐름이 이 순서를 함수로 두면 그 함수로 바꿉니다.
pub fn convert_old_generation(me: &Device, key: KeyRef, incoming: &VaultBody) -> VaultBody {
    let item = &me.body.legacy_keys()[&key.key_id];
    let core_item = passvault_core::LegacyKey::from_sealed(key, &item.sealed).unwrap();
    let old_keys = passvault_core::LegacyKeys::new(vec![core_item])
        .unwrap()
        .open(me.keys(), key)
        .unwrap();
    let mut rekeyer = passvault_core::Rekeyer::new(&old_keys, me.keys()).unwrap();
    let mut converted = incoming.clone();
    let _dropped: BTreeMap<_, _> = converted.rekey(&mut rekeyer).unwrap();
    converted
}
