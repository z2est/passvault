//! 혼자 쓰는 볼트의 옛 키 버리기(`retire_legacy_solo`).
//!
//! 고정하는 것:
//! - 교체 → 블롭 옮김 → 버리기: 교체를 담은 저장 다음 저장에서 옛 키를 버리고, 그 저장의 `vault.bak`(교체를
//!   담은 저장)은 기준선을 덮어 병합되며 버린 옛 키가 돌아오지 않습니다. 버린 뒤에는 `collect_solo`가 다시
//!   정리합니다. 첨부는 지금 키로 열립니다.
//! - 버리기 전 사본: 교체 전 사본은 옛 키 세대 파일이라 `OldKeyFromFile`이고, 같은 키 세대라도 기준선
//!   이전이면 `BeforeBaseline`이며 상태는 그대로입니다.
//! - 네 번 교체하면 다섯 번째 교체(`rotate`)는 `LimitExceeded(LegacyKeys)`이고, 버린 뒤에는 됩니다.
//! - 블롭이 남았을 때: 옛 키를 버린 본문의 저장은 core가 `LegacyKeyInUse`로 거부하고 파일을 바꾸지 않습니다
//!   (crdt가 블롭을 보지 못하므로 이것이 마지막 안전장치). 블롭을 옮긴 뒤에는 저장됩니다.
//! - 옛 키 세대로 서명한 `device.json`은 옛 키를 버린 뒤 확인하지 못합니다(`KeyGeneration`). 그래서 앱은
//!   버리기 전에 `device.json`을 지금 키로 다시 서명해 둡니다.

use passvault_core::{
    BlobId, CoreError, FieldValue, KeyId, Settings, SettingsReject, VaultDir, VaultStamp,
};
use passvault_crdt::{CrdtError, EntryKind, VersionVector, paths};
use tempfile::TempDir;

use crate::support::{Device, entry, install};

const KEPT: u8 = 1;
const GONE: u8 = 2;
const FILE: u8 = 3;
const ATTACHMENT: &[u8] = b"test attachment bytes";
const BLOB: BlobId = BlobId::from_bytes([0x5a; 16]);

/// 볼트 폴더 하나와 그 안의 혼자 쓰는 기기. `saved`는 지난 저장의 `clock`입니다.
struct Solo {
    _tmp: TempDir,
    dir: VaultDir,
    stamp: Option<VaultStamp>,
    a: Device,
    saved: VersionVector,
}

impl Solo {
    /// 항목 둘(하나는 나중에 지움)과 첨부 하나가 있는 볼트를 저장합니다.
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let dir = VaultDir::open(tmp.path().join("vault")).unwrap();
        let mut a = Device::create(install(1));
        for (n, title) in [(KEPT, "Example"), (GONE, "Old account")] {
            a.create_entry(entry(n), EntryKind::Login);
            a.set_text(entry(n), &paths::title(), title);
            a.set_secret(entry(n), &paths::password(), "test-secret-0001");
        }
        let mut solo = Self {
            _tmp: tmp,
            dir,
            stamp: None,
            a,
            saved: VersionVector::new(),
        };
        solo.attach();
        solo.save().unwrap();
        solo
    }

    /// 첨부: 블롭을 먼저 쓰고 파일 항목이 참조합니다(앱 순서).
    fn attach(&mut self) {
        let plain = passvault_core::SecretBytes::copy_from(&mut ATTACHMENT.to_vec());
        let file = self.a.keys().seal_blob(&BLOB, &plain).unwrap();
        self.dir.write_blob(&BLOB, &file).unwrap();
        self.a.create_entry(entry(FILE), EntryKind::File);
        let value = FieldValue::File {
            blob_id: BLOB,
            size: ATTACHMENT.len() as u64,
        };
        self.a.set_value(entry(FILE), &paths::file(), &value);
    }

    /// 앱의 저장: 지난 저장의 `clock`으로 정리한 뒤 저장합니다.
    fn save(&mut self) -> Result<(), CoreError> {
        self.a
            .body
            .collect_solo(self.a.install, &self.saved)
            .unwrap();
        self.write()
    }

    /// 블롭을 모두 옮긴 것을 확인한 저장: 옛 키를 버린 본문을 저장합니다. core가 거부하면 버리기 전 본문으로
    /// 돌아갑니다(앱이 할 일).
    fn save_retiring(&mut self) -> Result<(), CoreError> {
        let before = self.a.body.clone();
        self.a
            .body
            .retire_legacy_solo(self.a.install, &self.saved)
            .unwrap();
        let result = self.write();
        if result.is_err() {
            self.a.body = before;
        }
        result
    }

    fn write(&mut self) -> Result<(), CoreError> {
        let stamp = self.a.save(&self.dir, self.stamp)?;
        self.saved_as(stamp);
        Ok(())
    }

    /// 저장한 파일의 도장과 `clock`을 다음 저장에 넘깁니다.
    fn saved_as(&mut self, stamp: VaultStamp) {
        self.stamp = Some(stamp);
        self.saved = self.a.body.clock().clone();
    }

    /// 키 교체와 교체를 담은 저장(`save_rotated_vault`). 블롭은 옮기지 않습니다.
    fn rotate(&mut self) -> KeyId {
        let old = self.a.rotate();
        self.a
            .body
            .collect_solo(self.a.install, &self.saved)
            .unwrap();
        let stamp = self.a.save_rotated(&self.dir, self.stamp).unwrap();
        self.saved_as(stamp);
        old
    }

    /// 블롭을 지금 키 세대로 옮깁니다. 건너뛴 블롭이 없어야 합니다.
    fn reseal(&self) -> usize {
        let report = self
            .dir
            .reseal_blobs(&self.a.unlocked, self.stamp.unwrap())
            .unwrap();
        assert!(report.skipped.is_empty());
        report.resealed
    }

    fn file_bytes(&self) -> Vec<u8> {
        self.dir.read_vault().unwrap().unwrap()
    }

    /// 첨부를 지금 키로 엽니다.
    fn open_attachment(&self) -> Vec<u8> {
        let file = self.dir.read_blob(&BLOB).unwrap().unwrap();
        let plain = self
            .a
            .keys()
            .open_blob(&BLOB, ATTACHMENT.len() as u64, &file)
            .unwrap();
        plain.expose(<[u8]>::to_vec)
    }
}

#[test]
fn rotate_move_blobs_retire_and_bak_merges_without_the_key() {
    let mut s = Solo::new();
    let before_rotation = s.file_bytes();
    let retired = s.rotate();
    assert!(s.a.body.legacy_keys().contains_key(&retired));
    assert_eq!(s.reseal(), 1);

    // 교체를 담은 저장 뒤 첫 저장: 옛 키를 버리고 기준선이 그 rotation_clock을 덮습니다.
    let rotation_clock = s.a.body.legacy_keys()[&retired].rotation_clock.clone();
    s.a.delete_entry(entry(GONE));
    s.save_retiring().unwrap();
    assert!(s.a.body.legacy_keys().is_empty());
    assert!(s.a.body.gc_baseline().dominates(&rotation_clock));
    assert_eq!(s.open_attachment(), ATTACHMENT);
    // 다시 열어도 옛 키가 없습니다.
    let reopened = Device::open(&s.file_bytes(), s.a.install);
    assert!(
        reopened
            .unlocked
            .legacy_keys()
            .unwrap()
            .as_slice()
            .is_empty()
    );

    // vault.bak은 교체를 담은 저장입니다. 기준선을 덮어 병합되고, 들고 온 옛 키는 버려집니다.
    let bak = s.a.reread(&s.dir.read_backup().unwrap().unwrap()).unwrap();
    assert!(bak.legacy_keys().contains_key(&retired));
    let current = s.a.body.clone();
    s.a.body.merge(&bak).unwrap();
    assert_eq!(s.a.body, current);

    // 교체 전 파일(옛 키 세대)은 파일 경로로 받지 않습니다.
    let old = passvault_core::VaultFile::insecure_parse_for_tests(&before_rotation).unwrap();
    assert!(matches!(
        s.a.unlocked.reopen(&old, crate::support::APP),
        Err(CoreError::OldKeyFromFile)
    ));

    // 정리 재개: 지운 항목의 삭제 기록이 다음 저장에서 정리됩니다.
    assert_eq!(s.a.body.tombstones().count(), 1);
    s.a.set_text(entry(KEPT), &paths::url(), "https://example.com");
    s.save().unwrap();
    assert_eq!(s.a.body.tombstones().count(), 0);
    assert!(s.a.body.entry(&entry(GONE)).is_none());
    assert_eq!(
        s.a.secrets(entry(KEPT), &paths::password()),
        ["test-secret-0001"]
    );
}

#[test]
fn copy_saved_before_retiring_is_rejected_when_before_the_baseline() {
    let mut s = Solo::new();
    s.rotate();
    s.reseal();
    // 교체를 담은 저장의 사본(같은 키 세대, 옛 키가 있음). 그 뒤 지우고 저장한 다음 버립니다.
    let before_retire = s.a.reread(&s.file_bytes()).unwrap();
    s.a.delete_entry(entry(GONE));
    s.save().unwrap();
    assert!(!s.a.body.legacy_keys().is_empty());
    s.save_retiring().unwrap();
    assert!(s.a.body.legacy_keys().is_empty());
    assert_eq!(s.a.body.tombstones().count(), 0);

    // 그 사본은 정리한 삭제를 보지 못했으므로 기준선 이전 사본입니다. 병합하지 않고 옛 키도 돌아오지
    // 않습니다("항목을 골라서 가져오기", collect_solo와 같은 받아들인 대가). 직전 저장(.bak)은 병합됩니다.
    assert!(!before_retire.legacy_keys().is_empty());
    let current = s.a.body.clone();
    assert_eq!(
        s.a.body.merge(&before_retire),
        Err(CrdtError::BeforeBaseline)
    );
    assert_eq!(s.a.body, current);
    let bak = s.a.reread(&s.dir.read_backup().unwrap().unwrap()).unwrap();
    assert!(!bak.legacy_keys().is_empty());
    s.a.body.merge(&bak).unwrap();
    assert_eq!(s.a.body, current);
}

#[test]
fn fifth_rotation_is_not_blocked_after_retiring() {
    let mut s = Solo::new();
    for _ in 0..4 {
        s.rotate();
        assert_eq!(s.reseal(), 1);
    }
    assert_eq!(s.a.body.legacy_keys().len(), 4);
    // 다섯 번째 교체는 막힙니다(Argon2 전, 상태 그대로).
    let header = s.a.unlocked.header.clone();
    assert!(matches!(
        s.a.unlocked
            .rotate(&crate::support::password(), crate::support::COST),
        Err(CoreError::LimitExceeded(_))
    ));
    assert_eq!(s.a.unlocked.header, header);

    // 블롭을 모두 옮겼으므로 네 옛 키를 한 번에 버리고, 다섯 번째 교체가 됩니다.
    s.save_retiring().unwrap();
    assert!(s.a.body.legacy_keys().is_empty());
    let retired = s.rotate();
    assert_eq!(s.a.body.legacy_keys().len(), 1);
    assert!(s.a.body.legacy_keys().contains_key(&retired));
    assert_eq!(s.reseal(), 1);
    s.save_retiring().unwrap();
    assert!(s.a.body.legacy_keys().is_empty());
    assert_eq!(s.open_attachment(), ATTACHMENT);
    assert_eq!(
        s.a.secrets(entry(KEPT), &paths::password()),
        ["test-secret-0001"]
    );
}

#[test]
fn blob_left_behind_makes_core_refuse_the_retired_body() {
    let mut s = Solo::new();
    let retired = s.rotate();
    // 블롭을 옮기지 않았습니다. crdt는 이것을 모르고 옛 키를 버린 본문을 만듭니다.
    let on_disk = s.file_bytes();
    let bak = s.dir.read_backup().unwrap();
    assert_eq!(s.save_retiring(), Err(CoreError::LegacyKeyInUse));
    // 아무 파일도 바뀌지 않았고, 앱은 버리기 전 본문으로 돌아갔습니다.
    assert_eq!(s.file_bytes(), on_disk);
    assert_eq!(s.dir.read_backup().unwrap(), bak);
    assert!(s.a.body.legacy_keys().contains_key(&retired));
    // 막는 블롭은 blobs_with_dropped_keys로 찾습니다.
    let mut probe = s.a.body.clone();
    probe.retire_legacy_solo(s.a.install, &s.saved).unwrap();
    let blocking = s
        .dir
        .blobs_with_dropped_keys(&s.a.unlocked, &crate::support::body_bytes(&probe))
        .unwrap();
    assert_eq!(blocking, [BLOB]);

    // 블롭을 옮긴 뒤에는 저장됩니다.
    assert_eq!(s.reseal(), 1);
    s.save_retiring().unwrap();
    assert!(s.a.body.legacy_keys().is_empty());
    assert_eq!(s.open_attachment(), ATTACHMENT);
}

#[test]
fn device_file_signed_with_a_retired_key_is_not_verified() {
    let mut s = Solo::new();
    // 교체 전 키 세대로 서명한 device.json과 본문 기록(순서: 본문 기록 → 저장 → 파일).
    let install = s.a.install;
    let old_signed =
        s.a.keys()
            .sign_settings(&install, 1, &Settings::new())
            .unwrap();
    s.a.body
        .record_settings(install, old_signed.record())
        .unwrap();
    s.save().unwrap();
    s.dir.write_device(&old_signed).unwrap();

    s.rotate();
    s.reseal();
    let record = s.a.body.device_settings().get(&install).copied();
    // 유예 중에는 옛 키 세대 파일을 legacy_keys의 옛 키로 확인합니다.
    assert!(
        s.a.unlocked
            .verify_settings(&install, &old_signed, record.as_ref())
            .is_ok()
    );
    // 지금 키로 다시 서명한 파일(앱이 버리기 전에 쓰는 것)은 버린 뒤에도 확인됩니다.
    let resigned =
        s.a.keys()
            .sign_settings(&install, old_signed.counter(), old_signed.settings())
            .unwrap();
    assert_eq!(resigned.record(), old_signed.record());

    s.save_retiring().unwrap();
    assert!(s.a.unlocked.legacy_keys().unwrap().as_slice().is_empty());
    assert_eq!(
        s.a.unlocked
            .verify_settings(&install, &old_signed, record.as_ref()),
        Err(CoreError::SettingsRejected(SettingsReject::KeyGeneration))
    );
    assert!(
        s.a.unlocked
            .verify_settings(&install, &resigned, record.as_ref())
            .is_ok()
    );
}
