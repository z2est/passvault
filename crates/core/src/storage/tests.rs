//! 볼트 폴더 저장의 단위 테스트: 저장·다시 읽기·`.bak` 순환, 기대한 파일 확인, 단계마다 멈추는 장애
//! 흉내, 키 교체 뒤 정리와 블롭 다시 봉인, 스냅샷, 최소 앱 버전, 디스크 파일 확인.
//!
//! 키가 필요한 테스트라 `test-params`의 낮은 KDF 비용을 쓰는 크레이트 안에 둡니다. 키가 필요 없는
//! 공개 API 테스트(링크, 권한, 크기 상한, 블롭 이름, 임시 파일)는 `tests/storage.rs`에 있습니다.

use std::path::{Path, PathBuf};

use passvault_types::{AppVersion, InstallId};
use tempfile::TempDir;

use super::fs::{fault, is_temp_name};
use super::*;
use crate::kat_vault::{PW, V1_0_0, keys1, password, secret, test_vault};
use crate::kdf::KdfParams;
use crate::legacy::LegacyKey;
use crate::limits::Limit;
use crate::settings::Settings;
use crate::vault_file::KdfGate;

fn body(min: &str, n: u32) -> SecretBytes {
    secret(format!(r#"{{"min_app_version":"{min}","n":{n}}}"#).as_bytes())
}

/// `legacy_keys`가 있는 본문(`rotation_clock`은 core가 보지 않음).
fn body_with_legacy(n: u32, keys: &[LegacyKey]) -> SecretBytes {
    let entries: Vec<String> = keys
        .iter()
        .map(|k| {
            let s = k.to_sealed().unwrap();
            format!(
                r#""{}":{{"epoch":{},"nonce":"{}","ct":"{}","rotation_clock":{{}}}}"#,
                k.key.key_id,
                k.key.epoch.get(),
                crate::json::b64_encode(s.nonce()),
                crate::json::b64_encode(s.ciphertext()),
            )
        })
        .collect();
    secret(
        format!(
            r#"{{"min_app_version":"1.0.0","n":{n},"legacy_keys":{{{}}}}}"#,
            entries.join(",")
        )
        .as_bytes(),
    )
}

/// 본문의 `n`.
fn body_n(b: &SecretBytes) -> u64 {
    b.expose(|b| {
        let v: serde_json::Value = serde_json::from_slice(b).unwrap();
        v["n"].as_u64().unwrap()
    })
}

fn new_dir() -> (TempDir, VaultDir) {
    let tmp = TempDir::new().unwrap();
    let dir = VaultDir::open(tmp.path().join("vault")).unwrap();
    (tmp, dir)
}

/// 바이트를 비밀번호로 엽니다.
fn unlock(bytes: &[u8]) -> Unlocked {
    VaultFile::insecure_parse_for_tests(bytes)
        .unwrap()
        .unlock_with_password(&password(PW), V1_0_0, KdfGate::Baseline(None))
        .unwrap()
}

/// 바이트를 비밀번호로 열어 본문의 `n`을 봅니다.
fn opened_n(bytes: &[u8]) -> u64 {
    body_n(&unlock(bytes).body)
}

/// 이미 잠금 해제한 키로(KDF 없이) 바이트를 열어 본문의 `n`을 봅니다.
fn reopened_n(u: &Unlocked, bytes: &[u8]) -> u64 {
    let file = VaultFile::insecure_parse_for_tests(bytes).unwrap();
    body_n(&u.reopen(&file, V1_0_0).unwrap().body)
}

/// 폴더와 하위 폴더에 임시 파일이 없는지.
fn assert_no_temp(root: &Path) {
    for sub in ["", BLOBS, SNAPSHOTS] {
        let Ok(entries) = std::fs::read_dir(root.join(sub)) else {
            continue;
        };
        for e in entries {
            let name = e.unwrap().file_name();
            assert!(!is_temp_name(name.to_str().unwrap()), "{name:?}");
        }
    }
}

/// 테스트 볼트: 폴더, 잠금 해제 상태, 앱이 기대하는 디스크 파일.
struct Fixture {
    tmp: TempDir,
    dir: VaultDir,
    u: Unlocked,
    stamp: Option<VaultStamp>,
}

impl Fixture {
    fn new() -> Self {
        let (tmp, dir) = new_dir();
        Self {
            tmp,
            dir,
            u: test_vault().0,
            stamp: None,
        }
    }

    /// 저장하고 `unlocked.body`와 기대 값을 맞춥니다.
    fn save(&mut self, n: u32) {
        self.save_body(body("1.0.0", n));
    }

    fn save_body(&mut self, b: SecretBytes) {
        let stamp = self
            .dir
            .save_vault(&self.u, &b, V1_0_0, self.stamp)
            .unwrap();
        assert_eq!(VaultStamp::of(&self.vault()), stamp);
        self.stamp = Some(stamp);
        self.u.body = b;
    }

    /// 지금 기대 값으로 저장해 보고 상태는 바꾸지 않습니다(거부 확인용).
    fn try_save(&self, n: u32) -> Result<VaultStamp, CoreError> {
        self.dir
            .save_vault(&self.u, &body("1.0.0", n), V1_0_0, self.stamp)
    }

    /// 키 교체 뒤 첫 저장을 하고 `unlocked.body`와 기대 값을 맞춥니다.
    fn save_rotated(&mut self, b: SecretBytes) {
        let stamp = self
            .dir
            .save_rotated_vault(&self.u, &b, V1_0_0, self.stamp)
            .unwrap();
        self.stamp = Some(stamp);
        self.u.body = b;
    }

    /// 앱을 다시 켠 것처럼 폴더를 다시 열고(남은 임시 파일 정리) 디스크 파일을 기대 값으로 삼습니다.
    fn restart(&mut self) {
        self.dir = VaultDir::open(self.tmp.path().join("vault")).unwrap();
        assert_no_temp(self.dir.path());
        self.stamp = self.dir.read_vault().unwrap().map(|b| VaultStamp::of(&b));
    }

    fn vault(&self) -> Vec<u8> {
        self.dir.read_vault().unwrap().unwrap()
    }

    fn backup(&self) -> Option<Vec<u8>> {
        self.dir.read_backup().unwrap()
    }

    fn vault_path(&self) -> PathBuf {
        self.dir.path().join(VAULT)
    }
}

#[test]
fn save_read_and_backup_rotation() {
    let mut f = Fixture::new();
    assert_eq!(f.dir.read_vault().unwrap(), None);
    assert_eq!(f.backup(), None);

    f.save(1);
    let first = f.vault();
    assert_eq!(opened_n(&first), 1);
    assert_eq!(f.backup(), None);

    f.save(2);
    let second = f.vault();
    assert_eq!(opened_n(&second), 2);
    assert_eq!(f.backup().unwrap(), first);

    f.save(3);
    assert_eq!(opened_n(&f.vault()), 3);
    assert_eq!(f.backup().unwrap(), second);
    assert_no_temp(f.dir.path());

    // 비밀번호 변경은 같은 키 세대라 그대로 저장되고 .bak에 옛 비밀번호 파일이 남습니다.
    f.u.change_password(&password("test-secret-0002"), KdfParams::INSECURE_TEST_COST)
        .unwrap();
    f.save(4);
    assert_eq!(opened_n(&f.backup().unwrap()), 3);
}

/// 단계마다 멈춰 남은 상태에서 다시 열면, `vault.passvault`는 직전 또는 새 파일이고 `.bak`은 그보다
/// 하나 앞이며 임시 파일은 지워집니다.
#[test]
fn crash_at_every_step_of_save() {
    let mut points = 0;
    for at in 0.. {
        let mut f = Fixture::new();
        f.save(1);
        f.save(2);
        f.dir.save_snapshot(&f.u, &f.u.body).unwrap();
        let next = body("1.0.0", 3);
        let (r, crashed) = fault::crash_at(at, || f.dir.save_vault(&f.u, &next, V1_0_0, f.stamp));
        if !crashed {
            r.unwrap();
            points = at;
            break;
        }
        assert_eq!(r, Err(CoreError::Io(std::io::ErrorKind::Interrupted)));
        f.restart();
        let vault = reopened_n(&f.u, &f.vault());
        let bak = reopened_n(&f.u, &f.backup().unwrap());
        assert!(
            (vault, bak) == (2, 1) || (vault, bak) == (2, 2) || (vault, bak) == (3, 2),
            "at {at}: vault {vault}, bak {bak}"
        );
        // 다시 읽은 파일을 기대 값으로 이어서 저장합니다.
        f.dir.save_vault(&f.u, &next, V1_0_0, f.stamp).unwrap();
        assert_eq!(reopened_n(&f.u, &f.vault()), 3);
    }
    // .bak 쓰기 4단계 + vault 쓰기 4단계.
    assert_eq!(points, 8);
}

/// 디스크 파일이 앱이 기대한 파일이 아니면 같은 볼트·같은 키 세대라도 쓰지 않습니다.
#[test]
fn expected_file_must_match() {
    let mut f = Fixture::new();
    let other = Some(VaultStamp::of(b"other"));
    // 처음 만드는 볼트는 파일 없음을 기대합니다.
    assert_eq!(
        f.dir.save_vault(&f.u, &body("1.0.0", 1), V1_0_0, other),
        Err(CoreError::VaultFileChanged)
    );
    assert_eq!(f.dir.read_vault().unwrap(), None);
    f.save(1);
    let stale = f.stamp;
    f.save(2);
    for expected in [None, stale, other] {
        assert_eq!(
            f.dir.save_vault(&f.u, &body("1.0.0", 3), V1_0_0, expected),
            Err(CoreError::VaultFileChanged)
        );
        assert_eq!(opened_n(&f.vault()), 2);
        assert_eq!(opened_n(&f.backup().unwrap()), 1);
    }

    // 다른 기기에서 덮어 복사한 같은 볼트·같은 키 세대 파일.
    let theirs = f.u.seal_file(&body("1.0.0", 9)).unwrap();
    std::fs::write(f.vault_path(), &theirs).unwrap();
    assert_eq!(f.try_save(3), Err(CoreError::VaultFileChanged));
    assert_eq!(f.vault(), theirs);
    assert_eq!(opened_n(&f.backup().unwrap()), 1);
    // 앱이 그 파일을 읽어 병합하면 그 파일을 기대 값으로 저장하고 .bak으로 남깁니다.
    f.stamp = Some(VaultStamp::of(&theirs));
    f.save(10);
    assert_eq!(f.backup().unwrap(), theirs);
}

/// 본문이 깨진 같은 키 세대 파일이 좋은 `.bak`을 덮지 않습니다.
#[test]
fn corrupt_body_does_not_replace_backup() {
    let mut f = Fixture::new();
    f.save(1);
    f.save(2);
    let good_bak = f.backup().unwrap();
    let mut json: serde_json::Value = serde_json::from_slice(&f.vault()).unwrap();
    let ct = json["data"]["ct"].as_str().unwrap().to_owned();
    let flipped = if ct.starts_with('A') { "B" } else { "A" };
    json["data"]["ct"] = format!("{flipped}{}", &ct[1..]).into();
    let broken = serde_json::to_vec(&json).unwrap();
    std::fs::write(f.vault_path(), &broken).unwrap();
    assert_eq!(f.try_save(3), Err(CoreError::VaultFileChanged));
    assert_eq!(f.backup().unwrap(), good_bak);
    assert_eq!(f.vault(), broken);
}

#[test]
fn rotation_removes_backup_and_old_snapshots() {
    let mut f = Fixture::new();
    f.save(1);
    f.save(2);
    let old = f.dir.save_snapshot(&f.u, &f.u.body).unwrap();
    assert!(f.backup().is_some());

    let _ =
        f.u.rotate(&password(PW), KdfParams::INSECURE_TEST_COST)
            .unwrap();
    let next = body("1.0.0", 3);
    // 디스크 파일이 옛 키 세대라 일반 저장은 덮어쓰지 않습니다.
    assert_eq!(
        f.dir.save_vault(&f.u, &next, V1_0_0, f.stamp),
        Err(CoreError::VaultFileChanged)
    );
    assert_eq!(opened_n(&f.vault()), 2);

    f.save_rotated(next);
    assert_eq!(f.backup(), None);
    assert_eq!(f.dir.snapshots().unwrap(), Vec::new());
    assert_eq!(f.dir.read_snapshot(&old).unwrap(), None);
    assert_eq!(reopened_n(&f.u, &f.vault()), 3);

    // 이후 일반 저장은 새 키 세대 .bak을 만듭니다.
    f.save(4);
    assert_eq!(reopened_n(&f.u, &f.backup().unwrap()), 3);
    // 같은 키 세대가 이미 디스크에 있어도 save_rotated_vault는 됩니다(두 번 불러도 같음).
    f.dir
        .save_rotated_vault(&f.u, &body("1.0.0", 5), V1_0_0, f.stamp)
        .unwrap();
    assert_eq!(f.backup(), None);
}

/// 키 교체 저장의 단계마다 멈추면, `vault.passvault`는 교체 전 또는 새 파일이고 새 파일이면 옛 키
/// 세대 `.bak`이 없습니다. 남은 옛 키 세대 스냅샷은 다음 저장이 지웁니다.
#[test]
fn crash_at_every_step_of_rotated_save() {
    for at in 0.. {
        let mut f = Fixture::new();
        f.save(1);
        f.save(2);
        f.dir.save_snapshot(&f.u, &f.u.body).unwrap();
        let old_key = f.u.keys.key_ref();
        let old_bytes = f.vault();
        let _ =
            f.u.rotate(&password(PW), KdfParams::INSECURE_TEST_COST)
                .unwrap();
        let next = body("1.0.0", 3);
        let (r, crashed) = fault::crash_at(at, || {
            f.dir.save_rotated_vault(&f.u, &next, V1_0_0, f.stamp)
        });
        if !crashed {
            r.unwrap();
            assert!(at > 0);
            break;
        }
        f.restart();
        let now = f.vault();
        let key = VaultFile::insecure_parse_for_tests(&now)
            .unwrap()
            .header
            .key_ref();
        if key == old_key {
            assert_eq!(now, old_bytes, "at {at}");
        } else {
            assert_eq!(reopened_n(&f.u, &now), 3, "at {at}");
            assert_eq!(f.backup(), None, "at {at}");
            f.save(4);
            assert!(
                f.dir
                    .snapshots()
                    .unwrap()
                    .iter()
                    .all(|s| s.key_id() == f.u.keys.key_ref().key_id)
            );
        }
    }
}

/// 블롭 세 개가 있는 볼트를 키 교체하고, 물러난 키를 `legacy_keys`에 넣은 본문을 돌려줍니다(아직
/// 저장하지 않음).
fn rotated_with_blobs() -> (Fixture, Vec<BlobId>, SecretBytes) {
    let mut f = Fixture::new();
    f.save(1);
    let ids: Vec<BlobId> = (0..3).map(|_| BlobId::random().unwrap()).collect();
    for (i, id) in ids.iter().enumerate() {
        let file = f.u.keys.seal_blob(id, &secret(&blob_plain(i))).unwrap();
        f.dir.write_blob(id, &file).unwrap();
    }
    let (rekeyer, _) =
        f.u.rotate(&password(PW), KdfParams::INSECURE_TEST_COST)
            .unwrap();
    let next = body_with_legacy(2, &[rekeyer.retired_key().unwrap()]);
    (f, ids, next)
}

fn blob_plain(i: usize) -> Vec<u8> {
    format!("test-secret-000{i}").into_bytes()
}

/// 디스크의 볼트를 비밀번호로 열고, 모든 블롭이 지금 키나 `legacy_keys`의 옛 키로 열리는지 봅니다.
/// 지금 키 세대인 블롭 수를 돌려줍니다.
fn check_blobs(dir: &VaultDir, ids: &[BlobId]) -> usize {
    let u = unlock(&dir.read_vault().unwrap().unwrap());
    let mut current = 0;
    for (i, id) in ids.iter().enumerate() {
        let file = dir.read_blob(id).unwrap().unwrap();
        let size = blob_plain(i).len() as u64;
        let plain = if file.key_ref() == u.keys.key_ref() {
            current += 1;
            u.keys.open_blob(id, size, &file).unwrap()
        } else {
            let old = u
                .legacy_keys()
                .unwrap()
                .open(&u.keys, file.key_ref())
                .unwrap();
            old.open_blob(id, size, &file).unwrap()
        };
        assert_eq!(plain.expose(<[u8]>::to_vec), blob_plain(i));
    }
    current
}

/// 건너뛴 블롭이 없는 다시 봉인의 개수.
fn resealed(r: Result<ResealReport, CoreError>) -> Result<usize, CoreError> {
    r.map(|r| {
        assert_eq!(r.skipped, []);
        r.resealed
    })
}

/// `blobs/`의 블롭 파일 경로.
fn blob_path(dir: &VaultDir, id: &BlobId) -> PathBuf {
    dir.path().join(BLOBS).join(blob_name(id))
}

/// 머리를 해석할 수 없는 5바이트 파일과 다른 키 세대 블롭은 건너뛰고 나머지를 끝까지
/// 옮깁니다. 둘 다 옛 키를 버리는 저장을 막지 않고, 파일은 그대로 둡니다.
#[test]
fn reseal_skips_unreadable_and_foreign_blobs() {
    let (mut f, ids, next) = rotated_with_blobs();
    f.save_rotated(next);
    // 정렬상 첫째 자리에 둡니다(리뷰에서는 여기서 전체가 멈췄음).
    let junk = BlobId::from_bytes([0; 16]);
    std::fs::write(blob_path(&f.dir, &junk), b"12345").unwrap();
    let foreign = BlobId::from_bytes([0xff; 16]);
    let foreign_file = keys1().seal_blob(&foreign, &secret(b"other")).unwrap();
    f.dir.write_blob(&foreign, &foreign_file).unwrap();
    let skipped = vec![
        SkippedBlob {
            id: junk,
            reason: CoreError::Malformed("blob.length"),
        },
        SkippedBlob {
            id: foreign,
            reason: CoreError::UnknownKey,
        },
    ];

    let r = f.dir.reseal_blobs(&f.u, f.stamp.unwrap()).unwrap();
    assert_eq!((r.resealed, &r.skipped), (3, &skipped));
    assert_eq!(check_blobs(&f.dir, &ids), 3);
    // 다시 불러도 같은 파일을 알립니다.
    let r = f.dir.reseal_blobs(&f.u, f.stamp.unwrap()).unwrap();
    assert_eq!((r.resealed, &r.skipped), (0, &skipped));

    assert_eq!(
        f.dir.blobs_with_dropped_keys(&f.u, &body("1.0.0", 3)),
        Ok(vec![])
    );
    f.save(3);
    assert_eq!(std::fs::read(blob_path(&f.dir, &junk)).unwrap(), b"12345");
    assert_eq!(
        f.dir.read_blob(&foreign).unwrap().unwrap().as_bytes(),
        foreign_file.as_bytes()
    );
}

/// 마지막 바이트를 바꾼 옛 키 세대 블롭은 건너뛰고 뒤의 블롭을 옮깁니다. 그 블롭이
/// 옛 키를 버리는 저장을 막고, 앱이 그 블롭을 찾아 지우면 버릴 수 있습니다.
#[test]
fn reseal_skips_a_broken_blob_and_reports_what_blocks_the_drop() {
    let (mut f, mut ids, next) = rotated_with_blobs();
    f.save_rotated(next);
    ids.sort_unstable();
    let broken = ids[0];
    let path = blob_path(&f.dir, &broken);
    let mut bytes = std::fs::read(&path).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(&path, &bytes).unwrap();

    let r = f.dir.reseal_blobs(&f.u, f.stamp.unwrap()).unwrap();
    assert_eq!(r.resealed, 2);
    assert_eq!(
        r.skipped,
        [SkippedBlob {
            id: broken,
            reason: CoreError::SealAuth,
        }]
    );
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    let u = unlock(&f.vault());
    for id in &ids[1..] {
        let file = f.dir.read_blob(id).unwrap().unwrap();
        assert_eq!(file.key_ref(), u.keys.key_ref());
    }

    let dropping = body("1.0.0", 3);
    assert_eq!(
        f.dir.blobs_with_dropped_keys(&f.u, &dropping),
        Ok(vec![broken])
    );
    // 옛 키를 그대로 두는 본문에는 막는 블롭이 없습니다.
    let keeping = f.u.body.expose(SecretBytes::copy_from_slice);
    assert_eq!(f.dir.blobs_with_dropped_keys(&f.u, &keeping), Ok(vec![]));
    assert_eq!(f.try_save(3), Err(CoreError::LegacyKeyInUse));

    assert_eq!(f.dir.remove_blob(&broken), Ok(true));
    assert_eq!(f.dir.blobs_with_dropped_keys(&f.u, &dropping), Ok(vec![]));
    f.save(3);
}

/// 볼트 저장이 거부되거나 아직이면 블롭을 바꾸지 않아 옛 볼트가 첨부를 엽니다.
#[test]
fn blobs_move_only_after_the_rotated_vault_is_saved() {
    let (mut f, ids, next) = rotated_with_blobs();
    let old_stamp = f.stamp;
    // 볼트를 저장하기 전에는 다시 봉인하지 않습니다(디스크가 옛 키 세대).
    assert_eq!(
        f.dir.reseal_blobs(&f.u, old_stamp.unwrap()),
        Err(CoreError::VaultFileChanged)
    );
    // 저장이 거부되어도(기대한 파일이 다름) 블롭은 옛 키 세대 그대로이고 옛 볼트로 열립니다.
    assert_eq!(
        f.dir.save_rotated_vault(&f.u, &next, V1_0_0, None),
        Err(CoreError::VaultFileChanged)
    );
    assert_eq!(check_blobs(&f.dir, &ids), 3);

    f.save_rotated(next);
    // 저장된 새 볼트는 legacy_keys의 옛 키로 옛 키 세대 블롭을 엽니다.
    assert_eq!(check_blobs(&f.dir, &ids), 0);
    // 옛 기대 값으로는 다시 봉인하지 않습니다.
    assert_eq!(
        f.dir.reseal_blobs(&f.u, old_stamp.unwrap()),
        Err(CoreError::VaultFileChanged)
    );
    // 모든 블롭이 옮겨지기 전에는 옛 키를 버리는 본문을 저장하지 않습니다.
    assert_eq!(f.try_save(3), Err(CoreError::LegacyKeyInUse));
    assert_eq!(resealed(f.dir.reseal_blobs(&f.u, f.stamp.unwrap())), Ok(3));
    assert_eq!(check_blobs(&f.dir, &ids), 3);
    assert_eq!(resealed(f.dir.reseal_blobs(&f.u, f.stamp.unwrap())), Ok(0));
    f.save(3);
}

/// 블롭 다시 봉인의 단계마다 멈추면 블롭은 옛 키 세대이거나 새 키 세대이고 모두 열리며, 다시 불러
/// 이어서 끝냅니다.
#[test]
fn crash_at_every_step_of_reseal() {
    for at in 0.. {
        let (mut f, ids, next) = rotated_with_blobs();
        f.save_rotated(next);
        let (r, crashed) = fault::crash_at(at, || f.dir.reseal_blobs(&f.u, f.stamp.unwrap()));
        if !crashed {
            assert_eq!(resealed(r), Ok(3));
            assert!(at > 0);
            break;
        }
        f.restart();
        // 마지막 블롭의 이름 바꾸기 뒤(폴더 fsync 전)에서 멈추면 셋 모두 옮겨져 있습니다.
        let done = check_blobs(&f.dir, &ids);
        let u = unlock(&f.vault());
        assert_eq!(
            resealed(f.dir.reseal_blobs(&u, f.stamp.unwrap())),
            Ok(3 - done)
        );
        assert_eq!(check_blobs(&f.dir, &ids), 3);
    }
}

#[test]
fn snapshots_keep_the_latest_five_of_this_key() {
    let mut f = Fixture::new();
    f.save(1);
    let mut made = Vec::new();
    for n in 1..=7 {
        made.push(f.dir.save_snapshot(&f.u, &body("1.0.0", n)).unwrap());
    }
    let list = f.dir.snapshots().unwrap();
    assert_eq!(list, made[2..].to_vec());
    assert_eq!(
        list.iter().map(SnapshotId::seq).collect::<Vec<_>>(),
        [3, 4, 5, 6, 7]
    );
    assert_eq!(f.dir.read_snapshot(&made[0]).unwrap(), None);
    let last = f.dir.read_snapshot(&made[6]).unwrap().unwrap();
    assert_eq!(reopened_n(&f.u, &last), 7);

    // 다른 키 세대 이름의 스냅샷은 다음 정리에서 지워지고, 형식이 다른 이름은 남습니다.
    let snaps = f.dir.path().join(SNAPSHOTS);
    let other = SnapshotId::new(100, crate::KeyId::from_bytes([7; 16]));
    std::fs::write(snaps.join(other.file_name()), b"x").unwrap();
    std::fs::write(snaps.join("notes.txt"), b"x").unwrap();
    f.save(2);
    assert!(!f.dir.snapshots().unwrap().contains(&other));
    assert!(snaps.join("notes.txt").exists());
    // 순번은 남은 스냅샷 중 가장 큰 값 다음입니다.
    let next = f.dir.save_snapshot(&f.u, &f.u.body).unwrap();
    assert_eq!(next.seq(), 8);
}

/// 볼트 파일과 `.bak`이 없는 폴더의 스냅샷만 지웁니다(통째 복원). 형식이 다른 이름은 남깁니다.
#[test]
fn remove_snapshots_only_without_vault() {
    let mut f = Fixture::new();
    f.save(1);
    f.dir.save_snapshot(&f.u, &f.u.body).unwrap();
    f.dir.save_snapshot(&f.u, &f.u.body).unwrap();
    // 볼트가 있으면 지우지 않습니다.
    assert_eq!(f.dir.remove_snapshots(), Err(CoreError::VaultFileChanged));
    assert_eq!(f.dir.snapshots().unwrap().len(), 2);
    let root = f.dir.path().to_path_buf();
    std::fs::remove_file(root.join(VAULT)).unwrap();
    // .bak만 있어도 지우지 않습니다.
    assert!(f.backup().is_none());
    std::fs::write(root.join(BACKUP), b"x").unwrap();
    assert_eq!(f.dir.remove_snapshots(), Err(CoreError::VaultFileChanged));
    std::fs::remove_file(root.join(BACKUP)).unwrap();
    std::fs::write(root.join(SNAPSHOTS).join("notes.txt"), b"x").unwrap();
    assert_eq!(f.dir.remove_snapshots(), Ok(2));
    assert!(f.dir.snapshots().unwrap().is_empty());
    assert!(root.join(SNAPSHOTS).join("notes.txt").exists());
    assert_eq!(f.dir.remove_snapshots(), Ok(0));
}

#[test]
fn crash_at_every_step_of_snapshot() {
    for at in 0.. {
        let mut f = Fixture::new();
        f.save(1);
        for n in 1..=5 {
            f.dir.save_snapshot(&f.u, &body("1.0.0", n)).unwrap();
        }
        let (r, crashed) = fault::crash_at(at, || f.dir.save_snapshot(&f.u, &body("1.0.0", 6)));
        if !crashed {
            r.unwrap();
            break;
        }
        f.restart();
        let list = f.dir.snapshots().unwrap();
        assert!(list.len() == 5 || list.len() == 6, "at {at}");
        for id in list {
            let n = reopened_n(&f.u, &f.dir.read_snapshot(&id).unwrap().unwrap());
            assert_eq!(id.seq(), n);
        }
    }
}

#[test]
fn min_app_version_must_not_drop() {
    let mut f = Fixture::new();
    let lower = |required| CoreError::AppVersionLowered { required };

    // 새 볼트의 본문은 0.0.0이고 앱이 올리지 않으면 쓰지 않습니다.
    assert_eq!(
        f.dir.save_vault(&f.u, &body("0.0.0", 1), V1_0_0, None),
        Err(lower(V1_0_0))
    );
    assert_eq!(f.dir.read_vault().unwrap(), None);

    f.save(1);
    f.save_body(body("1.2.0", 2));
    // 기존 값(1.2.0)보다 낮추지 않습니다. 앱 버전(1.0.0)보다 높아도 마찬가지입니다.
    let before = f.vault();
    let v1_2 = AppVersion::new(1, 2, 0);
    assert_eq!(
        f.dir.save_vault(&f.u, &body("1.1.0", 3), V1_0_0, f.stamp),
        Err(lower(v1_2))
    );
    assert_eq!(
        f.dir
            .save_rotated_vault(&f.u, &body("1.1.0", 3), V1_0_0, f.stamp),
        Err(lower(v1_2))
    );
    assert_eq!(f.vault(), before);
    // 앱 버전이 더 높으면 그 버전 이상이어야 합니다.
    let v1_3 = AppVersion::new(1, 3, 0);
    assert_eq!(
        f.dir.save_vault(&f.u, &body("1.2.0", 3), v1_3, f.stamp),
        Err(lower(v1_3))
    );
    f.dir
        .save_vault(&f.u, &body("1.3.0", 3), v1_3, f.stamp)
        .unwrap();
}

#[test]
fn n6_body_over_the_limit_writes_nothing() {
    let f = Fixture::new();
    let prefix = br#"{"min_app_version":"1.0.0","pad":""#;
    let mut big = vec![b'a'; passvault_types::limits::MAX_BODY_PLAINTEXT + 1];
    big[..prefix.len()].copy_from_slice(prefix);
    let end = big.len() - 2;
    big[end..].copy_from_slice(br#""}"#);
    let big = SecretBytes::copy_from(&mut big);
    let over =
        CoreError::LimitExceeded(Limit::Shared(passvault_types::limits::Limit::BodyPlaintext));
    assert_eq!(f.dir.save_vault(&f.u, &big, V1_0_0, None), Err(over));
    assert_eq!(f.dir.save_snapshot(&f.u, &big), Err(over));
    assert_eq!(
        std::fs::read_dir(f.dir.path()).unwrap().count(),
        0,
        "파일을 만들지 않음"
    );
}

/// 앱이 그 파일을 기대하더라도(읽은 파일) 이 볼트의 같은 키 세대가 아니면 쓰지 않습니다.
#[test]
fn foreign_or_broken_vault_is_not_overwritten() {
    let mut f = Fixture::new();
    f.save(1);
    f.save(2);
    let vault_path = f.vault_path();
    let refused = |f: &Fixture, bytes: &[u8]| {
        std::fs::write(&vault_path, bytes).unwrap();
        let seen = VaultStamp::of(bytes);
        for r in [
            f.dir
                .save_vault(&f.u, &body("1.0.0", 3), V1_0_0, Some(seen)),
            f.dir
                .save_rotated_vault(&f.u, &body("1.0.0", 3), V1_0_0, Some(seen)),
        ] {
            assert_eq!(r, Err(CoreError::VaultFileChanged));
        }
        assert_eq!(std::fs::read(&vault_path).unwrap(), bytes);
    };

    // 다른 볼트의 파일.
    let (other, _) = test_vault();
    refused(&f, &other.seal_file(&body("1.0.0", 9)).unwrap());
    // 헤더 MAC이 맞지 않는 같은 키 세대 파일.
    let mut json: serde_json::Value = serde_json::from_slice(&f.backup().unwrap()).unwrap();
    json["key_header"]["generation"] = 2.into();
    refused(&f, &serde_json::to_vec(&json).unwrap());
    // 깨진 파일.
    refused(&f, b"{broken");

    // .bak으로 잠금을 해제하고 깨진 파일을 다른 이름으로 남긴 뒤 저장합니다.
    let bak = f.backup().unwrap();
    assert_eq!(opened_n(&bak), 1);
    let aside = f.dir.set_aside_vault().unwrap().unwrap();
    assert_eq!(std::fs::read(&aside).unwrap(), b"{broken");
    let name = aside.file_name().unwrap().to_str().unwrap();
    assert!(name.starts_with("vault.rejected-") && name.ends_with(".passvault"));
    assert_eq!(f.dir.read_vault().unwrap(), None);
    assert_eq!(f.dir.set_aside_vault().unwrap(), None);

    // .bak만 있을 때: 파일 없음을 기대해 저장하면 vault.passvault를 새로 만들고 .bak은 그대로입니다.
    f.stamp = None;
    f.save(3);
    assert_eq!(opened_n(&f.vault()), 3);
    assert_eq!(f.backup().unwrap(), bak);
    // 남긴 파일은 지우지 않습니다.
    assert!(aside.exists());
}

#[test]
fn too_large_vault_on_disk_is_not_overwritten() {
    let mut f = Fixture::new();
    f.save(1);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(f.vault_path())
        .unwrap();
    file.set_len(MAX_VAULT_FILE as u64 + 1).unwrap();
    assert_eq!(f.try_save(2), Err(CoreError::VaultFileChanged));
}

#[test]
fn blob_and_device_round_trip() {
    let (_tmp, dir) = new_dir();
    let (u, _) = test_vault();
    let id = BlobId::random().unwrap();
    let file = u.keys.seal_blob(&id, &secret(b"test-secret-0001")).unwrap();
    assert_eq!(dir.read_blob(&id).unwrap(), None);
    dir.write_blob(&id, &file).unwrap();
    let path = dir.path().join(BLOBS).join(format!("{}.enc", id.to_hex()));
    assert!(path.is_file());
    let back = dir.read_blob(&id).unwrap().unwrap();
    assert_eq!(back, file);
    let plain = u.keys.open_blob(&id, 16, &back).unwrap();
    assert_eq!(plain.expose(<[u8]>::to_vec), b"test-secret-0001");
    assert_eq!(dir.blob_ids().unwrap(), vec![id]);
    assert!(dir.remove_blob(&id).unwrap());
    assert!(!dir.remove_blob(&id).unwrap());
    assert_eq!(dir.blob_ids().unwrap(), Vec::new());

    assert!(dir.read_device().unwrap().is_none());
    let install = InstallId::random().unwrap();
    let mut s = Settings::new();
    s.insert("auto_lock", crate::SettingValue::Uint(300))
        .unwrap();
    let signed = u.keys.sign_settings(&install, 3, &s).unwrap();
    dir.write_device(&signed).unwrap();
    let back = dir.read_device().unwrap().unwrap();
    assert_eq!(back.counter(), 3);
    assert_eq!(
        u.verify_settings(&install, &back, None)
            .unwrap()
            .get("auto_lock"),
        Some(crate::SettingValue::Uint(300))
    );
}

#[test]
fn crash_at_every_step_of_device_and_blob_writes() {
    let (_tmp, dir) = new_dir();
    let (u, _) = test_vault();
    let install = InstallId::random().unwrap();
    let id = BlobId::random().unwrap();
    let old_blob = u.keys.seal_blob(&id, &secret(b"old")).unwrap();
    let new_blob = u.keys.seal_blob(&id, &secret(b"new")).unwrap();
    for at in 0.. {
        let s = Settings::new();
        let old = u.keys.sign_settings(&install, 1, &s).unwrap();
        let new = u.keys.sign_settings(&install, 2, &s).unwrap();
        dir.write_device(&old).unwrap();
        dir.write_blob(&id, &old_blob).unwrap();
        let (r, crashed) = fault::crash_at(at, || {
            dir.write_device(&new)?;
            dir.write_blob(&id, &new_blob)
        });
        let dir = VaultDir::open(dir.path()).unwrap();
        assert_no_temp(dir.path());
        let counter = dir.read_device().unwrap().unwrap().counter();
        let blob = dir.read_blob(&id).unwrap().unwrap();
        assert!(counter == 1 || counter == 2);
        assert!(blob == old_blob || blob == new_blob);
        if counter == 1 {
            assert_eq!(blob, old_blob);
        }
        if !crashed {
            r.unwrap();
            assert_eq!((counter, blob), (2, new_blob.clone()));
            break;
        }
    }
}
