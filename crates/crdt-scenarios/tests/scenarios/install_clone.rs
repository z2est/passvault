//! 설치 ID 복제.
//!
//! 고정하는 것:
//! - 앱 데이터를 통째로 복사한 두 기기가 같은 설치 ID로 따로 쓴 상태는 겹치는 도트 레코드가 있으면
//!   `cloned_installs`가 그 설치 ID를 알리고, `merge`·`merge_sync`가 `InstallCloned`로 거부하며 상태를
//!   바꾸지 않습니다. 파일 경로로 들어온 원래 파일은 그대로 남고, 앱이 다른 이름으로 남깁니다.
//! - **알려진 한계**: 한쪽이 그 도트의 값을 이미 덮어써 겹치는 레코드가 없으면 감지하지
//!   못하고, 겹친 쓰기는 병합에서 사라집니다.
//! - **설치 ID 재발급**: 기존 공개 API의 조합(새 설치 ID, 상대 상태를 바탕으로 이 기기만의 쓰기를 새
//!   도트로 다시 씀, 비밀 칸은 core로 열어 새 도트로 다시 봉인)으로 되는 범위를 보입니다. 되지 않는
//!   범위는 [`reissue_by_replay`] 문서에 있습니다.

use std::collections::BTreeMap;

use passvault_core::{ContentHash, CoreError, EntryId, FieldPath, InstallId, VaultDir, VaultStamp};
use passvault_crdt::{CrdtError, Dot, EntryKind, FieldContent, VaultBody, paths};
use tempfile::TempDir;

use crate::support::{Device, NOW, entry, install, overwrite_vault, texts, with_ctx};

/// 볼트 폴더 둘: 원래 기기 A와, A의 폴더를 통째로 복사한 기기 A'.
struct CloneFixture {
    _tmp: TempDir,
    a_dir: VaultDir,
    a_stamp: VaultStamp,
    a: Device,
    copy_dir: VaultDir,
    copy_stamp: VaultStamp,
    copy: Device,
}

const E: u8 = 1;

/// A가 로그인 항목 하나를 저장한 뒤 폴더를 통째로 복사합니다. A'은 같은 설치 ID를 씁니다.
fn cloned() -> CloneFixture {
    let tmp = TempDir::new().unwrap();
    let a_dir = VaultDir::open(tmp.path().join("a")).unwrap();
    let mut a = Device::create(install(1));
    let e = entry(E);
    a.create_entry(e, EntryKind::Login);
    a.set_text(e, &paths::title(), "Example");
    a.set_text(e, &paths::username(), "dev@example.com");
    a.set_secret(e, &paths::password(), "test-secret-0001");
    let a_stamp = a.save(&a_dir, None).unwrap();

    let copy_dir = VaultDir::open(tmp.path().join("copy")).unwrap();
    let bytes = a_dir.read_vault().unwrap().unwrap();
    overwrite_vault(&copy_dir, &bytes);
    let copy = Device::open(&bytes, a.install);
    CloneFixture {
        _tmp: tmp,
        a_dir,
        a_stamp,
        a,
        copy_dir,
        copy_stamp: VaultStamp::of(&bytes),
        copy,
    }
}

/// 파일 동기화 도구가 A'의 파일을 A의 폴더로 옮긴 것을 흉내냅니다.
fn copy_file_over_a(c: &CloneFixture) -> Vec<u8> {
    let bytes = c.copy_dir.read_vault().unwrap().unwrap();
    overwrite_vault(&c.a_dir, &bytes);
    bytes
}

#[test]
fn clone_is_detected_and_the_incoming_file_is_kept() {
    let mut c = cloned();
    let e = entry(E);
    // 두 기기가 같은 도트 (A, n)으로 다른 값을 씁니다.
    assert_eq!(
        c.a.body.next_dot(c.a.install),
        c.copy.body.next_dot(c.copy.install)
    );
    c.a.set_secret(e, &paths::password(), "test-secret-0002");
    c.copy.set_secret(e, &paths::password(), "test-secret-0003");
    c.copy.save(&c.copy_dir, Some(c.copy_stamp)).unwrap();
    let incoming = copy_file_over_a(&c);

    // 저장 전 확인: 디스크 파일이 바뀌었으므로 덮어쓰지 않습니다.
    assert_eq!(
        c.a.save(&c.a_dir, Some(c.a_stamp)),
        Err(CoreError::VaultFileChanged)
    );
    assert_eq!(c.a_dir.read_vault().unwrap().unwrap(), incoming);

    // 다시 읽어 병합: 복제를 감지하고 거부하며 상태를 바꾸지 않습니다.
    let theirs = c.a.reread(&incoming).unwrap();
    assert_eq!(
        c.a.body.cloned_installs(&theirs),
        [c.a.install].into_iter().collect()
    );
    let before = c.a.body.clone();
    assert_eq!(c.a.body.merge(&theirs), Err(CrdtError::InstallCloned));
    assert_eq!(c.a.body, before);
    assert_eq!(
        c.a.body.merge_sync(&theirs, c.a.install, install(2)),
        Err(CrdtError::InstallCloned)
    );
    assert_eq!(c.a.body, before);
    assert_eq!(c.a.secrets(e, &paths::password()), ["test-secret-0002"]);

    // 원래 파일 보존: 앱이 다른 이름으로 남긴 파일은 들어온 바이트 그대로입니다. 그 뒤 A는 자기
    // 상태를 새 파일로 씁니다(남긴 파일은 "항목을 골라서 가져오기"의 재료).
    let kept = c.a_dir.set_aside_vault().unwrap().unwrap();
    assert_eq!(std::fs::read(&kept).unwrap(), incoming);
    let stamp = c.a.save(&c.a_dir, None).unwrap();
    assert_eq!(
        VaultStamp::of(&c.a_dir.read_vault().unwrap().unwrap()),
        stamp
    );
    assert_eq!(std::fs::read(&kept).unwrap(), incoming);
}

/// 알려진 한계: A가 겹친 도트의 값을 이미 덮어써 두 상태에 함께 남은 레코드가
/// 없으면 감지하지 못하고, A'의 겹친 쓰기는 A의 `clock`이 덮으므로 병합에서 사라집니다.
#[test]
fn clone_without_overlapping_records_is_not_detected() {
    let mut c = cloned();
    let e = entry(E);
    // A': (A, n) url, (A, n+1) 존재. A: (A, n) 제목, (A, n+1) 존재 → 제목을 다시 써서 (A, n+2),
    // (A, n+3)으로 덮습니다. 두 상태에 함께 남은 레코드가 없습니다.
    c.copy
        .set_text(e, &paths::url(), "https://copy.example.com");
    c.a.set_text(e, &paths::title(), "Example (A)");
    c.a.set_text(e, &paths::title(), "Example (A, again)");
    assert!(c.a.body.cloned_installs(&c.copy.body).is_empty());

    let mut ab = c.a.body.clone();
    ab.merge(&c.copy.body).unwrap();
    let mut ba = c.copy.body.clone();
    ba.merge(&c.a.body).unwrap();
    assert_eq!(ab, ba);
    // A'의 URL 쓰기가 사라졌습니다.
    assert!(
        texts(&ab, e, &paths::url()).is_empty(),
        "알려진 한계가 바뀌었으면 이 테스트를 고칩니다"
    );
    assert_eq!(texts(&ab, e, &paths::title()), ["Example (A, again)"]);
}

/// 감지 뒤 설치 ID 재발급을
/// 기존 공개 API의 조합으로 합니다. 재발급하는 기기(`me`, 복제된 설치 ID `cloned`)는 자기 상태를
/// 버리고, 받은 상태 `theirs`를 바탕으로 자기만의 쓰기를 새 설치 ID `fresh`의 새 도트로 다시 씁니다.
///
/// 다시 쓰는 값: `me`의 현재 값 중 도트가 `cloned`이고, `theirs`의 `clock`이 그 도트를 덮지 않거나
/// `theirs`가 같은 도트를 다른 자리·내용 해시로 기록한 것(감지된 쓰기). 비밀 칸은 core로 옛 도트의
/// AAD로 열어 새 도트로 다시 봉인합니다(AAD에 도트가 들어감).
///
/// 이 조합으로 되지 않는 것(새 API가 필요, 보고서에 모양을 적음):
/// - 같은 칸을 두 기기가 복제 뒤에 고쳤으면 다시 쓴 값이 상대 값을 덮습니다. 충돌로 남길 수 없습니다
///   (`set_text`·`set_sealed`는 본 값을 모두 덮음).
/// - 지우기만 한 연산(칸·태그 지우기)은 값을 남기지 않아 다시 쓸 수 없습니다.
/// - `theirs`의 `clock`이 덮지만 `theirs`에 기록이 없는 `cloned` 도트는 "복제 전에 함께 있다가 상대가
///   덮어쓴 값"과 "감지되지 않은 복제 쓰기"를 가릴 수 없어 다시 쓰지 않습니다(알려진 한계와 같음).
///   가리려면 복제된 순간의 `clock`(복제 지점)이 필요합니다.
/// - 상대가 지운 항목에 한 수정은 `edit_target`이 `NoEntry`로 거부합니다.
/// - 해석은 받지만 쓰기는 거부하는 값(10진수가 아닌 `["file_size"]`)은 그대로 다시 쓰면 `InvalidValue`입니다.
///   앱은 파일 참조의 `size`에서 다시 만들어 씁니다(`paths::file_size`). 이 도우미는 그런 값이 없는
///   상태만 다룹니다.
fn reissue_by_replay(me: &Device, theirs: &VaultBody, fresh: InstallId) -> VaultBody {
    let cloned = me.install;
    let recorded = records(theirs);
    // 다시 쓸 도트: `theirs`가 보지 못했거나, 같은 도트를 다른 자리·내용 해시로 기록한 것.
    let replay = |dot: &Dot, site: Site, hash: ContentHash| {
        dot.install() == cloned
            && match recorded.get(dot) {
                None => !theirs.clock().contains(dot),
                Some(r) => *r != (site, hash),
            }
    };
    let mut out = theirs.clone();
    let keys = me.keys();
    let hasher = keys.content_hasher();
    for (id, e) in me.body.entries() {
        let created = e
            .kind_register()
            .values()
            .any(|(d, v)| replay(d, Site::Kind(*id), v.hash));
        if created && out.entry(id).is_none() {
            out.create_entry(*id, e.kind().unwrap(), fresh, NOW, &hasher)
                .unwrap();
        }
        for (path, register) in e.fields() {
            for (dot, v) in register.values() {
                if !replay(dot, Site::Field(*id, path.clone()), v.hash) {
                    continue;
                }
                let next = out.next_dot(fresh).unwrap();
                match &v.value {
                    FieldContent::Text(text) => {
                        out.set_text(*id, path, next, text, NOW, &hasher).unwrap()
                    }
                    FieldContent::Sealed(sealed) => {
                        let plain =
                            with_ctx(id, path, dot, |ctx| keys.open_field(ctx, &v.hash, sealed))
                                .unwrap();
                        let (resealed, hash) =
                            with_ctx(id, path, &next, |ctx| keys.seal_field(ctx, &plain)).unwrap();
                        out.set_sealed(*id, path, next, hash, resealed, NOW, &hasher)
                            .unwrap();
                    }
                }
            }
        }
        for (tag, dots) in e.tag_dots() {
            if dots.iter().any(|(d, v)| replay(d, Site::Tag(*id), v.hash)) {
                out.add_tag(*id, tag, fresh, NOW, &hasher).unwrap();
            }
        }
    }
    for (id, register) in me.body.tombstones() {
        let deleted = register
            .values()
            .any(|(d, v)| replay(d, Site::Tombstone(*id), v.hash));
        if deleted && out.entry(id).is_some() {
            out.delete_entry(*id, fresh, &hasher).unwrap();
        }
    }
    out
}

/// 레코드의 자리. 태그는 태그 집합 전체가 한 자리입니다.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Site {
    Kind(EntryId),
    Field(EntryId, FieldPath),
    Tag(EntryId),
    Tombstone(EntryId),
}

/// 상태의 현재 값 레코드: 도트마다 자리와 내용 해시(공개 API만 씀).
fn records(body: &VaultBody) -> BTreeMap<Dot, (Site, ContentHash)> {
    let mut out = BTreeMap::new();
    for (id, e) in body.entries() {
        for (d, v) in e.kind_register().values() {
            out.insert(*d, (Site::Kind(*id), v.hash));
        }
        for (path, register) in e.fields() {
            for (d, v) in register.values() {
                out.insert(*d, (Site::Field(*id, path.clone()), v.hash));
            }
        }
        for (_, dots) in e.tag_dots() {
            for (d, v) in dots {
                out.insert(*d, (Site::Tag(*id), v.hash));
            }
        }
    }
    for (id, register) in body.tombstones() {
        for (d, v) in register.values() {
            out.insert(*d, (Site::Tombstone(*id), v.hash));
        }
    }
    out
}

#[test]
fn reissue_install_id_with_existing_api() {
    let mut c = cloned();
    let e = entry(E);
    let note = EntryId::from_bytes([0xd5; 16]);
    // A: 비밀번호를 바꿈. A': 아이디를 바꾸고 태그를 더하고 새 메모 항목을 만듦(서로 다른 칸).
    c.a.set_secret(e, &paths::password(), "test-secret-0002");
    c.copy.set_text(e, &paths::username(), "ops@example.com");
    c.copy.add_tag(e, "work");
    c.copy.create_entry(note, EntryKind::Note);
    c.copy.set_secret(note, &paths::notes(), "test-secret-0004");
    assert_eq!(c.a.body.merge(&c.copy.body), Err(CrdtError::InstallCloned));

    // A'이 A의 상태를 받아 복제를 알고, 새 설치 ID로 자기 쓰기를 다시 씁니다.
    let fresh = install(9);
    let rebuilt = reissue_by_replay(&c.copy, &c.a.body, fresh);
    c.copy.body = rebuilt;
    c.copy.install = fresh;
    assert!(c.a.body.cloned_installs(&c.copy.body).is_empty());

    // 이제 두 기기가 문제없이 합쳐지고 어느 쪽 쓰기도 사라지지 않습니다.
    crate::support::sync(&mut c.a, &mut c.copy);
    assert_eq!(c.a.secrets(e, &paths::password()), ["test-secret-0002"]);
    assert_eq!(c.a.texts(e, &paths::username()), ["ops@example.com"]);
    assert_eq!(
        c.a.body.entry(&e).unwrap().tags().collect::<Vec<_>>(),
        ["work"]
    );
    assert_eq!(c.a.secrets(note, &paths::notes()), ["test-secret-0004"]);
    // 다시 쓴 값의 도트는 새 설치 ID입니다.
    let (dot, _) =
        c.a.body
            .entry(&note)
            .unwrap()
            .field(&paths::notes())
            .unwrap()
            .values()
            .next()
            .unwrap();
    assert_eq!(dot.install(), fresh);
}
