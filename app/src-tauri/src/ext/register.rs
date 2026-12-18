//! 호스트 등록과 변조 감지.
//!
//! 사용자 영역 매니페스트(`~/Library/Application Support/Google/Chrome/NativeMessagingHosts/com.passvault.host.json`)를
//! 쓰고, 그 파일과 시스템 영역 파일(`/Library/Google/Chrome/NativeMessagingHosts/…`)이 우리 것인지 봅니다. 서명 확인은
//! [`Signature`]로 받아 판단 규칙을 임시 폴더로 시험합니다.
//!
//! # Security
//!
//! - Chrome 폴더가 이미 있을 때만 씁니다. `Google/`과 `Chrome/`을 만들지 않습니다. 링크인 Chrome 폴더나
//!   `NativeMessagingHosts/`에는 쓰지 않습니다.
//! - 매니페스트는 링크를 따르지 않고(`O_NOFOLLOW`) 막히지 않게(`O_NONBLOCK`) 열어 일반 파일이고 64 KiB 이하일 때만
//!   읽습니다. 모르는 키가 있으면 우리 것이 아닙니다.
//! - 남의 내용(다른 `allowed_origins`, 서명이 다른 `path`, 모르는 키)은 덮어쓰지 않고 `changed`입니다. 덮어쓰기는
//!   사용자가 "다시 등록"을 눌렀을 때만입니다. 시스템 영역은 쓰거나 지우지 않습니다.
//! - 결과에는 상태만 담고 경로와 파일 내용을 담지 않습니다.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use passvault_host::identity::{HOST_NAME, extension_origin};
use serde::Deserialize;

use super::{Registration, Reregistered};

/// 매니페스트를 읽는 상한.
const MANIFEST_MAX: u64 = 64 * 1024;

/// 등록에 쓰는 자리.
#[derive(Debug, Clone)]
pub(crate) struct Places {
    /// Chrome 사용자 데이터 폴더(`~/Library/Application Support/Google/Chrome`).
    pub(crate) chrome: PathBuf,
    /// 시스템 영역 매니페스트 파일.
    pub(crate) system: PathBuf,
    /// 지금 실행 중인 앱 옆의 호스트(`<번들>/Contents/MacOS/passvault-host`, 개발 빌드는 `target/<프로필>/`).
    pub(crate) host: PathBuf,
    /// 번들에서 실행 중인지. 번들이 아닌 개발 실행은 사용자 영역 매니페스트를 쓰지 않습니다.
    pub(crate) bundled: bool,
}

impl Places {
    fn user_dir(&self) -> PathBuf {
        self.chrome.join("NativeMessagingHosts")
    }

    fn user_file(&self) -> PathBuf {
        self.user_dir().join(format!("{HOST_NAME}.json"))
    }
}

/// 매니페스트가 가리키는 호스트의 서명 확인.
pub(crate) trait Signature {
    /// 3.4의 요구 조건(배포판은 팀 ID·식별자, ad-hoc·개발 빌드는 지금 앱 옆 호스트의 cdhash)을 만족하는지.
    fn ours(&self, path: &Path) -> bool;
    /// 배포판 요구 조건(같은 팀 ID와 호스트 식별자)을 만족하는지. 다른 자리의 PassVault(앱을 옮김)를 알아봅니다.
    fn distribution(&self, path: &Path) -> bool;
}

/// 매니페스트 모양. 모르는 키가 있으면 해석하지 않습니다.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    name: String,
    /// 아는 키라 받아들이기만 합니다.
    #[serde(default, rename = "description")]
    _description: Option<String>,
    path: PathBuf,
    #[serde(rename = "type")]
    kind: String,
    allowed_origins: Vec<String>,
}

impl Manifest {
    /// `path` 밖의 값이 기대한 것과 같은지(이름, 종류, 허용 출처 하나).
    fn ours_except_path(&self) -> bool {
        self.name == HOST_NAME
            && self.kind == "stdio"
            && self.allowed_origins == [extension_origin()]
    }

    /// 지금 앱의 호스트를 가리키는 우리 매니페스트인지(이름·종류·허용 출처, 경로, 그 파일의 서명).
    fn is_current(&self, places: &Places, signature: &dyn Signature) -> bool {
        self.ours_except_path() && self.path == places.host && signature.ours(&self.path)
    }
}

/// 파일 하나를 본 결과.
enum Found {
    Missing,
    /// 링크, 일반 파일이 아님, 64 KiB 초과, 읽기 오류, JSON·모양이 아님.
    Foreign,
    Manifest(Manifest),
}

fn read_manifest(path: &Path) -> Found {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path);
    let mut file = match file {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Found::Missing,
        Err(_) => return Found::Foreign,
    };
    let Ok(meta) = file.metadata() else {
        return Found::Foreign;
    };
    if !meta.is_file() || meta.len() > MANIFEST_MAX {
        return Found::Foreign;
    }
    let mut bytes = Vec::new();
    if (&mut file)
        .take(MANIFEST_MAX + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return Found::Foreign;
    }
    serde_json::from_slice(&bytes).map_or(Found::Foreign, Found::Manifest)
}

/// 우리가 쓰는 매니페스트 내용.
fn expected(host: &Path) -> Option<Vec<u8>> {
    let manifest = serde_json::json!({
        "name": HOST_NAME,
        "description": "PassVault",
        "path": host.to_str()?,
        "type": "stdio",
        "allowed_origins": [extension_origin()],
    });
    serde_json::to_vec_pretty(&manifest).ok()
}

/// 폴더가 링크가 아닌 폴더인지(`lstat`).
fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir())
}

/// 사용자 영역 매니페스트를 씁니다: `NativeMessagingHosts/`가 없으면 0700으로 만들고(링크면 거부),
/// 무작위 이름 임시 파일(`O_EXCL`, 0644)에 쓰고 이름을 바꿉니다.
fn write_user(places: &Places) -> io::Result<()> {
    let content = expected(&places.host).ok_or(io::ErrorKind::InvalidInput)?;
    let dir = places.user_dir();
    match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new().mode(0o700).create(&dir)?;
        }
        Err(error) => return Err(error),
    }
    super::write_replacing(&places.user_file(), 0o644, |file| file.write_all(&content))
}

/// 사용자 영역 파일의 상태. 쓸 수 있으면(번들, `write`) 없을 때 쓰고 다른 자리의 PassVault를 지금 경로로 고칩니다.
fn user_state(places: &Places, signature: &dyn Signature) -> Registration {
    if !is_real_dir(&places.chrome) {
        return Registration::Absent;
    }
    let written = || match write_user(places) {
        Ok(()) => Registration::Ok,
        Err(_) => Registration::Missing,
    };
    match read_manifest(&places.user_file()) {
        Found::Missing if places.bundled => written(),
        Found::Missing => Registration::Missing,
        Found::Manifest(manifest) if manifest.is_current(places, signature) => Registration::Ok,
        // 다른 자리의 PassVault(앱을 옮김, 다른 사본)이면 지금 앱의 경로로 조용히 다시 씁니다.
        Found::Manifest(manifest)
            if places.bundled
                && manifest.ours_except_path()
                && manifest.path != places.host
                && signature.distribution(&manifest.path) =>
        {
            written()
        }
        Found::Foreign | Found::Manifest(_) => Registration::Changed,
    }
}

/// 시스템 영역 파일에 남의 매니페스트가 있는지. 없거나 우리 것이면 거짓입니다.
fn system_foreign(places: &Places, signature: &dyn Signature) -> bool {
    match read_manifest(&places.system) {
        Found::Missing => false,
        Found::Foreign => true,
        Found::Manifest(manifest) => !manifest.is_current(places, signature),
    }
}

/// 등록하고 변조를 봅니다: 앱 시작, 연결을 켤 때, 설정 화면을 열 때.
pub(crate) fn check(places: &Places, signature: &dyn Signature) -> Registration {
    let user = user_state(places, signature);
    if system_foreign(places, signature) {
        return Registration::Changed;
    }
    user
}

/// "다시 등록": Chrome 폴더가 있고 번들이면 사용자 영역 파일을 기대한 내용으로 다시 씁니다(남의 내용을 지움).
/// 쓰지 못했거나(개발 실행 포함) 쓴 뒤에도 사용자 영역이 우리 것이 아니면 `failed`, 사용자 영역은 맞지만 시스템 영역에
/// 남의 매니페스트가 남으면 `remains`(앱이 지울 수 없음), Chrome 폴더가 없으면 `absent`입니다.
pub(crate) fn reregister(places: &Places, signature: &dyn Signature) -> Reregistered {
    if !is_real_dir(&places.chrome) {
        return Reregistered::Absent;
    }
    if !places.bundled
        || write_user(places).is_err()
        || user_state(places, signature) != Registration::Ok
    {
        return Reregistered::Failed;
    }
    if system_foreign(places, signature) {
        Reregistered::Remains
    } else {
        Reregistered::Ok
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    /// 서명 대역: `ours`는 지금 호스트 경로만, `distribution`은 `other`만 참입니다.
    struct Fake {
        ours: PathBuf,
        distribution: Option<PathBuf>,
    }

    impl Signature for Fake {
        fn ours(&self, path: &Path) -> bool {
            path == self.ours
        }

        fn distribution(&self, path: &Path) -> bool {
            self.distribution.as_deref() == Some(path)
        }
    }

    fn places(tmp: &tempfile::TempDir, bundled: bool) -> (Places, Fake) {
        let places = Places {
            chrome: tmp.path().join("Google/Chrome"),
            system: tmp.path().join("system/com.passvault.host.json"),
            host: tmp
                .path()
                .join("PassVault.app/Contents/MacOS/passvault-host"),
            bundled,
        };
        let fake = Fake {
            ours: places.host.clone(),
            distribution: None,
        };
        (places, fake)
    }

    fn manifest_with(path: &str, origin: &str, extra: &str) -> String {
        format!(
            r#"{{"name":"{HOST_NAME}","description":"PassVault","path":"{path}","type":"stdio","allowed_origins":["{origin}"]{extra}}}"#
        )
    }

    /// Chrome 폴더가 없으면 아무것도 쓰지 않고 `absent`입니다. Chrome 폴더를 만들지 않습니다.
    #[test]
    fn nothing_is_written_without_chrome() {
        let tmp = tempfile::tempdir().unwrap();
        let (places, fake) = places(&tmp, true);
        assert_eq!(check(&places, &fake), Registration::Absent);
        assert!(!tmp.path().join("Google").exists());
        assert_eq!(reregister(&places, &fake), Reregistered::Absent);
        assert!(!tmp.path().join("Google").exists());
    }

    /// 없으면 써서 `ok`이고(폴더 0700, 파일 0644), 다시 봐도 `ok`입니다. 개발 실행은 쓰지 않고 `missing`입니다.
    #[test]
    fn missing_manifest_is_written_in_a_bundle() {
        let tmp = tempfile::tempdir().unwrap();
        let (dev, fake) = places(&tmp, false);
        fs::create_dir_all(&dev.chrome).unwrap();
        assert_eq!(check(&dev, &fake), Registration::Missing);
        assert!(!dev.user_dir().exists());

        let (places, fake) = places(&tmp, true);
        assert_eq!(check(&places, &fake), Registration::Ok);
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&places.user_dir()), 0o700);
        assert_eq!(mode(&places.user_file()), 0o644);
        let Found::Manifest(written) = read_manifest(&places.user_file()) else {
            unreachable!("매니페스트여야 합니다");
        };
        assert!(written.ours_except_path());
        assert_eq!(written.path, places.host);
        assert_eq!(check(&places, &fake), Registration::Ok);
        // 임시 파일이 남지 않습니다.
        assert_eq!(fs::read_dir(places.user_dir()).unwrap().count(), 1);
    }

    /// 남의 내용은 덮어쓰지 않고 `changed`입니다. "다시 등록"만 덮어씁니다.
    #[test]
    fn foreign_manifests_are_reported_not_overwritten() {
        let host = |places: &Places| places.host.to_str().unwrap().to_owned();
        type Content = Box<dyn Fn(&Places) -> String>;
        let cases: Vec<(&str, Content)> = vec![
            (
                "other origin",
                Box::new(move |p| manifest_with(&host(p), "chrome-extension://other/", "")),
            ),
            (
                "unknown key",
                Box::new(move |p| manifest_with(&host(p), &extension_origin(), r#","extra":1"#)),
            ),
            (
                "other path",
                Box::new(|_| manifest_with("/tmp/evil-host", &extension_origin(), "")),
            ),
            ("not json", Box::new(|_| "not json".to_owned())),
            ("too large", Box::new(|_| " ".repeat(70 * 1024))),
        ];
        for (name, content) in cases {
            let tmp = tempfile::tempdir().unwrap();
            let (places, fake) = places(&tmp, true);
            fs::create_dir_all(places.user_dir()).unwrap();
            let text = content(&places);
            fs::write(places.user_file(), &text).unwrap();
            assert_eq!(check(&places, &fake), Registration::Changed, "{name}");
            assert_eq!(
                fs::read_to_string(places.user_file()).unwrap(),
                text,
                "{name}"
            );
            assert_eq!(reregister(&places, &fake), Reregistered::Ok, "{name}");
        }
    }

    /// 링크인 매니페스트는 따라가지 않고 `changed`입니다. 서명이 맞지 않는 같은 경로도 `changed`입니다.
    #[test]
    fn links_and_bad_signatures_are_changed() {
        let tmp = tempfile::tempdir().unwrap();
        let (places, fake) = places(&tmp, true);
        fs::create_dir_all(places.user_dir()).unwrap();
        let real = tmp.path().join("real.json");
        fs::write(
            &real,
            manifest_with(places.host.to_str().unwrap(), &extension_origin(), ""),
        )
        .unwrap();
        std::os::unix::fs::symlink(&real, places.user_file()).unwrap();
        assert_eq!(check(&places, &fake), Registration::Changed);

        fs::remove_file(places.user_file()).unwrap();
        fs::copy(&real, places.user_file()).unwrap();
        assert_eq!(check(&places, &fake), Registration::Ok);
        let unsigned = Fake {
            ours: PathBuf::from("/nowhere"),
            distribution: None,
        };
        assert_eq!(check(&places, &unsigned), Registration::Changed);
    }

    /// 다른 자리의 PassVault(배포판 서명)를 가리키면 지금 경로로 조용히 다시 씁니다(앱을 옮김).
    #[test]
    fn moved_app_is_rewritten_quietly() {
        let tmp = tempfile::tempdir().unwrap();
        let (places, mut fake) = places(&tmp, true);
        let old = "/Applications/Old PassVault.app/Contents/MacOS/passvault-host";
        fake.distribution = Some(PathBuf::from(old));
        fs::create_dir_all(places.user_dir()).unwrap();
        fs::write(
            places.user_file(),
            manifest_with(old, &extension_origin(), ""),
        )
        .unwrap();
        assert_eq!(check(&places, &fake), Registration::Ok);
        let Found::Manifest(written) = read_manifest(&places.user_file()) else {
            unreachable!("매니페스트여야 합니다");
        };
        assert_eq!(written.path, places.host);
    }

    /// 시스템 영역에 남의 매니페스트가 있으면 사용자 영역이 맞아도 `changed`이고, 다시 등록해도 남습니다.
    /// 우리 것이면 통과합니다. Chrome 폴더가 없어도 시스템 영역은 봅니다.
    #[test]
    fn system_manifest_is_checked_but_never_written() {
        let tmp = tempfile::tempdir().unwrap();
        let (places, fake) = places(&tmp, true);
        fs::create_dir_all(places.system.parent().unwrap()).unwrap();
        let foreign = manifest_with("/tmp/evil-host", &extension_origin(), "");
        fs::write(&places.system, &foreign).unwrap();
        assert_eq!(check(&places, &fake), Registration::Changed);
        fs::create_dir_all(&places.chrome).unwrap();
        assert_eq!(reregister(&places, &fake), Reregistered::Remains);
        assert_eq!(fs::read_to_string(&places.system).unwrap(), foreign);

        let ours = manifest_with(places.host.to_str().unwrap(), &extension_origin(), "");
        fs::write(&places.system, ours).unwrap();
        assert_eq!(check(&places, &fake), Registration::Ok);
    }
}
