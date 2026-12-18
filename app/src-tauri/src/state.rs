//! 앱 상태와 볼트 폴더 위치.
//!
//! 볼트가 없음, 잠김, 열림 세 상태와, 볼트가 없을 때의 처음 설정(`setup` 모듈), 잠금 해제 중에 잠깐 두는 것(무거운
//! KDF 확인을 기다리는 비밀번호, 확인한 복구 키)을 둡니다(`unlock` 모듈).
//!
//! # Security
//!
//! [`AppState::lock`]은 열린 볼트의 키와 본문(본문 JSON과 해석한 본문), 기다리는 비밀번호와 복구 키, 처음 설정의
//! 키를 모두 버리고(각 타입의 `Drop`이 지움) 잠금 세대를 올립니다. 잠그기 전에 시작한 잠금 해제(Argon2)가 잠근
//! 뒤에 끝나면 세대가 달라 결과를 두지 않습니다. 우리가 클립보드에 넣은 값이 남아 있으면 그것도 비웁니다.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use passvault_core::{CoreError, InstallId, RecoveryPhrase, VaultDir};
use serde::Serialize;

use crate::attachment::{PendingExport, StagedFile};
use crate::backup::PendingRestore;
use crate::clipboard::{Clipboard, Copied};
use crate::commands::CommandError;
use crate::ext::Pending as ExtPending;
use crate::import::OpenedFile;
use crate::rotate::PendingRotation;
use crate::setup::{Pending, has_remnants};
use crate::unlock::{DEFAULT_AUTO_LOCK_SECS, OpenVault, PendingKdf};

/// 볼트 폴더 이름. OS별 로컬 앱 데이터 폴더(Tauri `local_data_dir`) 안에 둡니다.
///
/// - macOS: `~/Library/Application Support/PassVault`
/// - Windows: `%LOCALAPPDATA%\PassVault`(로밍 프로필 아님)
///
/// `local_data_dir`는 macOS에서 `~/Library/Application Support`, Windows에서 로컬 앱 데이터
/// 폴더(`FOLDERID_LocalAppData`)입니다(tauri 2.13 `path/desktop.rs`). 모바일 위치(iOS 백업 제외,
/// Android `noBackupFilesDir`)는 5단계에서 정합니다.
/// 호스트가 소켓을 찾는 폴더 이름과 같은 값입니다(`passvault_host::identity::VAULT_FOLDER`).
pub(crate) const VAULT_FOLDER_NAME: &str = passvault_host::identity::VAULT_FOLDER;

/// 화면이 다음 화면을 고르는 데 쓰는 볼트 상태.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum VaultPresence {
    /// 볼트 파일도 직전 버전(`vault.bak`)도 없습니다. 시작 화면으로 갑니다.
    None,
    /// 볼트 파일이나 직전 버전이 있고 잠겨 있습니다. 잠금 화면으로 갑니다.
    Locked,
    /// 볼트가 열려 있습니다. 잠그면 창을 새로 만들므로 보통 화면은 이 값을 받지 않습니다.
    Unlocked,
    /// 볼트 파일도 `vault.bak`도 없지만 옛 볼트의 스냅샷이나 첨부(`blobs/`)가 남아 있습니다. 시작 화면으로
    /// 가되 새 볼트는 만들지 않습니다(`setup::has_remnants`). 처리는 복원 흐름이 정합니다.
    Remnants,
}

/// `app_status` 명령이 돌려주는 값.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct AppStatus {
    /// 볼트 상태.
    pub(crate) vault: VaultPresence,
}

/// 앱 상태. Tauri가 관리하고(`Manager::manage`) 명령이 `State`로 받습니다.
///
/// # Security
///
/// 볼트 폴더는 [`VaultDir`]로만 다룹니다. 링크·정션 거부와 사용자 전용 권한은 `VaultDir::open`이
/// 합니다. 폴더 경로에는 사용자 이름이 들어 있을 수 있어 `Debug`를 두지 않고 오류와
/// 화면으로 내보내지 않습니다.
pub(crate) struct AppState {
    root: PathBuf,
    /// 연 볼트 폴더. 처음 상태를 물을 때 열고, 오류가 나면 비워 다음에 다시 엽니다. 잠금은 폴더를 꺼낼 때만
    /// 잡고, Argon2와 저장은 잠금 밖에서 합니다(상태 확인이 잠금 해제를 기다리지 않게).
    vault: Mutex<Option<Arc<VaultDir>>>,
    /// 처음 설정 중인 볼트(키와 복구 키). 비밀번호를 받은 뒤 저장하거나 그만둘 때까지만 있습니다.
    setup: Mutex<SetupSlot>,
    /// 잠금 해제 상태. 다른 잠금과 함께 잡지 않습니다. 예외: 복사는 세션 잠금을 잡은 채 클립보드에 넣습니다(잠금과
    /// 섞이지 않게, [`Self::with_open`]). 순서는 늘 세션 → 클립보드이고 그 반대로 잡는 곳은 없습니다.
    session: Mutex<Session>,
    /// 저장이 끝나거나 잠글 때 깨웁니다. 저장하는 동안([`Slot::Saving`]) 읽기·복사·다음 저장이 이것을 기다립니다
    /// ([`Self::edit`]).
    saved: Condvar,
    /// 클립보드(넣은 값의 변경 번호와 비울 시각).
    clipboard: Clipboard,
    /// 백업 진행 중 대화상자의 "첨부 N개 중 M개"(`backup_progress`). 세션 잠금과 따로 둡니다(일하는 동안 읽음).
    progress: Mutex<Option<(u32, u32)>>,
    /// 디스크의 볼트 파일을 곧바로 다시 보라는 요청(창이 초점을 받음, `crate::file_watch`). 감시 스레드가 가져갑니다.
    check_requested: AtomicBool,
    /// 시간이 지난 세션을 그 자리에서 잠근 뒤 부릅니다([`Self::open_session`]). 앱은 main 창을 새로 만드는 일을 둡니다
    /// (`lock::replace_window_later`). 테스트는 두지 않습니다.
    on_expire: OnceLock<Box<dyn Fn() + Send + Sync>>,
}

/// 잠금 해제 상태. `Debug`가 없습니다.
struct Session {
    /// [`AppState::lock`]마다 오릅니다. 잠금 해제를 시작할 때 읽어 끝날 때 비교합니다.
    epoch: u64,
    /// 열린 볼트, 확인을 기다리는 비밀번호, 확인한 복구 키 중 하나입니다.
    slot: Slot,
    /// 지금 main 창의 이름(`main`, `main-<번호>`)입니다. 잠그면 비우고, 새 창을 만들면 그 이름을 둡니다
    /// ([`AppState::attach_window`]). 잠금 해제 명령은 부른 창이 이 창일 때만 받습니다. 잠근 뒤에 도착한 옛 창의
    /// 명령이 볼트를 열지 못하게 하려는 것입니다.
    window: Option<String>,
    /// 마지막으로 사용자가 앱을 쓴 때(자동 잠금).
    last_activity: Instant,
    /// 열린 볼트에 쓸 때 쓰는 것들(설치 ID, 고른 첨부, 확인을 기다리는 내보내기). 잠그면 버립니다.
    edit: EditSlot,
    /// 진행 중인 백업 복원·가져오기(연 백업의 키, 비밀번호 확인 단계, 묶음 핸들). 잠그면 버립니다(`crate::backup`).
    restore: Option<Box<PendingRestore>>,
    /// 앱 확인을 기다리는 확장 복사 요청. 비밀값은 없습니다. 잠그면 버리고 잠금 해제 뒤에 다시 띄우지
    /// 않습니다.
    ext_pending: Option<ExtPending>,
}

/// 열린 볼트에 쓸 때 쓰는 것들입니다. 잠그면 버립니다(첨부 평문은 `Drop`이 지움). `Debug`가 없습니다.
#[derive(Default)]
pub(crate) struct EditSlot {
    /// 이 설치의 ID(`device.json`). 처음 저장할 때 읽거나 만듭니다(`save::install_id`).
    pub(crate) install: Option<InstallId>,
    /// "파일 고르기"로 읽어 둔 첨부. 저장하면 블롭으로 쓰고 비웁니다.
    pub(crate) staged: Option<StagedFile>,
    /// 동기화 폴더·다운로드 폴더라 확인을 기다리는 내보내기.
    pub(crate) export: Option<PendingExport>,
    /// 지난 저장이 실패했습니다. 이름 바꾸기 뒤의 오류로 디스크에 쓰였을 수 있으므로 다음 쓰기 전에 디스크를 따라잡습니다
    /// (`save::catch_up`).
    pub(crate) unsure: bool,
    /// 동기화 폴더·다운로드 폴더라 확인을 기다리는 백업 내보내기의 경로(`backup_export_confirm`).
    pub(crate) backup_export: Option<PathBuf>,
    /// 마지막으로 내보낸 백업의 경로("폴더에서 보기", `backup_reveal`). 화면에 보내지 않습니다.
    pub(crate) last_backup: Option<PathBuf>,
    /// 세 단어 확인을 기다리는 키 교체(복구 키 재발급, "유출이 의심됩니다", `crate::rotate`). 새 키 세대의 키와 복구
    /// 키를 들고 있고 잠그면 지워집니다.
    pub(crate) rotation: Option<PendingRotation>,
    /// 메모장 가져오기의 "파일 열기"로 읽어 둔 글(`crate::import`). 화면으로 보내지 않고 저장할 때 씁니다.
    pub(crate) import: Option<OpenedFile>,
}

/// 잠금 해제를 시작할 때 읽은 잠금 세대입니다. 끝나면 [`AppState::install`]에 넘깁니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Epoch(u64);

/// 처음 설정 칸. `generation`은 `cancel_setup`마다 오릅니다. Argon2를 도는 동안 설정을 버렸으면, 그 뒤에
/// 끝난 `setup_begin`은 시작할 때의 번호와 달라 설정을 두지 않습니다.
#[derive(Default)]
struct SetupSlot {
    generation: u64,
    pending: Option<Pending>,
}

impl AppState {
    /// `root`를 볼트 폴더로 쓰는 상태를 만듭니다. 폴더는 아직 열지 않습니다.
    pub(crate) fn new(root: PathBuf) -> Self {
        Self::with_clipboard(root, Clipboard::system())
    }

    /// 클립보드를 골라 만듭니다(테스트는 OS 클립보드 대역).
    pub(crate) fn with_clipboard(root: PathBuf, clipboard: Clipboard) -> Self {
        Self {
            root,
            vault: Mutex::new(None),
            setup: Mutex::new(SetupSlot::default()),
            session: Mutex::new(Session {
                epoch: 0,
                slot: Slot::Nothing,
                window: None,
                last_activity: Instant::now(),
                edit: EditSlot::default(),
                restore: None,
                ext_pending: None,
            }),
            saved: Condvar::new(),
            clipboard,
            progress: Mutex::new(None),
            check_requested: AtomicBool::new(false),
            on_expire: OnceLock::new(),
        }
    }

    /// 시간이 지난 세션을 그 자리에서 잠근 뒤 할 일을 둡니다(앱을 만들 때 한 번, main 창 교체). 두 번째부터는 무시합니다.
    pub(crate) fn set_on_expire(&self, hook: impl Fn() + Send + Sync + 'static) {
        let _ = self.on_expire.set(Box::new(hook));
    }

    /// 볼트 폴더 경로(감시 스레드와 단일 실행 잠금 파일이 씀). 화면이나 오류로 내보내지 않습니다.
    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    /// 디스크의 볼트 파일을 곧바로 다시 보게 합니다(창이 초점을 받을 때, `crate::file_watch`). 감시를 하지 못하는
    /// 플랫폼(Windows)은 이것과 저장 직전 확인으로만 앱 밖 변경을 봅니다.
    pub(crate) fn request_check(&self) {
        self.check_requested.store(true, Ordering::Release);
    }

    /// [`Self::request_check`]가 있었으면 지우고 `true`입니다.
    pub(crate) fn take_check_request(&self) -> bool {
        self.check_requested.swap(false, Ordering::AcqRel)
    }

    /// 볼트가 열려 있으면 디스크의 볼트 파일이 앱 밖에서 바뀌었는지 보고 다룹니다(`crate::external::check`). 감시
    /// 스레드가 부릅니다. 창을 보지 않고 사용자가 앱을 쓴 것으로 세지 않습니다. 오류는 다음 변경 때 다시 보므로
    /// 돌려주기만 합니다. 열린 볼트 폴더는 오류에도 버리지 않습니다(다시 열면 다른 쓰기의 임시 파일을 지울 수 있음).
    ///
    /// 파일을 읽고 비교하는 일(큰 볼트에서 수십 ms)은 세션을 잡지 않고 먼저 합니다. 이 앱의 저장이 낸 알림처럼 바뀐 것이
    /// 없으면 읽기·복사 명령을 기다리게 하지 않습니다. 바뀌었을 때만 열린 볼트를 꺼내 다시 보고 다룹니다.
    pub(crate) fn check_disk(&self) -> Result<(), CommandError> {
        let Ok(expected) = self
            .open_session(None)
            .and_then(|session| match &session.slot {
                Slot::Open(open) => Ok(open.expected),
                _ => Err(CommandError::VaultLocked),
            })
        else {
            return Ok(());
        };
        self.with_dir(|dir| {
            let changed = crate::external::changed(dir, expected);
            Ok::<_, CoreError>(changed.and_then(|changed| match changed {
                Some(_) => {
                    self.edit_unattended(|open, slot| crate::external::check(dir, open, slot))
                }
                None => Ok(()),
            }))
        })?
    }

    /// 앱의 클립보드.
    pub(crate) fn clipboard(&self) -> &Clipboard {
        &self.clipboard
    }

    fn session(&self) -> MutexGuard<'_, Session> {
        self.session.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 새로 만든 main 창의 이름을 둡니다(`window.rs`). 잠금 해제 명령은 이 창에서 온 것만 받습니다.
    pub(crate) fn attach_window(&self, label: &str) {
        self.session().window = Some(label.to_owned());
    }

    /// 지금 main 창의 이름. 잠근 뒤 새 창이 붙기 전에는 없습니다(확장 알림을 보낼 창, `crate::ext`).
    pub(crate) fn main_window(&self) -> Option<String> {
        self.session().window.clone()
    }

    /// main 창을 바꾸기 전에 지금 창의 이름을 비웁니다(`lock::replace_window`). 새 창이 붙을 때까지 어느 창의
    /// 잠금 해제·읽기 명령도 받지 않습니다. 잠금([`Self::lock`])과 처음 설정을 마친 뒤의 창 교체가 같은 규칙을
    /// 따릅니다.
    pub(crate) fn detach_window(&self) {
        self.session().window = None;
    }

    /// 부른 창이 지금 main 창이고 볼트가 열려 있을 때의 세션입니다. 저장하는 동안([`Slot::Saving`])은 저장이 끝나거나
    /// 잠글 때까지 기다립니다(`Condvar`가 세션 잠금을 놓고 기다리므로 잠금은 저장을 기다리지 않음). 아니면
    /// `vault_locked`입니다.
    ///
    /// `window`가 `None`이면 창을 보지 않습니다(감시 스레드의 [`Self::edit_unattended`], 확장 요청).
    ///
    /// 자동 잠금 시간이 이미 지났으면 감시 스레드가 깨기를 기다리지 않고 그 자리에서 잠그고 `vault_locked`입니다.
    /// 읽기·복사·저장이 시간이 지난 세션으로 처리되는 틈을 없앱니다.
    fn open_session(&self, window: Option<&str>) -> Result<MutexGuard<'_, Session>, CommandError> {
        let mut session = self.session();
        loop {
            if window.is_some_and(|window| session.window.as_deref() != Some(window)) {
                return Err(CommandError::VaultLocked);
            }
            match session.slot {
                Slot::Open(_)
                    if session.idle_left(Instant::now(), false) == Some(Duration::ZERO) =>
                {
                    drop(session);
                    self.expire();
                    return Err(CommandError::VaultLocked);
                }
                Slot::Open(_) => return Ok(session),
                Slot::Saving { .. } => {
                    session = self
                        .saved
                        .wait(session)
                        .unwrap_or_else(PoisonError::into_inner);
                }
                _ => return Err(CommandError::VaultLocked),
            }
        }
    }

    /// 열린 볼트로 `f`를 부릅니다(목록·검색·상세·한 칸 보기, 복사). 부른 창이 지금 main 창이 아니거나
    /// 볼트가 열려 있지 않으면 `vault_locked`입니다. `f`는 세션 잠금 안에서 돌므로 짧게 끝나는 일만 합니다(디스크·
    /// Argon2 없음, 복사는 클립보드 넣기 한 번). 저장 중이면 저장이 끝난 뒤의 볼트로 부릅니다.
    pub(crate) fn with_open<T>(
        &self,
        window: &str,
        f: impl FnOnce(&OpenVault) -> Result<T, CommandError>,
    ) -> Result<T, CommandError> {
        self.with_open_as(Some(window), f)
    }

    fn with_open_as<T>(
        &self,
        window: Option<&str>,
        f: impl FnOnce(&OpenVault) -> Result<T, CommandError>,
    ) -> Result<T, CommandError> {
        let session = self.open_session(window)?;
        match &session.slot {
            Slot::Open(open) => f(open),
            _ => Err(CommandError::VaultLocked),
        }
    }

    /// 열린 볼트를 세션에서 꺼내 `f`로 고치고(저장) 돌려놓습니다. 창·잠금 확인은 [`Self::with_open`]과 같고,
    /// 사용자가 앱을 쓴 것으로 셉니다.
    ///
    /// `f`는 세션 잠금 밖에서 돕니다(디스크 쓰기와 fsync). 그동안 세션에는 [`Slot::Saving`]을 두어 읽기·복사·다른
    /// 저장은 기다리고, 잠금(`lock`, main 스레드의 시스템 알림 포함)은 기다리지 않고 바로 잠급니다. 저장 중에
    /// 잠갔으면(세대가 바뀜) 끝난 뒤 열린 볼트를 돌려놓지 않고 버립니다(키가 지워짐). 처음 설정의 저장(`finish_setup`)과
    /// 같은 방식입니다.
    ///
    /// `f`가 받는 [`EditSlot`]은 세션의 것을 꺼낸 것입니다. 끝나면 남은 것을 돌려놓습니다(잠갔으면 버림).
    pub(crate) fn edit<T>(
        &self,
        window: &str,
        f: impl FnOnce(&mut OpenVault, &mut EditSlot) -> Result<T, CommandError>,
    ) -> Result<T, CommandError> {
        self.edit_as(Some(window), f)
    }

    /// 창 없이 열린 볼트를 꺼내 `f`로 고칩니다(감시 스레드가 앱 밖 변경을 다룸, `crate::external`). [`Self::edit`]과
    /// 같되 창을 보지 않고 사용자가 앱을 쓴 것으로 세지 않습니다(앱 밖의 변경이 자동 잠금 시계를 되돌리지 않게). 볼트가
    /// 열려 있지 않으면 `vault_locked`입니다.
    pub(crate) fn edit_unattended<T>(
        &self,
        f: impl FnOnce(&mut OpenVault, &mut EditSlot) -> Result<T, CommandError>,
    ) -> Result<T, CommandError> {
        self.edit_as(None, f)
    }

    fn edit_as<T>(
        &self,
        window: Option<&str>,
        f: impl FnOnce(&mut OpenVault, &mut EditSlot) -> Result<T, CommandError>,
    ) -> Result<T, CommandError> {
        let (mut open, mut slot, epoch) = {
            let mut session = self.open_session(window)?;
            // open_session이 열린 볼트를 확인했으므로 else는 오지 않습니다.
            let Slot::Open(open) = std::mem::replace(&mut session.slot, Slot::Nothing) else {
                return Err(CommandError::VaultLocked);
            };
            session.slot = Slot::Saving {
                auto_lock_secs: open.auto_lock_secs,
            };
            if window.is_some() {
                session.note_activity(Instant::now(), false);
            }
            let slot = std::mem::take(&mut session.edit);
            (open, slot, session.epoch)
        };
        let result = f(&mut open, &mut slot);
        {
            let mut session = self.session();
            if session.epoch == epoch && matches!(session.slot, Slot::Saving { .. }) {
                session.slot = Slot::Open(open);
                session.edit = slot;
            }
        }
        self.saved.notify_all();
        result
    }

    /// 열린 볼트로 글자를 만들어 클립보드에 넣습니다(`vault_copy`, `vault_copy_env`). `make`는 만든 글자를 넘겨받은
    /// `put`에 빌려 주고, `put`은 보안 설정의 삭제 시간으로 넣습니다. 세션 잠금 안에서 넣으므로 잠금과 섞이지 않습니다
    /// (잠근 뒤에는 넣지 않고, 넣은 값은 [`Self::lock`]이 비움). 창·잠금 확인은 [`Self::with_open`]과 같습니다.
    pub(crate) fn copy(
        &self,
        window: &str,
        make: impl FnOnce(
            &OpenVault,
            &mut dyn FnMut(&str) -> Result<Copied, CommandError>,
        ) -> Result<Copied, CommandError>,
    ) -> Result<Copied, CommandError> {
        self.copy_as(Some(window), make)
    }

    /// 창 없이 열린 볼트로 `f`를 부릅니다(확장 요청, `crate::ext`). [`Self::with_open`]과 같되 창을 보지 않고 사용자가
    /// 앱을 쓴 것으로 세지 않습니다(확장 요청은 활동이 아님).
    pub(crate) fn with_open_unattended<T>(
        &self,
        f: impl FnOnce(&OpenVault) -> Result<T, CommandError>,
    ) -> Result<T, CommandError> {
        self.with_open_as(None, f)
    }

    /// 창 없이 열린 볼트로 글자를 만들어 클립보드에 넣습니다(확장 복사). [`Self::copy`]의 형제
    /// 함수이고 창 확인만 뺍니다. 같은 클립보드, 같은 유출 차단 형식, 같은 비우기 기억과 보안 설정의 비우기 시간을 쓰고,
    /// 세션 잠금 안에서 넣어 잠금과 섞이지 않습니다. 사용자가 앱을 쓴 것으로 세지 않습니다. `make`는 넣을지(확인이
    /// 필요한지)도 같은 잠금 안에서 정하므로 결과 타입을 고릅니다.
    pub(crate) fn copy_unattended<T>(
        &self,
        make: impl FnOnce(
            &OpenVault,
            &mut dyn FnMut(&str) -> Result<Copied, CommandError>,
        ) -> Result<T, CommandError>,
    ) -> Result<T, CommandError> {
        self.copy_as(None, make)
    }

    fn copy_as<T>(
        &self,
        window: Option<&str>,
        make: impl FnOnce(
            &OpenVault,
            &mut dyn FnMut(&str) -> Result<Copied, CommandError>,
        ) -> Result<T, CommandError>,
    ) -> Result<T, CommandError> {
        self.with_open_as(window, |open| {
            make(open, &mut |text| {
                self.clipboard
                    .place(text, open.clipboard_clear_secs, Instant::now())
            })
        })
    }

    /// 확장 복사의 확인 대기 칸으로 `f`를 부릅니다. 둘째 인자는 볼트가 열려 있는지(저장 중 포함)입니다.
    /// 잠그면 칸이 비워집니다([`Self::lock`]).
    pub(crate) fn with_ext_pending<T>(
        &self,
        f: impl FnOnce(&mut Option<ExtPending>, bool) -> T,
    ) -> T {
        let mut session = self.session();
        let open = session.slot.is_open();
        f(&mut session.ext_pending, open)
    }

    /// 테스트 전용: 열린 볼트 하나를 창 `main`에 둔 상태를 만듭니다(Argon2를 다시 돌지 않음).
    #[cfg(test)]
    pub(crate) fn open_for_tests(&self, open: OpenVault) {
        self.attach_window("main");
        let mut session = self.session();
        session.slot = Slot::Open(Box::new(open));
        session.last_activity = Instant::now();
    }

    /// 테스트 전용: 마지막 활동을 `by`만큼 앞으로 옮깁니다(자동 잠금 시간이 지난 세션).
    #[cfg(test)]
    pub(crate) fn backdate_activity(&self, by: Duration) {
        let mut session = self.session();
        if let Some(earlier) = session.last_activity.checked_sub(by) {
            session.last_activity = earlier;
        }
    }

    /// 시간이 지난 세션을 잠급니다. 키를 먼저 버리고 main 창 교체는 둔 일([`Self::set_on_expire`])에 맡깁니다.
    fn expire(&self) {
        self.lock();
        if let Some(hook) = self.on_expire.get() {
            hook();
        }
    }

    /// 잠금 해제를 시작합니다. `window`는 명령을 부른 창의 이름입니다. 지금 main 창이 아니거나(잠근 뒤 도착한 옛
    /// 창) 이미 열려 있으면 `unlock_state`입니다. 돌려준 세대를 끝날 때 [`Self::install`]에 넘깁니다. 사용자가 앱을
    /// 쓴 것으로 셉니다.
    pub(crate) fn begin_unlock(&self, window: &str) -> Result<Epoch, CommandError> {
        let mut session = self.session();
        if session.window.as_deref() != Some(window) || session.slot.is_open() {
            return Err(CommandError::UnlockState);
        }
        session.note_activity(Instant::now(), false);
        Ok(Epoch(session.epoch))
    }

    /// 무거운 KDF 확인을 기다리는 비밀번호를 꺼냅니다. 없거나 부른 창이 지금 main 창이 아니면 `unlock_state`입니다.
    pub(crate) fn take_confirm(&self, window: &str) -> Result<(PendingKdf, Epoch), CommandError> {
        let mut session = self.session();
        if session.window.as_deref() != Some(window) || !matches!(session.slot, Slot::Confirm(_)) {
            return Err(CommandError::UnlockState);
        }
        let Slot::Confirm(pending) = std::mem::replace(&mut session.slot, Slot::Nothing) else {
            return Err(CommandError::UnlockState);
        };
        session.note_activity(Instant::now(), false);
        Ok((pending, Epoch(session.epoch)))
    }

    /// 확인한 복구 키로 `f`를 부릅니다. 없으면 `unlock_state`입니다. 새 비밀번호의 Argon2가 도는 동안 잠금을
    /// 잡지 않고, 실패하면 복구 키를 돌려놓아 다시 시도하게 합니다.
    pub(crate) fn with_recovery<T>(
        &self,
        window: &str,
        f: impl FnOnce(&RecoveryPhrase, Epoch) -> Result<T, CommandError>,
    ) -> Result<T, CommandError> {
        let (phrase, epoch) = {
            let mut session = self.session();
            if session.window.as_deref() != Some(window)
                || !matches!(session.slot, Slot::Recovery(_))
            {
                return Err(CommandError::UnlockState);
            }
            let Slot::Recovery(phrase) = std::mem::replace(&mut session.slot, Slot::Nothing) else {
                return Err(CommandError::UnlockState);
            };
            session.note_activity(Instant::now(), false);
            (phrase, Epoch(session.epoch))
        };
        let result = f(&phrase, epoch);
        if result.is_err() {
            let mut session = self.session();
            if session.epoch == epoch.0 && matches!(session.slot, Slot::Nothing) {
                session.slot = Slot::Recovery(phrase);
            }
        }
        result
    }

    /// 잠금 해제 결과를 둡니다. 기다리던 비밀번호나 복구 키는 버립니다. `epoch` 뒤에 잠갔거나 이미 열려 있으면
    /// 두지 않고(값은 여기서 지워짐) `unlock_state`입니다.
    pub(crate) fn install(&self, epoch: Epoch, slot: Slot) -> Result<(), CommandError> {
        let mut session = self.session();
        if session.epoch != epoch.0 || session.slot.is_open() {
            return Err(CommandError::UnlockState);
        }
        session.slot = slot;
        session.last_activity = Instant::now();
        Ok(())
    }

    /// 기다리던 비밀번호(무거운 KDF 확인)와 확인한 복구 키를 버립니다. 열린 볼트는 그대로 둡니다.
    ///
    /// 잠금 세대도 올립니다. 복구 키를 꺼내 재설정이 도는 동안 버리면(칸은 이미 비어 있음), 재설정이 실패해도
    /// 복구 키를 되돌려 놓지 않고 성공해도 열린 볼트를 두지 않습니다. 디스크에는 이미 새 비밀번호로
    /// 저장되었을 수 있고, 그때는 새 비밀번호로 엽니다.
    pub(crate) fn discard_pending(&self) {
        let mut session = self.session();
        if !session.slot.is_open() {
            session.slot = Slot::Nothing;
            session.epoch = session.epoch.wrapping_add(1);
        }
    }

    /// 잠급니다. 열린 볼트, 기다리는 비밀번호, 복구 키, 처음 설정, 고른 첨부를 모두 버리고 잠금 세대를 올립니다.
    /// 그다음 우리가 클립보드에 넣은 값이 남아 있으면 비웁니다. 세션 잠금을 놓은 뒤에 비우지만, 복사는 세션 잠금
    /// 안에서 넣으므로 잠그기 전에 시작한 복사도 여기서 비워집니다.
    ///
    /// 저장 중이면 저장을 기다리지 않습니다. 저장하는 쪽이 끝난 뒤 세대가 바뀐 것을 보고 열린 볼트를 버립니다
    /// ([`Self::edit`]). 저장을 기다리던 읽기·복사는 깨어나 `vault_locked`입니다.
    pub(crate) fn lock(&self) {
        self.cancel_setup();
        {
            let mut session = self.session();
            session.epoch = session.epoch.wrapping_add(1);
            session.slot = Slot::Nothing;
            session.edit = EditSlot::default();
            session.restore = None;
            session.ext_pending = None;
            // 이 창은 곧 폐기됩니다. 새 창이 생길 때까지 어느 창의 잠금 해제도 받지 않습니다(창 교체도 다시 비움).
            session.window = None;
        }
        self.saved.notify_all();
        self.clipboard.clear_ours();
    }

    /// 사용자가 앱을 썼습니다(자동 잠금 시계를 되돌림). 자동 잠금 시간이 이미 지났으면 되돌리지 않고 거짓입니다
    /// ([`Session::note_activity`]). 부른 쪽은 잠급니다.
    #[must_use = "거짓이면 시간이 지난 세션이니 잠급니다"]
    pub(crate) fn touch(&self) -> bool {
        let setting_up = self.setup_slot().pending.is_some();
        self.session().note_activity(Instant::now(), setting_up)
    }

    /// 자동 잠금 시간이 지났는지 봅니다([`Self::idle_left`]가 0).
    pub(crate) fn idle_expired(&self, now: Instant) -> bool {
        self.idle_left(now) == Some(Duration::ZERO)
    }

    /// 자동 잠금까지 남은 시간입니다. 지났으면 0이고, 잠글 것이 없으면 `None`입니다. 키, 비밀번호, 복구 키를 들고 있을
    /// 때만 `Some`입니다. 열린 볼트는 보안 설정의 시간, 그 밖(확인을 기다리는 비밀번호, 복구 키)은 기본값입니다.
    ///
    /// 처음 설정 중인 볼트(볼트 키와 복구 키, 화면에는 24단어)도 대상입니다(기본값). 화면은 앱을 쓰는 동안 활동을
    /// 알리므로 단어를 보며 적는 동안에도 칸을 누르거나 키를 치면 시계가 되돌아갑니다.
    pub(crate) fn idle_left(&self, now: Instant) -> Option<Duration> {
        let setting_up = self.setup_slot().pending.is_some();
        self.session().idle_left(now, setting_up)
    }

    /// 백업 복원·가져오기를 시작합니다(`restore_open`). 부른 창이 지금 main 창이 아니면 `restore_state`입니다. 앞의 복원은
    /// 버립니다. 지금 잠금 세대와 볼트가 열려 있는지(가져오기) 돌려줍니다. 사용자가 앱을 쓴 것으로 셉니다.
    pub(crate) fn begin_restore(&self, window: &str) -> Result<(Epoch, bool), CommandError> {
        let mut session = self.restore_session(window)?;
        session.restore = None;
        Ok((Epoch(session.epoch), session.slot.is_open()))
    }

    /// 부른 창이 지금 main 창일 때의 세션이고, 사용자가 앱을 쓴 것으로 셉니다. 아니면 `restore_state`입니다.
    fn restore_session(&self, window: &str) -> Result<MutexGuard<'_, Session>, CommandError> {
        let mut session = self.session();
        if session.window.as_deref() != Some(window) {
            return Err(CommandError::RestoreState);
        }
        session.note_activity(Instant::now(), false);
        Ok(session)
    }

    /// 진행 중인 복원을 꺼냅니다. 없거나 부른 창이 지금 main 창이 아니면 `restore_state`입니다. 일을 마친 뒤 이어서 할
    /// 것이 있으면 [`Self::put_restore`]로 돌려놓습니다. 사용자가 앱을 쓴 것으로 셉니다.
    pub(crate) fn take_restore(
        &self,
        window: &str,
    ) -> Result<(Box<PendingRestore>, Epoch), CommandError> {
        let mut session = self.restore_session(window)?;
        let pending = session.restore.take().ok_or(CommandError::RestoreState)?;
        Ok((pending, Epoch(session.epoch)))
    }

    /// 꺼낸 복원을 돌려놓습니다. `epoch` 뒤에 잠갔으면 두지 않습니다(키·비밀번호가 여기서 지워짐).
    pub(crate) fn put_restore(&self, epoch: Epoch, pending: Box<PendingRestore>) {
        let mut session = self.session();
        if session.epoch == epoch.0 && session.window.is_some() {
            session.restore = Some(pending);
        }
    }

    /// 진행 중인 복원을 버립니다(`restore_cancel`). 없어도 성공입니다.
    pub(crate) fn cancel_restore(&self) {
        self.session().restore = None;
    }

    /// 백업 진행 중 대화상자의 줄을 바꿉니다. 일하는 동안은 사용자가 앱을 쓰는 것으로 셉니다(닫을 수 없는 대화상자가 떠
    /// 있는 동안 자동 잠금이 일을 끊지 않게). 잠금 자체(`lock`, 시스템 알림)는 그대로 받습니다.
    pub(crate) fn set_progress(&self, done: u32, total: u32) {
        *self.progress.lock().unwrap_or_else(PoisonError::into_inner) = Some((done, total));
        let _ = self.touch();
    }

    /// 진행 줄을 지웁니다.
    pub(crate) fn clear_progress(&self) {
        *self.progress.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// 지금 진행 줄. 일하지 않으면 `None`이고, 첨부가 없으면 전체가 0입니다.
    pub(crate) fn progress(&self) -> Option<(u32, u32)> {
        *self.progress.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 볼트가 열려 있는지 봅니다.
    pub(crate) fn is_open(&self) -> bool {
        self.session().slot.is_open()
    }

    /// 연 볼트 폴더로 `f`를 부릅니다. 폴더가 아직 열리지 않았으면 엽니다. 잠금은 폴더를 꺼낼 때만 잡고 `f`는
    /// 잠금 밖에서 돕니다. 오류가 나면 열린 폴더를 버려 다음에 다시 엽니다(링크로 바뀐 폴더를 계속 쓰지 않게).
    pub(crate) fn with_dir<T, E: From<CoreError>>(
        &self,
        f: impl FnOnce(&VaultDir) -> Result<T, E>,
    ) -> Result<T, E> {
        let dir = {
            let mut slot = self.vault.lock().unwrap_or_else(PoisonError::into_inner);
            match slot.as_ref() {
                Some(dir) => Arc::clone(dir),
                None => match VaultDir::open(&self.root) {
                    Ok(dir) => Arc::clone(slot.insert(Arc::new(dir))),
                    Err(error) => return Err(E::from(error)),
                },
            }
        };
        let result = f(&dir);
        if result.is_err() {
            let mut slot = self.vault.lock().unwrap_or_else(PoisonError::into_inner);
            if slot.as_ref().is_some_and(|open| Arc::ptr_eq(open, &dir)) {
                *slot = None;
            }
        }
        result
    }

    fn setup_slot(&self) -> MutexGuard<'_, SetupSlot> {
        self.setup.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 지금 설정 세대입니다. `setup_begin`이 Argon2를 돌리기 전에 읽어 [`Self::begin_setup`]에 넘깁니다.
    pub(crate) fn setup_generation(&self) -> u64 {
        self.setup_slot().generation
    }

    /// 처음 설정 중인 볼트로 `f`를 부릅니다. 없으면 `setup_state`입니다.
    pub(crate) fn with_setup<T>(
        &self,
        f: impl FnOnce(&mut Pending) -> Result<T, CommandError>,
    ) -> Result<T, CommandError> {
        self.setup_slot()
            .pending
            .as_mut()
            .map_or(Err(CommandError::SetupState), f)
    }

    /// 새 처음 설정을 둡니다. 앞의 설정이 있으면 지웁니다.
    ///
    /// # Errors
    ///
    /// `generation`(만들기 시작할 때 읽은 세대) 뒤에 설정을 버렸으면 `setup_state`이고, `pending`은 여기서
    /// 지워집니다.
    pub(crate) fn begin_setup(
        &self,
        pending: Pending,
        generation: u64,
    ) -> Result<(), CommandError> {
        let mut slot = self.setup_slot();
        if slot.generation != generation {
            return Err(CommandError::SetupState);
        }
        slot.pending = Some(pending);
        Ok(())
    }

    /// 처음 설정을 버립니다(이전 버튼, 1/3을 떠날 때). 키와 복구 키가 지워집니다. 설정이 없어도 성공입니다.
    /// 세대를 올려, 지금 돌고 있는 `setup_begin`도 설정을 두지 않게 합니다.
    pub(crate) fn cancel_setup(&self) {
        let mut slot = self.setup_slot();
        slot.generation = slot.generation.wrapping_add(1);
        slot.pending = None;
    }

    /// 처음 설정을 끝내 볼트를 저장합니다. 성공하면 설정을 지워 볼트가 잠긴 상태가 됩니다.
    ///
    /// # Errors
    ///
    /// 설정이 없거나 단어를 다 확인하지 않았으면 `setup_state`, 그 밖은 [`Pending::finish`]의 오류입니다.
    /// 실패하면 설정을 그대로 두어 다시 시도할 수 있습니다.
    ///
    /// 저장(fsync)하는 동안 설정 잠금을 잡지 않습니다. 잠금(`lock`)이 main 스레드에서 이 저장을 기다리지 않게
    /// 하려는 것입니다. 저장 중에 설정을 버렸으면(세대가 바뀜) 실패해도 되돌려 놓지 않습니다.
    pub(crate) fn finish_setup(&self) -> Result<AppStatus, CommandError> {
        let (pending, generation) = {
            let mut slot = self.setup_slot();
            let pending = slot.pending.take().ok_or(CommandError::SetupState)?;
            (pending, slot.generation)
        };
        let saved = self.with_dir(|dir| pending.finish(dir));
        if saved.is_err() {
            let mut slot = self.setup_slot();
            if slot.generation == generation && slot.pending.is_none() {
                slot.pending = Some(pending);
            }
        }
        saved.map(|()| AppStatus {
            vault: VaultPresence::Locked,
        })
    }

    /// 볼트 상태를 확인합니다. 볼트 폴더가 없으면 사용자 전용으로 만듭니다(`VaultDir::open`).
    ///
    /// `vault.passvault`가 없고 `vault.bak`만 있어도 잠김입니다. 잠금 해제 화면이 `.bak`으로
    /// 여는 흐름을 맡습니다.
    ///
    /// # Errors
    ///
    /// 볼트 폴더가 링크·정션이거나 폴더가 아니면 `UnsafePath`, 폴더를 만들거나 권한을 고치거나 파일을
    /// 읽지 못하면 `Io`, 볼트 파일이 상한보다 크면 `TooLarge`입니다.
    pub(crate) fn status(&self) -> Result<AppStatus, CoreError> {
        if self.is_open() {
            return Ok(AppStatus {
                vault: VaultPresence::Unlocked,
            });
        }
        self.with_dir(check)
    }
}

/// 잠금 해제 상태에 두는 것 하나입니다([`AppState::install`]). 비밀값을 든 것은 하나만 둡니다.
pub(crate) enum Slot {
    /// 열린 볼트.
    Open(Box<OpenVault>),
    /// 무거운 KDF 확인을 기다리는 비밀번호.
    Confirm(PendingKdf),
    /// 맞는지 확인한 복구 키. 새 비밀번호를 받을 때까지 둡니다.
    Recovery(RecoveryPhrase),
    /// 아무것도 없습니다(잠김, 앱 버전이 낮음).
    Nothing,
    /// 열린 볼트를 꺼내 저장하는 중입니다([`AppState::edit`]). 볼트는 열린 것으로 셉니다. 자동 잠금 시간만 둡니다.
    Saving {
        /// 꺼낸 열린 볼트의 자동 잠금 시간(초).
        auto_lock_secs: u64,
    },
}

impl Session {
    /// 자동 잠금까지 남은 시간([`AppState::idle_left`]). `setting_up`은 처음 설정 중인지입니다.
    fn idle_left(&self, now: Instant, setting_up: bool) -> Option<Duration> {
        let secs = match &self.slot {
            Slot::Nothing if setting_up || self.restore.is_some() => DEFAULT_AUTO_LOCK_SECS,
            Slot::Nothing => return None,
            Slot::Open(open) => open.auto_lock_secs,
            Slot::Saving { auto_lock_secs } => *auto_lock_secs,
            Slot::Confirm(_) | Slot::Recovery(_) => DEFAULT_AUTO_LOCK_SECS,
        };
        Some(
            Duration::from_secs(secs)
                .saturating_sub(now.saturating_duration_since(self.last_activity)),
        )
    }

    /// 사용자가 앱을 썼습니다. 자동 잠금 시간이 이미 지났으면 시계를 되돌리지 않고 거짓입니다. 감시 스레드가 알아채기
    /// 전에 온 입력(화면의 카운트다운이 0이 된 뒤 누르기)이 지난 세션을 되살리지 않게 합니다. 세션 잠금 안에서 부르는
    /// 곳은 처음 설정 여부를 거짓으로 넘깁니다. 그때 잠글 것이 없는 상태(`Slot::Nothing`)면 시계만 되돌립니다.
    fn note_activity(&mut self, now: Instant, setting_up: bool) -> bool {
        if self.idle_left(now, setting_up) == Some(Duration::ZERO) {
            return false;
        }
        self.last_activity = now;
        true
    }
}

impl Slot {
    /// 볼트가 열려 있습니다(저장 중 포함).
    fn is_open(&self) -> bool {
        matches!(self, Self::Open(_) | Self::Saving { .. })
    }
}

fn check(dir: &VaultDir) -> Result<AppStatus, CoreError> {
    // VaultDir는 파일 전체를 읽는 함수만 내므로 있는지 보려고 볼트 파일을 읽습니다(상한 64MiB, 첨부는
    // blobs/에 따로 있어 보통 수 MB 이하). 앱을 시작할 때와 잠금으로 창을 새로 만들 때마다 한 번입니다.
    let vault = if dir.read_vault()?.is_some() || dir.read_backup()?.is_some() {
        VaultPresence::Locked
    } else if has_remnants(dir)? {
        VaultPresence::Remnants
    } else {
        VaultPresence::None
    };
    Ok(AppStatus { vault })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    /// 처음 설정 중인 볼트(낮은 Argon2 비용).
    fn pending() -> crate::setup::Pending {
        use crate::test_support::{MASTER, secret};
        crate::setup::Pending::create(
            secret(MASTER),
            secret(MASTER),
            passvault_core::KdfParams::INSECURE_TEST_COST,
        )
        .unwrap()
    }

    fn state_in(dir: &tempfile::TempDir) -> (AppState, PathBuf) {
        let root = dir.path().join(VAULT_FOLDER_NAME);
        (AppState::new(root.clone()), root)
    }

    #[test]
    fn no_vault_creates_private_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let (state, root) = state_in(&tmp);
        assert_eq!(state.status().unwrap().vault, VaultPresence::None);
        assert!(root.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&root).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
    }

    #[test]
    fn vault_file_or_backup_means_locked() {
        for name in ["vault.passvault", "vault.bak"] {
            let tmp = tempfile::tempdir().unwrap();
            let (state, root) = state_in(&tmp);
            assert_eq!(state.status().unwrap().vault, VaultPresence::None);
            fs::write(root.join(name), b"test-vault-0001").unwrap();
            assert_eq!(
                state.status().unwrap().vault,
                VaultPresence::Locked,
                "{name}"
            );
        }
    }

    /// 볼트 파일과 `.bak`이 없고 옛 볼트의 흔적(스냅샷, 첨부)만 있으면 `remnants`입니다.
    #[test]
    fn remnants_without_vault_file() {
        for (folder, name) in [
            (
                "snapshots",
                format!("{:020}-{}.passvault", 1, "0".repeat(32)),
            ),
            ("blobs", format!("{}.enc", "0".repeat(32))),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let (state, root) = state_in(&tmp);
            assert_eq!(state.status().unwrap().vault, VaultPresence::None);
            fs::create_dir(root.join(folder)).unwrap();
            fs::write(root.join(folder).join(name), b"test-vault-0001").unwrap();
            assert_eq!(
                state.status().unwrap().vault,
                VaultPresence::Remnants,
                "{folder}"
            );
            // 볼트 파일이 있으면 잠김이 먼저입니다.
            fs::write(root.join("vault.passvault"), b"test-vault-0001").unwrap();
            assert_eq!(state.status().unwrap().vault, VaultPresence::Locked);
        }
    }

    /// Argon2를 도는 동안 설정을 버렸으면 그 뒤에 끝난 만들기는 설정을 두지 않습니다.
    #[test]
    fn cancel_during_begin_drops_late_setup() {
        let tmp = tempfile::tempdir().unwrap();
        let (state, _) = state_in(&tmp);
        let generation = state.setup_generation();
        state.cancel_setup();
        assert_eq!(
            state.begin_setup(pending(), generation),
            Err(CommandError::SetupState)
        );
        assert_eq!(state.with_setup(|_| Ok(())), Err(CommandError::SetupState));
        // 버린 뒤 새로 시작한 만들기는 둡니다.
        let generation = state.setup_generation();
        assert_eq!(state.begin_setup(pending(), generation), Ok(()));
        assert_eq!(state.with_setup(|_| Ok(())), Ok(()));
        state.cancel_setup();
        assert_eq!(state.with_setup(|_| Ok(())), Err(CommandError::SetupState));
    }

    /// 잠그면 그 전에 시작한 잠금 해제의 결과를 두지 않습니다. 열린 동안에는 다시 열지 않습니다.
    #[test]
    fn lock_discards_late_unlock_and_secrets() {
        let tmp = tempfile::tempdir().unwrap();
        let (state, _) = state_in(&tmp);
        // 창이 붙기 전에는 받지 않습니다.
        assert_eq!(
            state.begin_unlock("main").err(),
            Some(CommandError::UnlockState)
        );
        state.attach_window("main");
        let epoch = state.begin_unlock("main").unwrap();
        state.lock();
        assert_eq!(
            state.install(epoch, Slot::Nothing),
            Err(CommandError::UnlockState)
        );
        // 잠근 뒤에는 옛 창의 잠금 해제를 받지 않고, 새 창만 받습니다.
        assert_eq!(
            state.begin_unlock("main").err(),
            Some(CommandError::UnlockState)
        );
        state.attach_window("main-1");
        assert_eq!(
            state.begin_unlock("main").err(),
            Some(CommandError::UnlockState)
        );
        let epoch = state.begin_unlock("main-1").unwrap();
        assert_eq!(state.install(epoch, Slot::Nothing), Ok(()));
        assert_eq!(
            state.take_confirm("main-1").err(),
            Some(CommandError::UnlockState)
        );
        assert!(!state.idle_expired(Instant::now() + Duration::from_secs(100_000)));
    }

    /// 처음 설정을 마친 뒤처럼 상태는 그대로 두고 창만 바꿀 때도, 새 창이 붙을 때까지 옛 창의 잠금 해제를 받지
    /// 않습니다.
    #[test]
    fn window_replacement_detaches_old_window() {
        let tmp = tempfile::tempdir().unwrap();
        let (state, _) = state_in(&tmp);
        state.attach_window("main");
        assert!(state.begin_unlock("main").is_ok());
        state.detach_window();
        assert_eq!(
            state.begin_unlock("main").err(),
            Some(CommandError::UnlockState)
        );
        state.attach_window("main-1");
        assert!(state.begin_unlock("main-1").is_ok());
    }

    /// 재설정이 도는 동안 확인한 복구 키를 버리면, 재설정이 실패해도 복구 키가 되살아나지 않습니다.
    #[test]
    fn discard_during_reset_keeps_phrase_discarded() {
        let tmp = tempfile::tempdir().unwrap();
        let (state, _) = state_in(&tmp);
        state.attach_window("main");
        let phrase = || {
            let words = format!("{} art", "abandon ".repeat(23));
            RecoveryPhrase::parse(passvault_core::SecretString::copy_from(
                &mut words.to_owned(),
            ))
            .unwrap()
        };
        let epoch = state.begin_unlock("main").unwrap();
        state.install(epoch, Slot::Recovery(phrase())).unwrap();
        let failed: Result<(), CommandError> = state.with_recovery("main", |_, _| {
            state.discard_pending();
            Err(CommandError::VaultChanged)
        });
        assert_eq!(failed, Err(CommandError::VaultChanged));
        assert_eq!(
            state.with_recovery("main", |_, _| Ok(())),
            Err(CommandError::UnlockState)
        );
        // 버린 뒤에 성공한 재설정의 결과도 두지 않습니다.
        let epoch = state.begin_unlock("main").unwrap();
        state.install(epoch, Slot::Recovery(phrase())).unwrap();
        let late = state.with_recovery("main", |_, epoch| {
            state.discard_pending();
            state.install(epoch, Slot::Nothing)
        });
        assert_eq!(late, Err(CommandError::UnlockState));
        // 다른 창은 복구 키를 쓰지 못합니다.
        let epoch = state.begin_unlock("main").unwrap();
        state.install(epoch, Slot::Recovery(phrase())).unwrap();
        assert_eq!(
            state.with_recovery("main-0", |_, _| Ok(())),
            Err(CommandError::UnlockState)
        );
    }

    /// 처음 설정 중인 볼트도 자동 잠금 대상입니다.
    #[test]
    fn idle_setup_expires() {
        let tmp = tempfile::tempdir().unwrap();
        let (state, _) = state_in(&tmp);
        let now = Instant::now();
        state
            .begin_setup(pending(), state.setup_generation())
            .unwrap();
        assert!(!state.idle_expired(now + Duration::from_secs(10)));
        assert!(state.idle_expired(now + Duration::from_secs(DEFAULT_AUTO_LOCK_SECS + 1)));
        state.lock();
        assert!(!state.idle_expired(now + Duration::from_secs(DEFAULT_AUTO_LOCK_SECS + 1)));
    }

    /// 남은 시간은 줄어들다 0에서 멈춥니다. 시간이 지난 뒤 온 입력은 시계를 되돌리지 않습니다(감시 스레드가 알아채기
    /// 전에 누르면 잠기지 않던 문제). 지나기 전의 입력은 되돌립니다.
    #[test]
    fn late_activity_does_not_revive_an_expired_session() {
        let tmp = tempfile::tempdir().unwrap();
        let (state, _) = state_in(&tmp);
        let now = Instant::now();
        state
            .begin_setup(pending(), state.setup_generation())
            .unwrap();
        let limit = Duration::from_secs(DEFAULT_AUTO_LOCK_SECS);
        let left = state.idle_left(now + Duration::from_secs(10)).unwrap();
        assert!(left <= limit - Duration::from_secs(10));
        assert!(left > limit - Duration::from_secs(20));

        let early = now + Duration::from_secs(30);
        assert!(state.session().note_activity(early, true));
        assert_eq!(state.idle_left(early), Some(limit));

        let late = early + limit + Duration::from_secs(1);
        assert_eq!(state.idle_left(late), Some(Duration::ZERO));
        assert!(!state.session().note_activity(late, true));
        assert!(state.idle_expired(late));
        state.lock();
        assert_eq!(state.idle_left(late), None);
        assert!(state.touch());
    }

    /// 자동 잠금 시간이 지난 세션의 읽기·복사·저장은 그 자리에서 잠그고 `vault_locked`입니다. 둔 일(main 창 교체)을 한
    /// 번 부르고, 확장 요청 경로(창 없음)도 같습니다.
    #[test]
    fn expired_session_is_locked_where_it_is_used() {
        use std::sync::atomic::AtomicUsize;

        let (_tmp, dir) = crate::test_support::created();
        let hits = Arc::new(AtomicUsize::new(0));
        for path in ["read", "copy", "edit", "unattended", "unattended_copy"] {
            let (clipboard, board) = crate::clipboard::tests::fake();
            let state = AppState::with_clipboard(dir.path().to_path_buf(), clipboard);
            let counted = Arc::clone(&hits);
            state.set_on_expire(move || {
                counted.fetch_add(1, Ordering::SeqCst);
            });
            state.open_for_tests(crate::test_support::unlock(&dir));
            assert!(state.with_open("main", |_| Ok(())).is_ok(), "{path}");
            state.with_ext_pending(|pending, _| {
                *pending = Some(crate::ext::Pending::for_tests());
            });
            state.backdate_activity(Duration::from_secs(DEFAULT_AUTO_LOCK_SECS + 1));
            let put = |_: &OpenVault, put: &mut dyn FnMut(&str) -> Result<Copied, CommandError>| {
                put("test-secret-0001")
            };
            let result = match path {
                "read" => state.with_open("main", |_| Ok(())),
                "copy" => state.copy("main", put).map(|_| ()),
                "edit" => state.edit("main", |_, _| Ok(())),
                "unattended" => state.with_open_unattended(|_| Ok(())),
                _ => state.copy_unattended(put).map(|_| ()),
            };
            assert_eq!(result, Err(CommandError::VaultLocked), "{path}");
            assert!(!state.is_open(), "{path}");
            assert!(
                state.with_ext_pending(|pending, _| pending.is_none()),
                "{path}"
            );
            assert_eq!(board.text(), None, "{path}");
        }
        assert_eq!(hits.load(Ordering::SeqCst), 5);
    }

    #[test]
    fn missing_parent_is_io_not_found() {
        let tmp = tempfile::tempdir().unwrap();
        let state = AppState::new(tmp.path().join("missing").join(VAULT_FOLDER_NAME));
        assert_eq!(
            state.status(),
            Err(CoreError::Io(std::io::ErrorKind::NotFound))
        );
    }

    #[cfg(unix)]
    #[test]
    fn linked_vault_folder_is_rejected_and_reopened_next_time() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("elsewhere");
        fs::create_dir(&target).unwrap();
        let (state, root) = state_in(&tmp);
        std::os::unix::fs::symlink(&target, &root).unwrap();
        assert_eq!(state.status(), Err(CoreError::UnsafePath));
        // 오류 뒤에는 열린 폴더를 버리고 다음 확인에서 다시 엽니다.
        fs::remove_file(&root).unwrap();
        assert_eq!(state.status().unwrap().vault, VaultPresence::None);
    }
}
