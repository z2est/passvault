//! 확장 복사의 앱 확인: 대기 요청 하나, 화면에 보낼 모양, 화면의 답.
//!
//! 대기 요청은 세션에 둡니다(`AppState::with_ext_pending`). 잠그면 세션과 함께 버려지고 잠금 해제 뒤에 다시 띄우지
//! 않습니다. 한 번에 하나만 두고, 취소하거나 2분이 지나 닫히면 10초 동안 확인이 필요한 복사를 거부합니다.
//!
//! # Security
//!
//! 대기 요청에는 비밀값이 없습니다(요청 번호, 항목 ID, 칸, 제목, 받은 출처, 저장된 주소, 판정, 받은 시각). 화면이
//! "복사"를 누르면 볼트가 아직 열려 있고 부른 창이 지금 main 창인지, 항목이 아직 로그인 항목이고 칸이 하나의 값인지를
//! 다시 보고 화면 복사와 같은 경로(`AppState::copy`)로 넣습니다.

use std::time::{Duration, Instant};

use passvault_core::EntryId;
use passvault_host::protocol::{CopyField, CopyOk, ErrorBody, ErrorCode, MismatchReason};
use serde::Serialize;

use super::Hub;
use super::request::{Value, field_path, is_login, mismatch, value};
use crate::clipboard::Copied;
use crate::commands::CommandError;
use crate::site::{Label, Reason, Site, Verdict};
use crate::state::AppState;
use crate::vault_view::with_field_text;

/// 대화상자가 스스로 닫히는 시간.
pub(crate) const CONFIRM_TIMEOUT: Duration = Duration::from_secs(120);

/// 앱 확인을 기다리는 확장 복사 요청 하나.
#[derive(Debug, Clone)]
pub(crate) struct Pending {
    /// 앱 안의 증가 값. 화면의 답이 이 값을 담아 옵니다.
    pub(crate) request: u64,
    pub(crate) entry: EntryId,
    pub(crate) field: CopyField,
    /// 항목 제목(2.7로 자른 값).
    pub(crate) title: String,
    /// 복사 요청의 탭 출처. 없거나 해석하지 못했으면 `None`.
    pub(crate) tab: Option<Site>,
    /// 항목의 저장된 주소. 없거나 해석하지 못했으면 `None`.
    pub(crate) saved: Option<Site>,
    pub(crate) verdict: Verdict,
    pub(crate) received: Instant,
}

impl Pending {
    fn expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.received) >= CONFIRM_TIMEOUT
    }

    /// 화면에 보낼 모양.
    pub(crate) fn view(&self, now: Instant) -> ConfirmView {
        let reason = match self.verdict {
            Verdict::Match => None,
            Verdict::Mismatch(reason) => Some(mismatch(reason)),
        };
        let left = CONFIRM_TIMEOUT.saturating_sub(now.saturating_duration_since(self.received));
        // 스킴만 다르면 두 주소에 스킴을 붙여야 차이가 보입니다.
        let with_scheme = self.verdict == Verdict::Mismatch(Reason::Scheme);
        let warning = |site: &Site| site.warning_address(with_scheme);
        ConfirmView {
            request: self.request,
            title: self.title.clone(),
            field: self.field,
            reason,
            saved: self.saved.as_ref().map(Site::label),
            browser: self.tab.as_ref().map(Site::label),
            saved_warning: self.saved.as_ref().map(warning),
            browser_warning: self.tab.as_ref().map(warning),
            expires_in: left.as_secs(),
        }
    }

    /// 시험용 대기 요청.
    #[cfg(test)]
    pub(crate) fn for_tests() -> Self {
        Self {
            request: 1,
            entry: EntryId::from_hex(&"0".repeat(32)).unwrap(),
            field: CopyField::Password,
            title: "GitHub".to_owned(),
            tab: None,
            saved: None,
            verdict: Verdict::Mismatch(Reason::Site),
            received: Instant::now(),
        }
    }
}

/// 확인 대화상자(`desktop-ext-confirm`)가 그리는 것. 비밀값이 없습니다.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ConfirmView {
    /// 답할 때 돌려보내는 요청 번호.
    pub(crate) request: u64,
    /// 항목 제목.
    pub(crate) title: String,
    /// `username` 또는 `password`.
    pub(crate) field: CopyField,
    /// 맞지 않는 까닭(`site`, `scheme`, `no_address`). 맞는 항목인데 "확장에서 복사할 때 앱에서 확인"이 켜져 있거나
    /// 알릴 수 없어 띄운 경우는 `null`입니다.
    pub(crate) reason: Option<MismatchReason>,
    /// 저장된 주소(앞부분 흐리게, 등록 도메인 굵게). 없으면 `null`.
    pub(crate) saved: Option<Label>,
    /// 브라우저 주소. 탭 출처가 없었으면 `null`.
    pub(crate) browser: Option<Label>,
    /// 경고 문장에 쓰는 저장된 주소(등록 도메인, 없으면 호스트와 포트). `reason`이 `scheme`이면 `https://` 같은
    /// 스킴을 붙입니다. 없으면 `null`.
    pub(crate) saved_warning: Option<String>,
    /// 경고 문장에 쓰는 브라우저 주소. 규칙은 `saved_warning`과 같습니다.
    pub(crate) browser_warning: Option<String>,
    /// 스스로 닫힐 때까지 남은 초. 화면이 세다가 0이면 닫습니다(답하지 않아도 앱은 시간이 지난 요청을 버림).
    pub(crate) expires_in: u64,
}

/// 확인이 필요한 복사를 대기 요청으로 둡니다. 이미 하나가 열려 있으면 `confirm_pending`, 취소 뒤 10초
/// 안이면 `rate_limited`, 그사이 잠갔으면 `locked`입니다. 둔 뒤에 띄울 모양을 돌려줍니다.
pub(crate) fn request(
    state: &AppState,
    hub: &Hub,
    mut pending: Pending,
    now: Instant,
) -> Result<ConfirmView, ErrorBody> {
    state.with_ext_pending(|slot, open| {
        if !open {
            return Err(ErrorBody::new(ErrorCode::Locked));
        }
        drop_expired(slot, hub, now);
        if slot.is_some() {
            return Err(ErrorBody::new(ErrorCode::ConfirmPending));
        }
        if let Some(secs) = hub.limits().cooldown(now) {
            return Err(ErrorBody::rate_limited(secs));
        }
        pending.request = hub.next_request();
        let view = pending.view(now);
        *slot = Some(pending);
        Ok(view)
    })
}

/// 지금 열려 있는 대기 요청의 모양(화면이 이벤트를 놓쳤거나 창을 새로 만든 뒤 물음). 시간이 지났으면 버리고 `None`입니다.
pub(crate) fn current(state: &AppState, hub: &Hub, now: Instant) -> Option<ConfirmView> {
    state.with_ext_pending(|slot, _| {
        drop_expired(slot, hub, now);
        slot.as_ref().map(|pending| pending.view(now))
    })
}

/// 시간이 지난 대기 요청을 버립니다. 화면이 답하지 않고 닫은(시간 경과) 요청은 취소와 같으므로 10초 대기를 시작합니다.
fn drop_expired(slot: &mut Option<Pending>, hub: &Hub, now: Instant) {
    if slot.as_ref().is_some_and(|pending| pending.expired(now)) {
        *slot = None;
        hub.limits().start_cooldown(now);
    }
}

/// 대기 요청을 버립니다("브라우저 확장 연결"을 끔). 기다리는 시간을 두지 않습니다.
pub(crate) fn discard(state: &AppState) {
    state.with_ext_pending(|slot, _| *slot = None);
}

/// 화면의 답("복사", "닫힘"). `copy`가 거짓이면 취소이고 10초 대기를 시작합니다. 참이면 부른 창 `window`로 다시
/// 보고 넣습니다. 넣으면 남은 초, 취소했거나 시간이 지났으면 `None`입니다.
///
/// # Errors
///
/// 그 번호의 대기 요청이 없으면 `invalid_argument`, 볼트가 열려 있지 않거나 부른 창이 main 창이 아니면 `vault_locked`,
/// 그사이 항목이 지워졌거나 로그인 항목이 아니면 `entry_missing`, 칸이 충돌하면 `invalid_argument`, 넣지 못하면
/// `clipboard_failed`, 열지 못하면 `vault_unreadable`입니다.
pub(crate) fn answer(
    state: &AppState,
    hub: &Hub,
    window: &str,
    request: u64,
    copy: bool,
    now: Instant,
) -> Result<Option<Copied>, CommandError> {
    // 부른 창이 지금 main 창이고 볼트가 열려 있을 때만 대기 요청을 꺼냅니다(다른 창이 취소하지 못하게).
    state.with_open(window, |_| Ok(()))?;
    let pending = state
        .with_ext_pending(|slot, _| slot.take_if(|pending| pending.request == request))
        .ok_or(CommandError::InvalidArgument)?;
    if !copy || pending.expired(now) {
        hub.limits().start_cooldown(now);
        return Ok(None);
    }
    let path = field_path(pending.field);
    state
        .copy(window, |open, put| {
            // 그사이 연결을 껐으면 대기 요청은 이미 버려졌지만, 같은 규칙을 여기서도 봅니다.
            if !open.extension_connection {
                return Err(CommandError::InvalidArgument);
            }
            let entry = open
                .body
                .entry(&pending.entry)
                .filter(|entry| is_login(entry));
            match entry.map(|entry| value(entry, &path)) {
                None | Some(Value::Missing) => return Err(CommandError::EntryMissing),
                Some(Value::Conflict) => return Err(CommandError::InvalidArgument),
                Some(Value::One(_)) => {}
            }
            with_field_text(&open.unlocked.keys, &open.body, &pending.entry, &path, put)
        })
        .map(Some)
}

/// `copy` 응답의 `seconds`. 비우기 시간은 10~300초라 늘 맞습니다.
pub(crate) fn copied_body(copied: Copied) -> Result<CopyOk, ErrorBody> {
    u32::try_from(copied.seconds)
        .map(|seconds| CopyOk::Copied { seconds })
        .map_err(|_| ErrorBody::new(ErrorCode::Internal))
}
