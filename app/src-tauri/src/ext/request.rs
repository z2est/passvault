//! 확장 요청 처리: `status`, `site`, `search`, `copy`.
//!
//! 요청 하나를 응답 하나로 바꿉니다. 소켓과 상대 확인은 `ext::conn`, 알림과 대화상자 띄우기는 [`Notify`]가 맡습니다.
//!
//! # Security
//!
//! - 응답에는 공개 정보(항목 ID, 제목, 아이디, 저장된 주소의 호스트)와 판단 결과만 담습니다. 메시지 타입에 비밀값
//!   필드가 없고, 아래 시험이 비밀 칸 값이 응답 바이트에 나오지 않는지 봅니다.
//! - 볼트는 창 없이 엽니다(`AppState::with_open_unattended`). 확장 요청은 활동으로 세지 않아 자동 잠금 시계를
//!   되돌리지 않고, 시간이 지났으면 그 자리에서 잠그고 `locked`입니다.
//! - 잠긴 동안은 `status`에 `locked`만 답하고 연결이 꺼졌는지도 드러내지 않습니다. 연결이 꺼져 있으면 `disabled`.
//! - `copy`는 이 연결이 앞서 받은 항목만, 이 연결의 첫 `site`와 같은 탭에서만 받고, 앱이 받은 출처로 다시
//!   매칭합니다. 비밀번호는 맞는 항목이고 확인 설정이 꺼져 있고 알릴 수 있을 때만 바로 넣습니다.
//! - 창(main 스레드)과 알림 센터에 묻는 일([`Notify::channel`])은 세션 잠금 밖에서 합니다. main 스레드도 세션 잠금을 잡으므로
//!   (초점 이벤트의 자동 잠금 확인) 잠금 안에서 기다리면 서로 기다릴 수 있습니다.
//! - 검색어는 받은 요청(`Query`)이 버릴 때 지우고, 정규화한 사본도 지웁니다(`vault_view::search_hits`). 로그에
//!   남기지 않습니다.

use std::collections::VecDeque;
use std::time::Instant;

use passvault_core::{EntryId, FieldPath};
use passvault_crdt::{Entry, EntryKind, FieldContent, paths};
use passvault_host::protocol::{
    CopyField, CopyFlags, CopyOk, ErrorBody, ErrorCode, Item, LinkState, MAX_SEARCH_ITEMS,
    MAX_SITE_ITEMS, Matching, MismatchReason, OkBody, Req, Request, Response, SavedAddress,
    SearchOk, SiteOk, StatusOk, WebScheme, clip_text,
};

use super::Hub;
use super::confirm::{self, ConfirmView, Pending};
use super::limits::Kind;
use crate::commands::CommandError;
use crate::site::{AddrError, Reason, Scheme, Site, Verdict, judge};
use crate::state::AppState;
use crate::unlock::OpenVault;
use crate::vault_view::{first_text, ordered, search_hits, with_field_text};

/// 연결마다 기억하는 복사 허용 목록의 크기.
const ALLOWED_MAX: usize = 200;

/// 알림과 대화상자. 앱은 main 창에 이벤트를 보내고, 시험은 기록합니다.
pub(crate) trait Notify {
    /// 확장 복사를 어떻게 알릴 수 있는지(`ext::route`). `None`이면 알릴 수 없어 그 복사를 앱 확인으로 돌립니다.
    fn channel(&self) -> Option<Channel>;
    /// 확장 요청으로 넣었습니다. 제목, 칸, 비울 때까지 남은 초만 넘깁니다(아이디, 주소, 비밀값 없음).
    fn copied(&self, channel: Channel, title: &str, field: CopyField, seconds: u64);
    /// 확인 대화상자를 띄웁니다.
    fn confirm(&self, view: &ConfirmView);
}

/// 확장 복사를 알리는 길.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Channel {
    /// main 창이 앞에 있음: 화면 Toast.
    Toast,
    /// 창이 뒤에 있고 알림 권한이 있음: OS 알림.
    System,
}

/// 연결 하나의 상태: 복사 허용 목록과 첫 `site`의 탭 ID.
#[derive(Debug, Default)]
pub(crate) struct Conn {
    allowed: VecDeque<EntryId>,
    tab: Option<u32>,
}

impl Conn {
    /// 응답에 넣은 항목을 기억합니다. 200개를 넘으면 오래된 것부터 잊습니다.
    fn allow(&mut self, id: &EntryId) {
        self.allowed.retain(|known| known != id);
        self.allowed.push_back(*id);
        if self.allowed.len() > ALLOWED_MAX {
            self.allowed.pop_front();
        }
    }

    fn allows(&self, id: &EntryId) -> bool {
        self.allowed.contains(id)
    }
}

/// 요청 처리에 쓰는 것들.
pub(crate) struct Ctx<'a> {
    pub(crate) state: &'a AppState,
    pub(crate) hub: &'a Hub,
    pub(crate) notify: &'a dyn Notify,
}

fn error(code: ErrorCode) -> ErrorBody {
    ErrorBody::new(code)
}

/// 요청 하나에 답합니다.
pub(crate) fn handle(ctx: &Ctx<'_>, conn: &mut Conn, request: &Request) -> Response {
    let now = Instant::now();
    // 제한 잠금은 이 문장에서 놓습니다. 처리 중에는 세션 잠금 안에서 다시 잡으므로(확인 대기) 쥔 채 처리하면 안 됩니다.
    let taken = ctx.hub.limits().take(Kind::of(&request.req), now);
    let body = taken.map_err(ErrorBody::rate_limited).and_then(|()| {
        let state = status(ctx.state);
        match (&request.req, state) {
            (Req::Status {}, _) => Ok(OkBody::Status(StatusOk { state })),
            // 잠겼거나 꺼져 있으면 다른 판단(탭, 출처, 허용 목록)보다 먼저 그것으로 답합니다.
            (_, LinkState::Locked) => Err(error(ErrorCode::Locked)),
            (_, LinkState::Disabled) => Err(error(ErrorCode::Disabled)),
            (Req::Site { tab_id, origin }, LinkState::Unlocked) => {
                site(ctx.state, conn, *tab_id, origin.as_deref()).map(OkBody::Site)
            }
            (Req::Search { origin, query, .. }, LinkState::Unlocked) => {
                search(ctx.state, conn, origin.as_deref(), query.trimmed()).map(OkBody::Search)
            }
            (
                Req::Copy {
                    tab_id,
                    origin,
                    id,
                    field,
                },
                LinkState::Unlocked,
            ) => copy(ctx, conn, *tab_id, origin.as_deref(), id, *field, now).map(OkBody::Copy),
            // 호스트가 처리하는 요청입니다. 앱에 오면 잘못된 호스트입니다.
            (Req::OpenApp {}, LinkState::Unlocked) => Err(error(ErrorCode::BadRequest)),
        }
    });
    match body {
        Ok(body) => Response::ok(request.id, body),
        Err(err) => Response::error(request.id, err),
    }
}

/// `status`: 열려 있고 연결이 켜져 있으면 `unlocked`, 꺼져 있으면 `disabled`, 그 밖은 `locked`.
fn status(state: &AppState) -> LinkState {
    match state.with_open_unattended(|open| Ok(open.extension_connection)) {
        Ok(true) => LinkState::Unlocked,
        Ok(false) => LinkState::Disabled,
        Err(_) => LinkState::Locked,
    }
}

/// "브라우저 확장 연결"이 꺼져 있으면 `disabled`입니다. 세션 잠금 안에서 다시 보는 곳마다 씁니다.
fn gate(open: &OpenVault) -> Result<(), ErrorBody> {
    if open.extension_connection {
        Ok(())
    } else {
        Err(error(ErrorCode::Disabled))
    }
}

/// 세션을 잡지 못한 까닭: 볼트가 열려 있지 않으면(시간이 지나 그 자리에서 잠근 경우 포함) `locked`, 그 밖은 `internal`.
fn session_error(error: CommandError) -> ErrorBody {
    ErrorBody::new(match error {
        CommandError::VaultLocked => ErrorCode::Locked,
        _ => ErrorCode::Internal,
    })
}

/// 연결이 켜진 열린 볼트로 `f`를 부릅니다. 잠겼으면 `locked`, 꺼져 있으면 `disabled`입니다.
fn with_vault<T>(
    state: &AppState,
    f: impl FnOnce(&OpenVault) -> Result<T, ErrorBody>,
) -> Result<T, ErrorBody> {
    state
        .with_open_unattended(|open| Ok(gate(open).and_then(|()| f(open))))
        .unwrap_or_else(|error| Err(session_error(error)))
}

/// 받은 탭 출처. `null`이거나 해석하지 못하면(빈 이름표 등) `None`, 출처 모양이 아니면(경로·쿼리·사용자
/// 정보, http(s) 밖의 스킴) `bad_request`입니다.
fn tab_site(origin: Option<&str>) -> Result<Option<Site>, ErrorBody> {
    match origin.map(Site::from_tab_origin) {
        None | Some(Err(AddrError::Invalid)) => Ok(None),
        Some(Ok(site)) => Ok(Some(site)),
        Some(Err(AddrError::NotOrigin | AddrError::Unmatchable)) => {
            Err(error(ErrorCode::BadRequest))
        }
    }
}

/// `site`: 이 출처에 맞는 로그인 항목과, 등록 도메인은 같지만 스킴 때문에 맞지 않는 항목. 최근 수정순 50개까지.
fn site(
    state: &AppState,
    conn: &mut Conn,
    tab_id: u32,
    origin: Option<&str>,
) -> Result<SiteOk, ErrorBody> {
    let tab = tab_site(origin)?;
    conn.tab.get_or_insert(tab_id);
    let Some(tab) = tab else {
        return Ok(SiteOk {
            site: None,
            items: Vec::new(),
            more: false,
        });
    };
    let (items, more) = with_vault(state, |open| {
        let mut items = Vec::new();
        let mut more = false;
        for (id, entry) in ordered(&open.body) {
            if !is_login(entry) {
                continue;
            }
            let shown = ItemView::of(entry, Some(&tab));
            if !matches!(
                shown.verdict,
                Verdict::Match | Verdict::Mismatch(Reason::Scheme)
            ) {
                continue;
            }
            if items.len() == MAX_SITE_ITEMS {
                more = true;
                break;
            }
            conn.allow(id);
            items.push(shown.item(id));
        }
        Ok((items, more))
    })?;
    Ok(SiteOk {
        site: Some(site_json(&tab)),
        items,
        more,
    })
}

/// `search`: 로그인 항목만 `vault_search`와 같은 비교로 찾고, 결과마다 이 출처와의 매칭을 담습니다. 20개까지.
fn search(
    state: &AppState,
    conn: &mut Conn,
    origin: Option<&str>,
    query: &str,
) -> Result<SearchOk, ErrorBody> {
    let tab = tab_site(origin)?;
    with_vault(state, |open| {
        let hits = search_hits(&open.body, query, is_login);
        let more = hits.len() > MAX_SEARCH_ITEMS;
        let items = hits
            .into_iter()
            .take(MAX_SEARCH_ITEMS)
            .map(|(id, entry)| {
                conn.allow(id);
                ItemView::of(entry, tab.as_ref()).item(id)
            })
            .collect();
        Ok(SearchOk { items, more })
    })
}

/// `copy` 처리의 결과(세션 잠금 안에서 정함).
enum Step {
    Copied(crate::clipboard::Copied, Channel, String),
    Confirm(Box<Pending>),
    Fail(ErrorBody),
}

/// `copy`.
fn copy(
    ctx: &Ctx<'_>,
    conn: &Conn,
    tab_id: u32,
    origin: Option<&str>,
    id: &str,
    field: CopyField,
    now: Instant,
) -> Result<CopyOk, ErrorBody> {
    if conn.tab != Some(tab_id) {
        return Err(error(ErrorCode::BadRequest));
    }
    let tab = tab_site(origin)?;
    let entry_id = EntryId::from_hex(id).map_err(|_| error(ErrorCode::BadRequest))?;
    if !conn.allows(&entry_id) {
        return Err(error(ErrorCode::NotFound));
    }
    // 창에 묻는 일은 세션 잠금 밖에서 합니다(모듈 문서).
    let channel = ctx.notify.channel();
    let path = field_path(field);
    let fail = |code| Ok(Step::Fail(error(code)));
    let step = ctx.state.copy_unattended(|open, put| {
        if let Err(disabled) = gate(open) {
            return Ok(Step::Fail(disabled));
        }
        let Some(entry) = open.body.entry(&entry_id).filter(|entry| is_login(entry)) else {
            return fail(ErrorCode::NotFound);
        };
        match value(entry, &path) {
            Value::Missing => return fail(ErrorCode::FieldEmpty),
            Value::Conflict => return fail(ErrorCode::Conflict),
            Value::One(_) => {}
        }
        let ItemView { saved, verdict, .. } = ItemView::of(entry, tab.as_ref());
        let title = title(entry);
        let confirm_password = field == CopyField::Password
            && (verdict != Verdict::Match || open.extension_copy_confirm);
        let Some(channel) = channel.filter(|_| !confirm_password) else {
            return Ok(Step::Confirm(Box::new(Pending {
                request: 0,
                entry: entry_id,
                field,
                title,
                tab: tab.clone(),
                saved,
                verdict,
                received: now,
            })));
        };
        match with_field_text(&open.unlocked.keys, &open.body, &entry_id, &path, put) {
            Ok(copied) => Ok(Step::Copied(copied, channel, title)),
            Err(CommandError::ClipboardFailed) => fail(ErrorCode::ClipboardFailed),
            Err(_) => fail(ErrorCode::Internal),
        }
    });
    match step {
        Ok(Step::Copied(copied, channel, title)) => {
            ctx.notify.copied(channel, &title, field, copied.seconds);
            confirm::copied_body(copied)
        }
        Ok(Step::Confirm(pending)) => {
            let view = confirm::request(ctx.state, ctx.hub, *pending, now)?;
            ctx.notify.confirm(&view);
            Ok(CopyOk::ConfirmInApp {})
        }
        Ok(Step::Fail(body)) => Err(body),
        Err(error) => Err(session_error(error)),
    }
}

/// 복사할 칸의 경로.
pub(super) fn field_path(field: CopyField) -> FieldPath {
    match field {
        CopyField::Username => paths::username(),
        CopyField::Password => paths::password(),
    }
}

/// 확장이 다루는 항목(로그인 항목만).
pub(super) fn is_login(entry: &Entry) -> bool {
    entry.kind() == Some(EntryKind::Login)
}

/// 칸 하나의 상태(확장 복사와 확인 대화상자의 답이 같은 규칙으로 봄).
pub(super) enum Value<'a> {
    /// 칸이 없거나 빈 글자.
    Missing,
    /// 값이 둘 이상.
    Conflict,
    /// 값 하나.
    One(&'a FieldContent),
}

/// 칸 하나의 상태.
pub(super) fn value<'a>(entry: &'a Entry, path: &FieldPath) -> Value<'a> {
    let Some(register) = entry.field(path) else {
        return Value::Missing;
    };
    if register.is_conflict() {
        return Value::Conflict;
    }
    match register.values().next().map(|(_, v)| &v.value) {
        None => Value::Missing,
        Some(FieldContent::Text(text)) if text.is_empty() => Value::Missing,
        Some(content) => Value::One(content),
    }
}

/// 값이 하나인 공개 칸의 글자. 없거나 비었거나 충돌하면 `None`입니다.
fn single_text<'a>(entry: &'a Entry, path: &FieldPath) -> Option<&'a str> {
    match value(entry, path) {
        Value::One(content) => content.as_text(),
        _ => None,
    }
}

/// 저장된 주소. 없거나, URL 칸이 충돌하거나(어느 쪽인지 정할 수 없어 맞추지 않음), 해석하지 못했거나, 맞출 수 없는
/// 스킴이면 `None`입니다.
fn saved_site(entry: &Entry) -> Option<Site> {
    single_text(entry, &paths::url()).and_then(|url| Site::from_saved(url).ok())
}

/// 제목(2.7로 자름). 충돌하면 첫 값(목록과 같음, `vault_view::first_text`), 없으면 빈 글자.
fn title(entry: &Entry) -> String {
    first_text(entry, &paths::title())
        .map(clip_text)
        .unwrap_or_default()
}

/// 맞지 않는 까닭을 메시지의 값으로.
pub(super) fn mismatch(reason: Reason) -> MismatchReason {
    match reason {
        Reason::Site => MismatchReason::Site,
        Reason::Scheme => MismatchReason::Scheme,
        Reason::NoAddress => MismatchReason::NoAddress,
    }
}

/// 확장에 보일 항목 하나를 만드는 데 쓰는 판정.
struct ItemView<'a> {
    entry: &'a Entry,
    saved: Option<Site>,
    verdict: Verdict,
}

impl<'a> ItemView<'a> {
    fn of(entry: &'a Entry, tab: Option<&Site>) -> Self {
        let saved = saved_site(entry);
        let verdict = judge(tab, saved.as_ref());
        Self {
            entry,
            saved,
            verdict,
        }
    }

    fn item(&self, id: &EntryId) -> Item {
        let (matching, reason) = match self.verdict {
            Verdict::Match => (Matching::Match, None),
            Verdict::Mismatch(reason) => (Matching::Mismatch, Some(mismatch(reason))),
        };
        let username = single_text(self.entry, &paths::username());
        Item {
            id: id.to_hex(),
            title: title(self.entry),
            username: username.map(clip_text),
            saved: self.saved.as_ref().map(saved_json),
            matching,
            reason,
            copy: CopyFlags {
                username: username.is_some(),
                password: matches!(value(self.entry, &paths::password()), Value::One(_)),
            },
        }
    }
}

fn web_scheme(scheme: Scheme) -> WebScheme {
    match scheme {
        Scheme::Http => WebScheme::Http,
        Scheme::Https => WebScheme::Https,
    }
}

fn site_json(site: &Site) -> passvault_host::protocol::Site {
    passvault_host::protocol::Site {
        scheme: web_scheme(site.scheme()),
        host: site.host().to_owned(),
        registrable: site.registrable().map(str::to_owned),
        port: site.port(),
    }
}

fn saved_json(site: &Site) -> SavedAddress {
    SavedAddress {
        scheme: match site.scheme() {
            Scheme::Http => "http",
            Scheme::Https => "https",
        }
        .to_owned(),
        host: site.host().to_owned(),
        registrable: site.registrable().map(str::to_owned),
        port: site.port(),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::time::Duration;

    use passvault_host::protocol::Query;
    use passvault_host::secret_scan::find_secret;

    use super::*;
    use crate::clipboard::tests::{FakeBoard, fake};
    use crate::commands::edit::save_entry;
    use crate::edit::{EntryEdit, KindName, SecretText};
    use crate::state::EditSlot;
    use crate::test_support::{created, unlock};
    use crate::unlock::DEFAULT_AUTO_LOCK_SECS;

    const PASSWORD: &str = "test-secret-0001";
    const NOTE: &str = "test-secret-note-0002";
    const TAB: u32 = 7;

    /// 알림 대역. `channel`이 `None`이면 알릴 수 없는 것으로 답합니다.
    struct Recorder {
        channel: Cell<Option<Channel>>,
        copied: RefCell<Vec<(String, CopyField)>>,
        confirms: RefCell<Vec<ConfirmView>>,
    }

    impl Recorder {
        fn new() -> Self {
            Self {
                channel: Cell::new(Some(Channel::Toast)),
                copied: RefCell::new(Vec::new()),
                confirms: RefCell::new(Vec::new()),
            }
        }
    }

    impl Notify for Recorder {
        fn channel(&self) -> Option<Channel> {
            self.channel.get()
        }

        fn copied(&self, _: Channel, title: &str, field: CopyField, _: u64) {
            self.copied.borrow_mut().push((title.to_owned(), field));
        }

        fn confirm(&self, view: &ConfirmView) {
            self.confirms.borrow_mut().push(view.clone());
        }
    }

    fn login(title: &str, username: Option<&str>, url: Option<&str>) -> EntryEdit {
        EntryEdit {
            id: None,
            kind: KindName::Login,
            title: Some(title.to_owned()),
            tags: None,
            username: username.map(str::to_owned),
            url: url.map(str::to_owned),
            password: Some(SecretText::new(PASSWORD)),
            notes: Some(SecretText::new(NOTE)),
            vars: None,
            env_paste: None,
            file: false,
        }
    }

    /// 시험 볼트: 로그인 항목 넷과 메모 하나. 돌려준 ID는 `github`, `github_http`, `example`, `no_user` 순입니다.
    struct Fixture {
        _tmp: tempfile::TempDir,
        state: AppState,
        hub: Hub,
        board: std::sync::Arc<FakeBoard>,
        ids: Vec<String>,
        note: String,
    }

    fn fixture(connection: bool) -> Fixture {
        let (tmp, dir) = created();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        let mut ids = Vec::new();
        for edit in [
            login(
                "GitHub",
                Some("dev@example.com"),
                Some("https://github.com"),
            ),
            login(
                "GitHub old",
                Some("dev@example.com"),
                Some("http://github.com"),
            ),
            login(
                "Example",
                Some("dev@example.com"),
                Some("https://example.org"),
            ),
            login("No user", None, Some("https://github.com/login")),
        ] {
            ids.push(save_entry(&dir, &mut open, &mut slot, edit).unwrap().id);
        }
        let mut note = login("Notes GitHub", None, Some("https://github.com"));
        note.kind = KindName::Note;
        note.username = None;
        note.url = None;
        note.password = None;
        let note = save_entry(&dir, &mut open, &mut slot, note).unwrap().id;
        open.extension_connection = connection;
        let (clipboard, board) = fake();
        let state = AppState::with_clipboard(dir.path().to_path_buf(), clipboard);
        state.open_for_tests(open);
        Fixture {
            _tmp: tmp,
            state,
            hub: Hub::default(),
            board,
            ids,
            note,
        }
    }

    impl Fixture {
        fn ask(&self, notify: &Recorder, conn: &mut Conn, id: u32, req: Req) -> Response {
            let ctx = Ctx {
                state: &self.state,
                hub: &self.hub,
                notify,
            };
            handle(&ctx, conn, &Request::new(id, req))
        }

        fn site(&self, notify: &Recorder, conn: &mut Conn, origin: Option<&str>) -> Response {
            self.ask(
                notify,
                conn,
                1,
                Req::Site {
                    tab_id: TAB,
                    origin: origin.map(str::to_owned),
                },
            )
        }

        fn copy(
            &self,
            notify: &Recorder,
            conn: &mut Conn,
            origin: &str,
            id: &str,
            field: CopyField,
        ) -> Response {
            self.ask(
                notify,
                conn,
                2,
                Req::Copy {
                    tab_id: TAB,
                    origin: Some(origin.to_owned()),
                    id: id.to_owned(),
                    field,
                },
            )
        }
    }

    fn code(response: &Response) -> Option<ErrorCode> {
        response.outcome().err().map(ErrorBody::code)
    }

    /// `site` 응답의 항목(ID → 맞지 않는 까닭). 같은 초에 저장한 항목은 제목순이라 순서는 따로 보지 않습니다.
    fn site_items(
        response: &Response,
    ) -> std::collections::BTreeMap<String, Option<MismatchReason>> {
        let Ok(OkBody::Site(site)) = response.outcome() else {
            unreachable!("site 응답이어야 합니다: {response:?}");
        };
        site.items
            .iter()
            .map(|item| (item.id.clone(), item.reason))
            .collect()
    }

    /// `site`·`search`·`copy`의 응답 바이트에 어떤 비밀 칸 값도 나오지 않습니다. 비밀번호 복사는 클립보드에만
    /// 들어갑니다.
    #[test]
    fn responses_never_carry_secrets() {
        let f = fixture(true);
        let notify = Recorder::new();
        let mut conn = Conn::default();
        let mut bytes = Vec::new();
        bytes.push(
            f.site(&notify, &mut conn, Some("https://github.com"))
                .encode(),
        );
        bytes.push(
            f.ask(
                &notify,
                &mut conn,
                2,
                Req::Search {
                    tab_id: TAB,
                    origin: Some("https://github.com".to_owned()),
                    query: Query::new("git".to_owned()),
                },
            )
            .encode(),
        );
        for field in [CopyField::Username, CopyField::Password] {
            bytes.push(
                f.copy(&notify, &mut conn, "https://github.com", &f.ids[0], field)
                    .encode(),
            );
        }
        for response in &bytes {
            assert_eq!(find_secret(response, &[PASSWORD, NOTE]), None);
        }
        assert_eq!(f.board.text().as_deref(), Some(PASSWORD));
        assert_eq!(
            *notify.copied.borrow(),
            [
                ("GitHub".to_owned(), CopyField::Username),
                ("GitHub".to_owned(), CopyField::Password)
            ]
        );
    }

    /// 잠긴 동안은 `status`에 `locked`만 답하고 다른 요청은 `locked`입니다(연결이 꺼졌는지 드러내지 않음). 열려 있고
    /// 꺼져 있으면 `disabled`입니다.
    #[test]
    fn locked_and_disabled() {
        for connection in [true, false] {
            let f = fixture(connection);
            let notify = Recorder::new();
            let mut conn = Conn::default();
            let status = |conn: &mut Conn| match f.ask(&notify, conn, 1, Req::Status {}).outcome() {
                Ok(OkBody::Status(status)) => status.state,
                other => unreachable!("{other:?}"),
            };
            let expected = if connection {
                LinkState::Unlocked
            } else {
                LinkState::Disabled
            };
            assert_eq!(status(&mut conn), expected);
            let site = f.site(&notify, &mut conn, Some("https://github.com"));
            if !connection {
                assert_eq!(code(&site), Some(ErrorCode::Disabled));
            }
            f.state.lock();
            assert_eq!(status(&mut conn), LinkState::Locked);
            assert_eq!(
                code(&f.site(&notify, &mut conn, Some("https://github.com"))),
                Some(ErrorCode::Locked)
            );
            assert_eq!(
                code(&f.copy(
                    &notify,
                    &mut conn,
                    "https://github.com",
                    &f.ids[0],
                    CopyField::Username
                )),
                Some(ErrorCode::Locked)
            );
        }
    }

    /// `site`는 맞는 로그인 항목과 스킴만 다른 항목을 최근 수정순으로 줍니다. 다른 사이트, 메모 항목은 없습니다. 출처가
    /// 없거나 해석하지 못하면 빈 목록, 출처 모양이 아니면 `bad_request`입니다.
    #[test]
    fn site_lists_this_site() {
        let f = fixture(true);
        let notify = Recorder::new();
        let mut conn = Conn::default();
        let expected = |reasons: [Option<MismatchReason>; 3]| {
            [0, 1, 3]
                .into_iter()
                .zip(reasons)
                .map(|(n, reason)| (f.ids[n].clone(), reason))
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        assert_eq!(
            site_items(&f.site(&notify, &mut conn, Some("https://github.com"))),
            expected([None, None, None])
        );
        // http 페이지에서는 https 항목이 스킴 때문에 맞지 않습니다.
        let scheme = Some(MismatchReason::Scheme);
        assert_eq!(
            site_items(&f.site(&notify, &mut conn, Some("http://github.com"))),
            expected([scheme, None, scheme])
        );
        for origin in [None, Some("https://x..com"), Some("github.com")] {
            let response = f.site(&notify, &mut conn, origin);
            let Ok(OkBody::Site(site)) = response.outcome() else {
                unreachable!("{response:?}");
            };
            assert!(site.site.is_none() && site.items.is_empty() && !site.more);
        }
        for origin in [
            "https://github.com/login",
            "https://github.com/?q=1",
            "https://dev@github.com",
            "ftp://github.com",
        ] {
            assert_eq!(
                code(&f.site(&notify, &mut conn, Some(origin))),
                Some(ErrorCode::BadRequest),
                "{origin}"
            );
        }
        assert!(!conn.allows(&EntryId::from_hex(&f.note).unwrap()));
    }

    /// `search`는 로그인 항목만 찾고 결과마다 이 출처와의 매칭을 담습니다.
    #[test]
    fn search_finds_logins_with_matching() {
        let f = fixture(true);
        let notify = Recorder::new();
        let mut conn = Conn::default();
        let response = f.ask(
            &notify,
            &mut conn,
            1,
            Req::Search {
                tab_id: TAB,
                origin: Some("https://example.org".to_owned()),
                query: Query::new(" GITHUB ".to_owned()),
            },
        );
        let Ok(OkBody::Search(found)) = response.outcome() else {
            unreachable!("{response:?}");
        };
        assert_eq!(found.items.len(), 3);
        assert!(
            found
                .items
                .iter()
                .all(|item| item.reason == Some(MismatchReason::Site))
        );
        assert!(!found.items.iter().any(|item| item.id == f.note));
        // 맞는 출처의 검색은 match입니다.
        let response = f.ask(
            &notify,
            &mut conn,
            2,
            Req::Search {
                tab_id: TAB,
                origin: Some("https://example.org".to_owned()),
                query: Query::new("example.org".to_owned()),
            },
        );
        let Ok(OkBody::Search(found)) = response.outcome() else {
            unreachable!("{response:?}");
        };
        assert_eq!(found.items.len(), 1);
        assert_eq!(found.items[0].matching, Matching::Match);
        assert_eq!(
            found.items[0].copy,
            CopyFlags {
                username: true,
                password: true
            }
        );
    }

    /// `copy`는 이 연결의 첫 `site`와 같은 탭에서, 이 연결이 받은 항목만 받습니다.
    #[test]
    fn copy_needs_the_same_tab_and_a_listed_item() {
        let f = fixture(true);
        let notify = Recorder::new();
        let mut conn = Conn::default();
        let github = &f.ids[0];
        assert_eq!(
            code(&f.copy(
                &notify,
                &mut conn,
                "https://github.com",
                github,
                CopyField::Username
            )),
            Some(ErrorCode::BadRequest)
        );
        site_items(&f.site(&notify, &mut conn, Some("https://example.org")));
        assert_eq!(
            code(&f.copy(
                &notify,
                &mut conn,
                "https://github.com",
                github,
                CopyField::Username
            )),
            Some(ErrorCode::NotFound)
        );
        assert_eq!(
            code(&f.copy(
                &notify,
                &mut conn,
                "https://github.com",
                &f.note,
                CopyField::Username
            )),
            Some(ErrorCode::NotFound)
        );
        site_items(&f.site(&notify, &mut conn, Some("https://github.com")));
        let other_tab = f.ask(
            &notify,
            &mut conn,
            3,
            Req::Copy {
                tab_id: TAB + 1,
                origin: Some("https://github.com".to_owned()),
                id: github.clone(),
                field: CopyField::Username,
            },
        );
        assert_eq!(code(&other_tab), Some(ErrorCode::BadRequest));
        assert_eq!(
            code(&f.copy(
                &notify,
                &mut conn,
                "https://github.com",
                &f.ids[3],
                CopyField::Username
            )),
            Some(ErrorCode::FieldEmpty)
        );
        // 거부된 요청도 복사 묶음(5개)을 썼으므로 비웁니다.
        *f.hub.limits() = crate::ext::limits::Limits::default();
        let copied = f.copy(
            &notify,
            &mut conn,
            "https://github.com",
            github,
            CopyField::Username,
        );
        assert!(matches!(
            copied.outcome(),
            Ok(OkBody::Copy(CopyOk::Copied { seconds: 30 }))
        ));
        assert_eq!(f.board.text().as_deref(), Some("dev@example.com"));
    }

    /// 비밀번호는 맞는 항목이고 확인 설정이 꺼져 있고 알릴 수 있을 때만 바로 넣습니다. 앱은 받은 출처로 다시 매칭합니다.
    /// 그 밖은 확인 대기로 돌리고 `confirm_in_app`입니다. 하나가 열려 있으면 `confirm_pending`입니다.
    #[test]
    fn password_copy_goes_through_the_app_when_needed() {
        let f = fixture(true);
        let notify = Recorder::new();
        let mut conn = Conn::default();
        site_items(&f.site(&notify, &mut conn, Some("https://github.com")));
        let github = &f.ids[0];
        // 다른 출처로 다시 매칭하면 맞지 않아 확인으로 갑니다(팝업이 그린 match를 믿지 않음).
        let response = f.copy(
            &notify,
            &mut conn,
            "https://evil.example",
            github,
            CopyField::Password,
        );
        assert!(matches!(
            response.outcome(),
            Ok(OkBody::Copy(CopyOk::ConfirmInApp {}))
        ));
        assert_eq!(f.board.text(), None);
        let view = notify.confirms.borrow()[0].clone();
        assert_eq!(view.title, "GitHub");
        assert_eq!(view.reason, Some(MismatchReason::Site));
        assert_eq!(view.browser_warning.as_deref(), Some("evil.example"));
        assert_eq!(view.saved_warning.as_deref(), Some("github.com"));
        // 확인이 필요한 다음 복사는 앞의 대화상자가 열려 있는 동안 `confirm_pending`이고, 맞는 항목의 바로 넣기는
        // 그대로 됩니다.
        assert_eq!(
            code(&f.copy(
                &notify,
                &mut conn,
                "http://github.com",
                github,
                CopyField::Password
            )),
            Some(ErrorCode::ConfirmPending)
        );
        assert!(
            f.copy(
                &notify,
                &mut conn,
                "https://github.com",
                github,
                CopyField::Password
            )
            .outcome()
            .is_ok()
        );
        assert_eq!(f.board.text().as_deref(), Some(PASSWORD));
        // 대기 요청은 화면이 물을 수 있고, 잠그면 버립니다.
        assert_eq!(
            confirm::current(&f.state, &f.hub, Instant::now()).map(|v| v.request),
            Some(view.request)
        );
        f.state.lock();
        assert_eq!(confirm::current(&f.state, &f.hub, Instant::now()), None);
    }

    /// "확장에서 복사할 때 앱에서 확인"이 켜져 있거나 알릴 수 없으면(창이 뒤에 있음) 맞는 항목도 확인으로 갑니다. 알릴 수
    /// 없으면 아이디도 확인으로 갑니다.
    #[test]
    fn confirm_setting_and_unnotifiable_copies() {
        let f = fixture(true);
        let notify = Recorder::new();
        let mut conn = Conn::default();
        site_items(&f.site(&notify, &mut conn, Some("https://github.com")));
        let github = f.ids[0].clone();
        let confirm_in_app = |response: Response| {
            matches!(
                response.outcome(),
                Ok(OkBody::Copy(CopyOk::ConfirmInApp {}))
            )
        };

        notify.channel.set(None);
        assert!(confirm_in_app(f.copy(
            &notify,
            &mut conn,
            "https://github.com",
            &github,
            CopyField::Username
        )));
        let view = notify.confirms.borrow()[0].clone();
        assert_eq!((view.field, view.reason), (CopyField::Username, None));
        confirm::discard(&f.state);

        notify.channel.set(Some(Channel::System));
        f.state.with_open_unattended(|_| Ok(())).unwrap();
        set_copy_confirm(&f.state, true);
        assert!(confirm_in_app(f.copy(
            &notify,
            &mut conn,
            "https://github.com",
            &github,
            CopyField::Password
        )));
        assert_eq!(f.board.text(), None);
    }

    /// 열린 볼트의 확인 설정을 바꿉니다(시험용).
    fn set_copy_confirm(state: &AppState, on: bool) {
        state
            .edit_unattended(|open, _| {
                open.extension_copy_confirm = on;
                Ok(())
            })
            .unwrap();
    }

    /// 화면의 답: "복사"는 다시 보고 화면 복사 경로로 넣고, "취소"는 10초 동안 확인이 필요한 복사를 `rate_limited`로
    /// 거부합니다. 2분이 지난 요청은 버리고 같은 대기를 시작합니다.
    #[test]
    fn answers_copy_or_start_the_cooldown() {
        let f = fixture(true);
        let notify = Recorder::new();
        let mut conn = Conn::default();
        site_items(&f.site(&notify, &mut conn, Some("https://github.com")));
        let github = f.ids[0].clone();
        let ask_password = |conn: &mut Conn| {
            f.copy(
                &notify,
                conn,
                "https://evil.example",
                &github,
                CopyField::Password,
            )
        };
        ask_password(&mut conn);
        let request = notify.confirms.borrow()[0].request;
        let now = Instant::now();
        assert_eq!(
            confirm::answer(&f.state, &f.hub, "main", request + 1, true, now),
            Err(CommandError::InvalidArgument)
        );
        // main 창이 아닌 창은 답하지 못하고, 대기 요청은 그대로 남습니다.
        assert_eq!(
            confirm::answer(&f.state, &f.hub, "main-9", request, false, now),
            Err(CommandError::VaultLocked)
        );
        assert!(confirm::current(&f.state, &f.hub, now).is_some());
        let copied = confirm::answer(&f.state, &f.hub, "main", request, true, now).unwrap();
        assert_eq!(copied.map(|c| c.seconds), Some(30));
        assert_eq!(f.board.text().as_deref(), Some(PASSWORD));

        ask_password(&mut conn);
        let request = notify.confirms.borrow()[1].request;
        assert_eq!(
            confirm::answer(&f.state, &f.hub, "main", request, false, Instant::now()),
            Ok(None)
        );
        let refused = ask_password(&mut conn);
        assert_eq!(code(&refused), Some(ErrorCode::RateLimited));
        assert!(
            refused
                .outcome()
                .unwrap_err()
                .retry_after()
                .is_some_and(|s| (1..=10).contains(&s))
        );

        // 시간이 지난 요청은 다음 요청이 버리고 대기를 시작합니다.
        f.hub
            .limits()
            .start_cooldown(Instant::now() - Duration::from_secs(60));
        f.state.with_ext_pending(|slot, _| {
            let mut stale = Pending::for_tests();
            stale.received = Instant::now() - confirm::CONFIRM_TIMEOUT;
            *slot = Some(stale);
        });
        assert_eq!(code(&ask_password(&mut conn)), Some(ErrorCode::RateLimited));
        assert_eq!(confirm::current(&f.state, &f.hub, Instant::now()), None);
    }

    /// 복사 묶음은 다섯 번 뒤 `rate_limited`와 남은 초입니다. 모든 연결을 합쳐 셉니다.
    #[test]
    fn copies_share_one_global_bucket() {
        let f = fixture(true);
        let notify = Recorder::new();
        let mut first = Conn::default();
        let mut second = Conn::default();
        site_items(&f.site(&notify, &mut first, Some("https://github.com")));
        site_items(&f.site(&notify, &mut second, Some("https://github.com")));
        for n in 0..5 {
            let conn = if n % 2 == 0 { &mut first } else { &mut second };
            let response = f.copy(
                &notify,
                conn,
                "https://github.com",
                &f.ids[0],
                CopyField::Username,
            );
            assert!(response.outcome().is_ok(), "{n}");
        }
        let refused = f.copy(
            &notify,
            &mut second,
            "https://github.com",
            &f.ids[0],
            CopyField::Username,
        );
        assert_eq!(refused.outcome().unwrap_err().retry_after(), Some(6));
    }

    /// 확장 요청은 자동 잠금 시계를 되돌리지 않고, 시간이 지난 세션이면 그 자리에서 잠그고 `locked`입니다.
    #[test]
    fn requests_are_not_activity() {
        let f = fixture(true);
        let notify = Recorder::new();
        let mut conn = Conn::default();
        f.state.backdate_activity(Duration::from_secs(100));
        site_items(&f.site(&notify, &mut conn, Some("https://github.com")));
        let left = f.state.idle_left(Instant::now()).unwrap();
        assert!(left <= Duration::from_secs(DEFAULT_AUTO_LOCK_SECS - 100));

        f.state
            .backdate_activity(Duration::from_secs(DEFAULT_AUTO_LOCK_SECS));
        let status = f.ask(&notify, &mut conn, 2, Req::Status {});
        assert!(matches!(
            status.outcome(),
            Ok(OkBody::Status(StatusOk {
                state: LinkState::Locked
            }))
        ));
        assert!(!f.state.is_open());
    }

    /// 허용 목록은 연결마다 최근 200개입니다.
    #[test]
    fn allowlist_keeps_the_latest_200() {
        let mut conn = Conn::default();
        let ids: Vec<EntryId> = (0..201u32)
            .map(|n| EntryId::from_hex(&format!("{n:032x}")).unwrap())
            .collect();
        for id in &ids {
            conn.allow(id);
        }
        assert!(!conn.allows(&ids[0]));
        assert!(conn.allows(&ids[1]) && conn.allows(&ids[200]));
        // 다시 받은 항목은 새것이 됩니다.
        conn.allow(&ids[1]);
        conn.allow(&ids[0]);
        assert!(conn.allows(&ids[1]) && !conn.allows(&ids[2]));
    }
}
