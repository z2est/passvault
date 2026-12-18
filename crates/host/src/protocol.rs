//! 확장 → 호스트 → 앱 요청과 앱 → 호스트 → 확장 응답.
//!
//! - 받는 쪽: 요청은 [`RequestGate::accept`], 앱의 응답은 [`decode_reply`]로 해석합니다. 둘 다
//!   모르는 키·중복 키를 거부하고, 해석한 뒤 값 규칙으로 다시 봅니다.
//! - 보내는 쪽: 요청은 [`Request::encode`], 응답은 [`Response::encode`]로 만듭니다. 보내기 전에도 같은
//!   규칙으로 보고, 응답이 규칙에 맞지 않거나 상한(64 KiB)을 넘으면 `internal` 오류로 바꿉니다.
//!
//! 필드 이름은 `camelCase`, 문자열 값은 `snake_case`입니다. `T | null`인 필드는 키가 반드시
//! 있어야 하고(`null`이라도), 있으면 안 되는 값은 키를 빼서 나타냅니다(`ok`·`err`·`retryAfter`).

use std::fmt;
use std::ops::RangeInclusive;

use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize, Serializer};
use zeroize::Zeroize;

use crate::frame::{REQUEST_MAX, RESPONSE_MAX};

/// 프로토콜 판. 이 크레이트는 1판입니다.
pub const VERSION: u8 = 1;
/// 요청 `id`와 `tabId`의 최댓값 `2^31 - 1`.
pub const MAX_ID: u32 = 0x7fff_ffff;
/// `origin` 문자열의 최대 바이트 수.
pub const MAX_ORIGIN_BYTES: usize = 512;
/// 앞뒤 공백을 뗀 검색어의 최대 글자 수(Unicode 스칼라).
pub const MAX_QUERY_CHARS: usize = 100;
/// 앞뒤 공백을 뗀 검색어의 최대 바이트 수.
pub const MAX_QUERY_BYTES: usize = 400;
/// `site` 응답의 항목 수 상한.
pub const MAX_SITE_ITEMS: usize = 50;
/// `search` 응답의 항목 수 상한.
pub const MAX_SEARCH_ITEMS: usize = 20;
/// 제목·아이디를 자르는 글자 수(Unicode 스칼라). 자르면 끝에 [`ELLIPSIS`]를 붙입니다.
pub const MAX_TEXT_CHARS: usize = 200;
/// 자른 제목·아이디 끝에 붙이는 글자(U+2026).
pub const ELLIPSIS: char = '\u{2026}';
/// 표시용 호스트의 최대 바이트 수(DNS 상한).
pub const MAX_HOST_BYTES: usize = 253;
/// 항목 ID의 길이(소문자 hex).
pub const ENTRY_ID_HEX_LEN: usize = 32;
/// 클립보드 비우기까지 남은 초의 범위. 보안 설정 `clipboard_clear_seconds`의 범위와
/// 같습니다.
pub const CLEAR_SECONDS: RangeInclusive<u32> = 10..=300;
/// 저장 주소([`SavedAddress`]) 스킴 이름의 최대 바이트 수. URL 스킴 문법(소문자로 시작, 소문자·숫자·
/// `+`·`-`·`.`)을 따르는 짧은 이름만 받습니다.
const MAX_SCHEME_BYTES: usize = 32;

/// 메시지를 해석하거나 검증하지 못함.
///
/// # Security
///
/// 고정 위치 이름(`"request.origin"` 등)만 담습니다. 받은 값과 `serde_json`의 오류 문구는 버립니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProtocolError {
    /// JSON이 아니거나 모양이 타입과 다릅니다(모르는 키, 중복 키, 빠진 키, 틀린 값 종류).
    #[error("malformed message")]
    Malformed,
    /// 모양은 맞지만 값 규칙에 맞지 않습니다. 값은 고정 위치 이름입니다.
    #[error("invalid message: {0}")]
    Invalid(&'static str),
    /// 직렬화한 메시지가 틀 상한을 넘습니다.
    #[error("message too large")]
    TooLarge,
}

fn check(ok: bool, location: &'static str) -> Result<(), ProtocolError> {
    if ok {
        Ok(())
    } else {
        Err(ProtocolError::Invalid(location))
    }
}

// ---------------------------------------------------------------------------------------------
// 공용 값

/// 프로토콜 판 표시(`v: 1`). 1만 직렬화하고 1만 받습니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct V1;

impl Serialize for V1 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(VERSION)
    }
}

impl<'de> Deserialize<'de> for V1 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match u8::deserialize(deserializer)? {
            VERSION => Ok(Self),
            _ => Err(de::Error::custom("version")),
        }
    }
}

/// `opened: true`의 `true`. `true`만 직렬화하고 `true`만 받습니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct True;

impl Serialize for True {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bool(true)
    }
}

impl<'de> Deserialize<'de> for True {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if bool::deserialize(deserializer)? {
            Ok(Self)
        } else {
            Err(de::Error::custom("true"))
        }
    }
}

/// `T | null` 필드: 키가 반드시 있어야 합니다. `deserialize_with`를 주면 serde가 빠진 키를 `None`으로
/// 채우지 않고 거부합니다.
fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    Option::<T>::deserialize(d)
}

/// 빠질 수 있는 필드(`ok?`, `err?`, `retryAfter?`): 있으면 `null`이 아닌 값이어야 합니다.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// 소문자 hex 32자(항목 ID, `EntryId::from_hex`와 같은 모양).
fn is_entry_id(text: &str) -> bool {
    text.len() == ENTRY_ID_HEX_LEN && crate::is_lower_hex(text)
}

/// 6.2를 거친 호스트(ASCII 소문자, 공백·제어 문자 없음, 1~253바이트).
fn is_host(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_HOST_BYTES
        && text
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b.is_ascii_uppercase())
}

/// URL 스킴 문법의 소문자 이름.
fn is_scheme(text: &str) -> bool {
    let mut bytes = text.bytes();
    text.len() <= MAX_SCHEME_BYTES
        && bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+-.".contains(&b))
}

/// [`clip_text`]의 결과 모양: 200글자 이하이거나, 201글자이고 끝이 [`ELLIPSIS`]입니다.
fn is_clipped(text: &str) -> bool {
    let count = text.chars().count();
    count <= MAX_TEXT_CHARS || (count == MAX_TEXT_CHARS + 1 && text.ends_with(ELLIPSIS))
}

/// 제목·아이디를 2.7대로 자릅니다: 200글자(Unicode 스칼라)를 넘으면 앞 200글자에 `…`를 붙입니다.
///
/// 앱이 [`Item`]을 만들 때 씁니다. 복사는 앱이 원래 값을 넣으므로 자른 값은 표시에만 쓰입니다.
pub fn clip_text(text: &str) -> String {
    match text.char_indices().nth(MAX_TEXT_CHARS) {
        None => text.to_owned(),
        Some((cut, _)) => {
            let mut out = String::with_capacity(cut + ELLIPSIS.len_utf8());
            out.push_str(&text[..cut]);
            out.push(ELLIPSIS);
            out
        }
    }
}

// ---------------------------------------------------------------------------------------------
// 요청

/// 확장 → 호스트 → 앱 요청 `{ v: 1, id, req }`.
///
/// 받을 때는 [`RequestGate::accept`], 보낼 때는 [`Request::encode`]를 씁니다.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[cfg_attr(test, ts(type = "1"))]
    v: V1,
    /// 연결마다 1부터 커지는 요청 번호(1 ~ [`MAX_ID`]). 응답이 그대로 담습니다.
    pub id: u32,
    /// 요청 종류와 인자.
    pub req: Req,
}

/// 요청 종류와 인자. JSON에서는 `type` 키로 나눕니다.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Req {
    /// 연결 상태: [`StatusOk`].
    Status {},
    /// 이 출처에 맞는 로그인 항목: [`SiteOk`].
    #[serde(rename_all = "camelCase")]
    Site {
        /// 탭 ID(0 ~ [`MAX_ID`]).
        tab_id: u32,
        /// 탭의 출처(스킴·호스트·포트). `http:`·`https:` 밖의 페이지면 `null`.
        #[serde(deserialize_with = "nullable")]
        origin: Option<String>,
    },
    /// 로그인 항목 검색: [`SearchOk`].
    #[serde(rename_all = "camelCase")]
    Search {
        /// 탭 ID(0 ~ [`MAX_ID`]).
        tab_id: u32,
        /// 탭의 출처. 결과마다 이 출처와의 매칭을 담습니다.
        #[serde(deserialize_with = "nullable")]
        origin: Option<String>,
        /// 검색어.
        #[cfg_attr(test, ts(type = "string"))]
        query: Query,
    },
    /// 아이디·비밀번호 복사: [`CopyOk`].
    #[serde(rename_all = "camelCase")]
    Copy {
        /// 탭 ID. 이 연결의 첫 `site`와 같아야 합니다(앱이 봄).
        tab_id: u32,
        /// 누른 순간 다시 읽은 출처.
        #[serde(deserialize_with = "nullable")]
        origin: Option<String>,
        /// 항목 ID(소문자 hex 32자).
        id: String,
        /// 복사할 칸.
        field: CopyField,
    },
    /// 앱 열기: [`OpenAppOk`]. 호스트가 앱에 묻지 않고 처리합니다.
    OpenApp {},
}

/// `copy`가 고르는 칸.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum CopyField {
    /// 아이디. 확인 없이 넣습니다.
    Username,
    /// 비밀번호. 매칭과 설정에 따라 앱에서 확인합니다.
    Password,
}

/// 검색어.
///
/// # Security
///
/// 비밀값을 칸에 잘못 붙여 넣었을 수 있으므로 버릴 때 0으로 덮고(용량 끝까지), `Debug`에 값을 보이지
/// 않습니다. `serde_json`이 해석하며 만든 임시 사본(이스케이프를 푼 내부 버퍼)은 지우지 못합니다.
#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Query(String);

impl Query {
    /// 검색어를 담습니다. 규칙은 [`Request::encode`]·[`RequestGate::accept`]가 봅니다.
    pub fn new(text: String) -> Self {
        Self(text)
    }

    /// 앞뒤 공백(Unicode `White_Space`)을 뗀 검색어. 2.5의 길이 규칙은 이 값에 적용합니다.
    pub fn trimmed(&self) -> &str {
        self.0.trim()
    }
}

impl Drop for Query {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Query {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Query(..)")
    }
}

impl Req {
    fn check(&self) -> Result<(), ProtocolError> {
        let tab_and_origin = |tab_id: u32, origin: &Option<String>| {
            check(tab_id <= MAX_ID, "request.tabId")?;
            check(
                origin.as_ref().is_none_or(|o| o.len() <= MAX_ORIGIN_BYTES),
                "request.origin",
            )
        };
        match self {
            Self::Status {} | Self::OpenApp {} => Ok(()),
            Self::Site { tab_id, origin } => tab_and_origin(*tab_id, origin),
            Self::Search {
                tab_id,
                origin,
                query,
            } => {
                tab_and_origin(*tab_id, origin)?;
                let text = query.trimmed();
                let chars = text.chars().count();
                check(
                    (1..=MAX_QUERY_CHARS).contains(&chars) && text.len() <= MAX_QUERY_BYTES,
                    "request.query",
                )
            }
            Self::Copy {
                tab_id,
                origin,
                id,
                field: _,
            } => {
                tab_and_origin(*tab_id, origin)?;
                check(is_entry_id(id), "request.id")
            }
        }
    }
}

impl Request {
    /// 요청을 만듭니다(`v`는 1).
    pub fn new(id: u32, req: Req) -> Self {
        Self { v: V1, id, req }
    }

    fn check(&self) -> Result<(), ProtocolError> {
        check((1..=MAX_ID).contains(&self.id), "request.id")?;
        self.req.check()
    }

    /// 2.5 규칙으로 보고 JSON으로 만듭니다. 결과는 4 KiB 이하입니다.
    ///
    /// 호스트는 받은 바이트를 넘기지 않고 [`RequestGate::accept`]로 해석한 값을 이 함수로 다시 만들어
    /// 앱에 보냅니다. 결과에 검색어가 있으면 쓰고 나서 지웁니다.
    pub fn encode(&self) -> Result<zeroize::Zeroizing<Vec<u8>>, ProtocolError> {
        self.check()?;
        let bytes = zeroize::Zeroizing::new(
            serde_json::to_vec(self).map_err(|_| ProtocolError::Malformed)?,
        );
        if bytes.len() > REQUEST_MAX {
            return Err(ProtocolError::TooLarge);
        }
        Ok(bytes)
    }
}

/// 받은 요청을 해석·검증하는 연결 하나의 문지기.
///
/// 호스트(확장에게서)와 앱(호스트에게서)이 연결마다 하나씩 둡니다. `id`가 앞서 받은 요청보다 커지는지
/// 봅니다.
#[derive(Debug, Default)]
pub struct RequestGate {
    last_id: u32,
}

impl RequestGate {
    /// 새 연결의 문지기.
    pub fn new() -> Self {
        Self::default()
    }

    /// 요청 틀 하나를 해석합니다. 받을 수 없으면 그대로 돌려보낼 오류 응답을 줍니다.
    ///
    /// - `v`가 1이 아닌 정수면 `version_mismatch`(연결 유지).
    /// - 모양이나 값이 2.5에 맞지 않거나 `id`가 앞 요청보다 크지 않으면 `bad_request`.
    /// - 오류 응답의 `id`는 받은 `id`가 1 ~ [`MAX_ID`]의 정수면 그 값, 아니면 0입니다.
    /// - 받아들인 요청만 다음 `id` 비교의 기준이 됩니다.
    ///
    /// # Security
    ///
    /// 받은 바이트는 호출한 쪽의 버퍼([`crate::frame::Frame`])이고 그쪽에서 지웁니다.
    pub fn accept(&mut self, payload: &[u8]) -> Result<Request, Response> {
        /// 판과 `id`만 먼저 봅니다. 다른 판의 요청은 모양이 다를 수 있습니다.
        #[derive(Deserialize)]
        struct Probe {
            v: Option<serde_json::Value>,
            id: Option<serde_json::Value>,
        }

        let reject = |id, code| Response::error(id, ErrorBody::new(code));
        let probe: Probe =
            serde_json::from_slice(payload).map_err(|_| reject(0, ErrorCode::BadRequest))?;
        let reply_id = probe
            .id
            .as_ref()
            .and_then(serde_json::Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| (1..=MAX_ID).contains(n))
            .unwrap_or(0);
        match probe.v.as_ref().and_then(serde_json::Value::as_u64) {
            Some(v) if v == u64::from(VERSION) => {}
            Some(_) => return Err(reject(reply_id, ErrorCode::VersionMismatch)),
            None => return Err(reject(reply_id, ErrorCode::BadRequest)),
        }
        let request: Request =
            serde_json::from_slice(payload).map_err(|_| reject(reply_id, ErrorCode::BadRequest))?;
        if request.check().is_err() || request.id <= self.last_id {
            return Err(reject(reply_id, ErrorCode::BadRequest));
        }
        self.last_id = request.id;
        Ok(request)
    }
}

// ---------------------------------------------------------------------------------------------
// 응답

/// 앱 → 호스트 → 확장 응답 `{ v: 1, id, ok?, err? }`. `ok`와 `err` 중 정확히 하나가 있습니다.
///
/// 내용은 `Result` 하나로 담아 둘 다 있거나 둘 다 없는 응답을 만들 수 없습니다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    id: u32,
    body: Result<OkBody, ErrorBody>,
}

/// [`Response`]의 JSON 모양. 확장의 TypeScript 타입 이름은 `Response`입니다.
#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS), ts(rename = "Response"))]
pub(crate) struct ResponseJson<'a> {
    #[cfg_attr(test, ts(type = "1"))]
    v: V1,
    id: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, ts(optional))]
    ok: Option<&'a OkBody>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, ts(optional))]
    err: Option<&'a ErrorBody>,
}

impl Serialize for Response {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let (ok, err) = match &self.body {
            Ok(ok) => (Some(ok), None),
            Err(err) => (None, Some(err)),
        };
        ResponseJson {
            v: V1,
            id: self.id,
            ok,
            err,
        }
        .serialize(serializer)
    }
}

/// 성공 응답의 내용. 모양은 요청 종류마다 다르고, JSON에는 종류 표시가 없습니다.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(untagged)]
pub enum OkBody {
    /// `status`의 답.
    Status(StatusOk),
    /// `site`의 답.
    Site(SiteOk),
    /// `search`의 답.
    Search(SearchOk),
    /// `copy`의 답.
    Copy(CopyOk),
    /// `open_app`의 답.
    OpenApp(OpenAppOk),
}

/// `status`의 답 `{ state }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct StatusOk {
    /// 연결 상태.
    pub state: LinkState,
}

/// 앱과의 연결 상태.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum LinkState {
    /// 볼트가 열려 있고 연결이 켜져 있음.
    Unlocked,
    /// 볼트가 잠김.
    Locked,
    /// "브라우저 확장 연결"이 꺼짐.
    Disabled,
}

/// `site`의 답 `{ site, items, more }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct SiteOk {
    /// 매칭에 쓴 출처. 출처가 `null`이거나 해석하지 못하면 `null`이고 `items`는 비어 있습니다.
    #[serde(deserialize_with = "nullable")]
    pub site: Option<Site>,
    /// 최근 수정순 [`MAX_SITE_ITEMS`]개까지.
    pub items: Vec<Item>,
    /// 더 있음.
    pub more: bool,
}

/// `search`의 답 `{ items, more }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct SearchOk {
    /// [`MAX_SEARCH_ITEMS`]개까지.
    pub items: Vec<Item>,
    /// 더 있음.
    pub more: bool,
}

/// `copy`의 답. JSON에서는 `result` 키로 나눕니다.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum CopyOk {
    /// 앱이 클립보드에 넣었음. `seconds`초 뒤 비웁니다([`CLEAR_SECONDS`]).
    Copied {
        /// 비울 때까지 남은 초.
        seconds: u32,
    },
    /// 앱 창에 확인 대화상자를 띄웠음.
    ConfirmInApp {},
}

/// `open_app`의 답 `{ opened: true }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct OpenAppOk {
    /// 늘 `true`.
    #[cfg_attr(test, ts(type = "true"))]
    pub opened: True,
}

/// 매칭에 쓴 출처(팝업 맨 위 주소).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct Site {
    /// `http` 또는 `https`.
    pub scheme: WebScheme,
    /// ASCII(국제화 도메인은 punycode) 소문자 호스트, 253바이트 이하.
    pub host: String,
    /// 등록 도메인(eTLD+1). IP·localhost·점 없는 호스트·공용 접미사 자체는 `null`.
    #[serde(deserialize_with = "nullable")]
    pub registrable: Option<String>,
    /// 기본 포트(80, 443)가 아니면 그 값.
    #[serde(deserialize_with = "nullable")]
    pub port: Option<u16>,
}

/// 탭 출처의 스킴.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum WebScheme {
    /// `http`
    Http,
    /// `https`
    Https,
}

/// 확장에 보이는 항목 하나. 공개 정보와 판단 결과만 담습니다.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct Item {
    /// 항목 ID, 소문자 hex 32자.
    pub id: String,
    /// 제목. [`clip_text`]로 자른 값.
    pub title: String,
    /// 아이디. 없거나 충돌하면 `null`. [`clip_text`]로 자른 값.
    #[serde(deserialize_with = "nullable")]
    pub username: Option<String>,
    /// 저장된 주소. 해석하지 못했거나 없으면 `null`.
    #[serde(deserialize_with = "nullable")]
    pub saved: Option<SavedAddress>,
    /// 이 출처와의 매칭.
    #[serde(rename = "match")]
    pub matching: Matching,
    /// `mismatch`의 까닭. `match`이면 `null`.
    #[serde(deserialize_with = "nullable")]
    pub reason: Option<MismatchReason>,
    /// 칸마다 복사할 수 있는지(값이 있고 충돌하지 않으면 `true`).
    pub copy: CopyFlags,
}

/// 저장된 주소(경고 문장의 주소).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct SavedAddress {
    /// 소문자 스킴 이름(`https`, `http`, 맞출 수 없는 스킴이면 그 이름).
    pub scheme: String,
    /// ASCII 소문자 호스트, 253바이트 이하.
    pub host: String,
    /// 등록 도메인. 없으면 `null`.
    #[serde(deserialize_with = "nullable")]
    pub registrable: Option<String>,
    /// 기본 포트가 아니면 그 값.
    #[serde(deserialize_with = "nullable")]
    pub port: Option<u16>,
}

/// 매칭 결과.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum Matching {
    /// 이 사이트의 항목.
    Match,
    /// 맞지 않음. 까닭은 [`MismatchReason`].
    Mismatch,
}

/// 맞지 않는 까닭.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum MismatchReason {
    /// 사이트가 다름.
    Site,
    /// 등록 도메인은 같고 탭이 `http`, 저장 주소가 `https`.
    Scheme,
    /// 저장 주소가 없거나 해석하지 못했거나 맞출 수 없는 주소.
    NoAddress,
}

/// 칸마다 복사할 수 있는지.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct CopyFlags {
    /// 아이디.
    pub username: bool,
    /// 비밀번호.
    pub password: bool,
}

/// 오류 응답의 내용 `{ code, retryAfter? }`. 코드만 담고 항목·주소·경로·OS 문구를 담지
/// 않습니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ErrorBody {
    code: ErrorCode,
    /// 다음 토큰까지 남은 초(올림). `rate_limited`에만 있습니다.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(test, ts(optional))]
    retry_after: Option<u32>,
}

impl ErrorBody {
    /// `rate_limited` 밖의 오류. `rate_limited`에는 [`ErrorBody::rate_limited`]를 씁니다(이 함수로
    /// 만들면 보낼 때 규칙에 맞지 않아 `internal`이 됩니다).
    pub const fn new(code: ErrorCode) -> Self {
        Self {
            code,
            retry_after: None,
        }
    }

    /// `rate_limited`, 다음 토큰까지 `retry_after`초(1 이상, 올림).
    pub const fn rate_limited(retry_after: u32) -> Self {
        Self {
            code: ErrorCode::RateLimited,
            retry_after: Some(retry_after),
        }
    }

    /// 오류 코드.
    pub const fn code(&self) -> ErrorCode {
        self.code
    }

    /// `rate_limited`의 남은 초.
    pub const fn retry_after(&self) -> Option<u32> {
        self.retry_after
    }

    /// `retryAfter`는 `rate_limited`에만, 그때는 1 ~ [`MAX_ID`]로 있어야 합니다.
    fn check(&self) -> Result<(), ProtocolError> {
        check(
            (self.code == ErrorCode::RateLimited) == self.retry_after.is_some()
                && self
                    .retry_after
                    .is_none_or(|secs| (1..=MAX_ID).contains(&secs)),
            "response.err.retryAfter",
        )
    }
}

/// 오류 코드.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// 모양이나 값이 2.5에 맞지 않음, `id`가 커지지 않음, 탭 ID가 다름(호스트, 앱).
    BadRequest,
    /// 모르는 프로토콜 판(호스트).
    VersionMismatch,
    /// 앱 소켓이 없거나 연결이 거부됨, 응답 전에 끊김(호스트).
    AppOffline,
    /// 소켓 상대가 서명 확인이나 질문-응답을 통과하지 못함(호스트).
    AppUntrusted,
    /// "앱 열기"에서 번들을 찾지 못했거나 서명이 맞지 않거나 열지 못함(호스트).
    AppLaunchFailed,
    /// "브라우저 확장 연결"이 꺼짐(앱).
    Disabled,
    /// 볼트가 열려 있지 않음(앱).
    Locked,
    /// 횟수 상한을 넘음(앱). `retryAfter`를 담습니다.
    RateLimited,
    /// 이 연결에 준 적 없는 항목, 그사이 지워졌거나 로그인 항목이 아님(앱).
    NotFound,
    /// 고른 칸에 값이 없음(앱).
    FieldEmpty,
    /// 고른 칸이 충돌함(앱).
    Conflict,
    /// 앞의 확인 대화상자가 아직 열려 있음(앱).
    ConfirmPending,
    /// 클립보드에 넣지 못함(앱).
    ClipboardFailed,
    /// 그 밖의 실패(호스트, 앱).
    Internal,
}

impl ErrorCode {
    /// 앱이 낼 수 있는 코드인지. 호스트만 내는 코드(`version_mismatch`, `app_offline`,
    /// `app_untrusted`, `app_launch_failed`)가 앱 응답에 오면 [`decode_reply`]가 거부합니다.
    pub const fn issued_by_app(self) -> bool {
        !matches!(
            self,
            Self::VersionMismatch | Self::AppOffline | Self::AppUntrusted | Self::AppLaunchFailed
        )
    }
}

impl SiteOk {
    fn check(&self) -> Result<(), ProtocolError> {
        check(self.items.len() <= MAX_SITE_ITEMS, "response.site.items")?;
        match &self.site {
            Some(site) => site.check()?,
            None => check(self.items.is_empty() && !self.more, "response.site.site")?,
        }
        self.items.iter().try_for_each(Item::check)
    }
}

impl SearchOk {
    fn check(&self) -> Result<(), ProtocolError> {
        check(
            self.items.len() <= MAX_SEARCH_ITEMS,
            "response.search.items",
        )?;
        self.items.iter().try_for_each(Item::check)
    }
}

impl CopyOk {
    fn check(&self) -> Result<(), ProtocolError> {
        match self {
            Self::Copied { seconds } => check(CLEAR_SECONDS.contains(seconds), "response.seconds"),
            Self::ConfirmInApp {} => Ok(()),
        }
    }
}

fn check_registrable_port(
    registrable: Option<&str>,
    port: Option<u16>,
) -> Result<(), ProtocolError> {
    check(registrable.is_none_or(is_host), "response.registrable")?;
    check(port != Some(0), "response.port")
}

impl Site {
    fn check(&self) -> Result<(), ProtocolError> {
        check(is_host(&self.host), "response.site.host")?;
        check_registrable_port(self.registrable.as_deref(), self.port)
    }
}

impl SavedAddress {
    fn check(&self) -> Result<(), ProtocolError> {
        check(is_scheme(&self.scheme), "response.saved.scheme")?;
        check(is_host(&self.host), "response.saved.host")?;
        check_registrable_port(self.registrable.as_deref(), self.port)
    }
}

impl Item {
    fn check(&self) -> Result<(), ProtocolError> {
        check(is_entry_id(&self.id), "response.item.id")?;
        check(is_clipped(&self.title), "response.item.title")?;
        check(
            self.username.as_deref().is_none_or(is_clipped),
            "response.item.username",
        )?;
        if let Some(saved) = &self.saved {
            saved.check()?;
        }
        let reason_ok = match self.matching {
            Matching::Match => self.reason.is_none(),
            Matching::Mismatch => self.reason.is_some(),
        };
        check(reason_ok, "response.item.reason")
    }
}

impl OkBody {
    fn check(&self) -> Result<(), ProtocolError> {
        match self {
            Self::Status(_) | Self::OpenApp(_) => Ok(()),
            Self::Site(ok) => ok.check(),
            Self::Search(ok) => ok.check(),
            Self::Copy(ok) => ok.check(),
        }
    }

    /// 상한을 넘을 때 뒤에서 뺄 항목 목록(`site`, `search`만).
    fn items_mut(&mut self) -> Option<(&mut Vec<Item>, &mut bool)> {
        match self {
            Self::Site(ok) => Some((&mut ok.items, &mut ok.more)),
            Self::Search(ok) => Some((&mut ok.items, &mut ok.more)),
            Self::Status(_) | Self::Copy(_) | Self::OpenApp(_) => None,
        }
    }
}

impl Response {
    /// 성공 응답.
    pub fn ok(id: u32, body: OkBody) -> Self {
        Self { id, body: Ok(body) }
    }

    /// 오류 응답.
    pub fn error(id: u32, body: ErrorBody) -> Self {
        Self {
            id,
            body: Err(body),
        }
    }

    /// 요청 번호(받은 요청의 `id`, 해석하지 못한 요청이면 0).
    pub const fn id(&self) -> u32 {
        self.id
    }

    /// 내용: 성공이면 `Ok`, 오류면 `Err`.
    pub fn outcome(&self) -> Result<&OkBody, &ErrorBody> {
        self.body.as_ref()
    }

    fn check(&self) -> Result<(), ProtocolError> {
        check(self.id <= MAX_ID, "response.id")?;
        match &self.body {
            Ok(ok) => ok.check(),
            Err(err) => err.check(),
        }
    }

    /// 응답 규칙으로 보고 JSON으로 만듭니다. 결과는 [`RESPONSE_MAX`](64 KiB) 이하입니다.
    ///
    /// - `site`·`search`가 64 KiB를 넘으면 뒤 항목부터 빼고 `more: true`로 맞춥니다.
    /// - 규칙에 맞지 않거나 그래도 넘으면 버그이므로 같은 `id`의 `internal` 오류로 바꿉니다.
    pub fn encode(mut self) -> Vec<u8> {
        let id = self.id;
        self.try_encode()
            .unwrap_or_else(|_| internal_error_bytes(id))
    }

    fn try_encode(&mut self) -> Result<Vec<u8>, ProtocolError> {
        self.check()?;
        loop {
            let bytes = serde_json::to_vec(&*self).map_err(|_| ProtocolError::Malformed)?;
            if bytes.len() <= RESPONSE_MAX {
                return Ok(bytes);
            }
            let Some((items, more)) = self.body.as_mut().ok().and_then(OkBody::items_mut) else {
                return Err(ProtocolError::TooLarge);
            };
            if items.pop().is_none() {
                return Err(ProtocolError::TooLarge);
            }
            *more = true;
        }
    }
}

/// `internal` 오류 응답의 JSON. 직렬화가 실패할 수 없게 직접 씁니다.
fn internal_error_bytes(id: u32) -> Vec<u8> {
    format!(r#"{{"v":{VERSION},"id":{id},"err":{{"code":"internal"}}}}"#).into_bytes()
}

/// 해석할 때의 응답 모양: `ok`의 타입은 요청 종류가 정합니다.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, bound(deserialize = "T: Deserialize<'de>"))]
struct ResponseWire<T> {
    #[serde(rename = "v")]
    _v: V1,
    id: u32,
    #[serde(default, deserialize_with = "present")]
    ok: Option<T>,
    #[serde(default, deserialize_with = "present")]
    err: Option<ErrorBody>,
}

fn decode_as<'a, T: Deserialize<'a>>(
    payload: &'a [u8],
    wrap: fn(T) -> OkBody,
) -> Result<Response, ProtocolError> {
    let wire: ResponseWire<T> =
        serde_json::from_slice(payload).map_err(|_| ProtocolError::Malformed)?;
    let body = match (wire.ok, wire.err) {
        (Some(ok), None) => Ok(wrap(ok)),
        (None, Some(err)) => Err(err),
        _ => return Err(ProtocolError::Invalid("response.outcome")),
    };
    Ok(Response { id: wire.id, body })
}

/// 앱이 보낸 응답 틀을 `request`의 답으로 해석합니다(호스트가 씀).
///
/// 모양(요청 종류에 맞는 `ok` 또는 `err` 하나), `id`가 요청과 같은지, 응답 규칙, 앱이 낼 수 있는
/// 오류 코드인지([`ErrorCode::issued_by_app`])를 봅니다. `open_app`은 호스트가 처리하므로 앱의 답이
/// 없습니다. 거부되면 호출한 쪽은 연결을 닫고 확장에 `internal`로 답합니다.
pub fn decode_reply(payload: &[u8], request: &Request) -> Result<Response, ProtocolError> {
    let response = match &request.req {
        Req::Status {} => decode_as(payload, OkBody::Status)?,
        Req::Site { .. } => decode_as(payload, OkBody::Site)?,
        Req::Search { .. } => decode_as(payload, OkBody::Search)?,
        Req::Copy { .. } => decode_as(payload, OkBody::Copy)?,
        Req::OpenApp {} => return Err(ProtocolError::Invalid("response.kind")),
    };
    check(response.id == request.id, "response.id")?;
    response.check()?;
    if let Err(err) = &response.body {
        check(err.code.issued_by_app(), "response.err.code")?;
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clip_text_keeps_200_chars_and_appends_ellipsis() {
        let short = "가".repeat(MAX_TEXT_CHARS);
        assert_eq!(clip_text(&short), short);
        let long = "가".repeat(MAX_TEXT_CHARS + 5);
        let clipped = clip_text(&long);
        assert_eq!(clipped.chars().count(), MAX_TEXT_CHARS + 1);
        assert!(clipped.ends_with(ELLIPSIS));
        assert!(is_clipped(&clipped));
        assert!(!is_clipped(&"가".repeat(MAX_TEXT_CHARS + 1)));
    }

    #[test]
    fn internal_error_bytes_match_serde() {
        let mut response = Response::error(7, ErrorBody::new(ErrorCode::Internal));
        assert_eq!(internal_error_bytes(7), response.try_encode().unwrap());
    }

    #[test]
    fn scheme_rule() {
        for ok in [
            "http",
            "https",
            "ftp",
            "chrome-extension",
            "view-source",
            "a+b.c",
        ] {
            assert!(is_scheme(ok), "{ok}");
        }
        for bad in [
            "",
            "HTTP",
            "1http",
            "ht tp",
            "h:",
            &"a".repeat(MAX_SCHEME_BYTES + 1),
        ] {
            assert!(!is_scheme(bad), "{bad}");
        }
    }
}
