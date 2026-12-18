//! 메시지 타입과 검증의 공개 API 테스트.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 코드"
)]

use passvault_host::frame::RESPONSE_MAX;
use passvault_host::protocol::{
    CopyField, CopyFlags, CopyOk, ErrorBody, ErrorCode, Item, LinkState, MAX_ID, MAX_SEARCH_ITEMS,
    MAX_SITE_ITEMS, MAX_TEXT_CHARS, Matching, MismatchReason, OkBody, OpenAppOk, ProtocolError,
    Query, Req, Request, RequestGate, Response, SavedAddress, SearchOk, Site, SiteOk, StatusOk,
    True, WebScheme, clip_text, decode_reply,
};
// 통합 테스트는 라이브러리를 test-tools 기능 없이 쓰므로 같은 원본 파일을 이 테스트에 넣습니다.
#[path = "../src/secret_scan.rs"]
mod secret_scan;
use secret_scan::find_secret;

const ENTRY: &str = "0123456789abcdef0123456789abcdef";

fn site_req() -> Req {
    Req::Site {
        tab_id: 7,
        origin: Some("https://github.com".into()),
    }
}

fn search_req(query: &str) -> Req {
    Req::Search {
        tab_id: 7,
        origin: None,
        query: Query::new(query.into()),
    }
}

fn copy_req() -> Req {
    Req::Copy {
        tab_id: 7,
        origin: Some("https://github.com".into()),
        id: ENTRY.into(),
        field: CopyField::Password,
    }
}

/// 응답 하나를 오류 코드로 봅니다.
fn rejected(gate: &mut RequestGate, payload: &str) -> (u32, ErrorCode) {
    let response = gate.accept(payload.as_bytes()).unwrap_err();
    (response.id(), response.outcome().unwrap_err().code())
}

// ---------------------------------------------------------------------------------------------
// 요청

#[test]
fn every_request_kind_round_trips_through_the_gate() {
    let requests = [
        Request::new(1, Req::Status {}),
        Request::new(2, site_req()),
        Request::new(
            3,
            Req::Site {
                tab_id: 0,
                origin: None,
            },
        ),
        Request::new(4, search_req("  git  ")),
        Request::new(5, copy_req()),
        Request::new(MAX_ID, Req::OpenApp {}),
    ];
    let mut gate = RequestGate::new();
    for request in requests {
        let bytes = request.encode().unwrap();
        assert_eq!(gate.accept(&bytes).unwrap(), request);
    }
}

#[test]
fn request_json_matches_the_document() {
    let bytes = Request::new(3, copy_req()).encode().unwrap();
    assert_eq!(
        std::str::from_utf8(&bytes).unwrap(),
        r#"{"v":1,"id":3,"req":{"type":"copy","tabId":7,"origin":"https://github.com","id":"0123456789abcdef0123456789abcdef","field":"password"}}"#
    );
    let bytes = Request::new(1, Req::Status {}).encode().unwrap();
    assert_eq!(
        std::str::from_utf8(&bytes).unwrap(),
        r#"{"v":1,"id":1,"req":{"type":"status"}}"#
    );
}

#[test]
fn unknown_version_answers_version_mismatch_and_keeps_the_connection() {
    let mut gate = RequestGate::new();
    assert_eq!(
        rejected(
            &mut gate,
            r#"{"v":2,"id":5,"req":{"type":"status","new":1}}"#
        ),
        (5, ErrorCode::VersionMismatch)
    );
    // 다른 판의 요청은 모양이 달라도 version_mismatch입니다. 응답의 v는 1입니다.
    let response = gate.accept(br#"{"v":0,"id":6}"#).unwrap_err();
    assert_eq!(
        response.outcome().unwrap_err().code(),
        ErrorCode::VersionMismatch
    );
    assert!(response.encode().starts_with(br#"{"v":1,"id":6,"#));
    // 같은 연결에서 다음 요청을 받습니다.
    assert!(
        gate.accept(br#"{"v":1,"id":7,"req":{"type":"status"}}"#)
            .is_ok()
    );
}

#[test]
fn malformed_requests_are_bad_request() {
    let cases = [
        // 판이 정수 1이 아님
        r#"{"id":1,"req":{"type":"status"}}"#,
        r#"{"v":"1","id":1,"req":{"type":"status"}}"#,
        r#"{"v":1.0,"id":1,"req":{"type":"status"}}"#,
        // 모르는 키, 중복 키, 빠진 키
        r#"{"v":1,"id":1,"req":{"type":"status"},"x":0}"#,
        r#"{"v":1,"id":1,"req":{"type":"status","x":0}}"#,
        r#"{"v":1,"id":1,"req":{"type":"open_app","x":0}}"#,
        r#"{"v":1,"id":1,"req":{"type":"site","tabId":1,"origin":null,"x":0}}"#,
        r#"{"v":1,"id":1,"id":2,"req":{"type":"status"}}"#,
        r#"{"v":1,"id":1,"req":{"type":"site","tabId":1,"tabId":2,"origin":null}}"#,
        r#"{"v":1,"id":1,"req":{"type":"status","type":"status"}}"#,
        r#"{"v":1,"id":1}"#,
        r#"{"v":1,"id":1,"req":{"type":"site","tabId":1}}"#,
        r#"{"v":1,"id":1,"req":{"type":"copy","tabId":1,"origin":null,"id":"0123456789abcdef0123456789abcdef"}}"#,
        // 모르는 종류, 칸
        r#"{"v":1,"id":1,"req":{"type":"list"}}"#,
        r#"{"v":1,"id":1,"req":{"type":"copy","tabId":1,"origin":null,"id":"0123456789abcdef0123456789abcdef","field":"note"}}"#,
        // id, tabId 범위
        r#"{"v":1,"id":0,"req":{"type":"status"}}"#,
        r#"{"v":1,"id":2147483648,"req":{"type":"status"}}"#,
        r#"{"v":1,"id":-1,"req":{"type":"status"}}"#,
        r#"{"v":1,"id":1,"req":{"type":"site","tabId":2147483648,"origin":null}}"#,
        r#"{"v":1,"id":1,"req":{"type":"site","tabId":-1,"origin":null}}"#,
        // 항목 ID 모양
        r#"{"v":1,"id":1,"req":{"type":"copy","tabId":1,"origin":null,"id":"0123456789ABCDEF0123456789abcdef","field":"username"}}"#,
        r#"{"v":1,"id":1,"req":{"type":"copy","tabId":1,"origin":null,"id":"0123456789abcdef0123456789abcde","field":"username"}}"#,
        // JSON이 아님
        "not json",
        "[1]",
    ];
    for case in cases {
        let mut gate = RequestGate::new();
        let (_, code) = rejected(&mut gate, case);
        assert_eq!(code, ErrorCode::BadRequest, "{case}");
    }
}

#[test]
fn reply_id_echoes_a_valid_request_id_or_zero() {
    let mut gate = RequestGate::new();
    assert_eq!(
        rejected(&mut gate, r#"{"v":1,"id":9,"req":{"type":"x"}}"#).0,
        9
    );
    assert_eq!(
        rejected(&mut gate, r#"{"v":1,"id":0,"req":{"type":"status"}}"#).0,
        0
    );
    assert_eq!(
        rejected(&mut gate, r#"{"v":1,"id":"9","req":{"type":"status"}}"#).0,
        0
    );
    assert_eq!(rejected(&mut gate, "garbage").0, 0);
}

#[test]
fn ids_must_increase_within_a_connection() {
    let mut gate = RequestGate::new();
    let status = |id: u32| Request::new(id, Req::Status {}).encode().unwrap();
    assert!(gate.accept(&status(3)).is_ok());
    // 같은 id를 다시 보냄(재전송), 더 작은 id
    for id in [3, 2] {
        let response = gate.accept(&status(id)).unwrap_err();
        assert_eq!(
            response.outcome().unwrap_err().code(),
            ErrorCode::BadRequest
        );
        assert_eq!(response.id(), id);
    }
    assert!(gate.accept(&status(10)).is_ok());
    // 거부된 요청은 기준을 바꾸지 않습니다.
    assert!(
        gate.accept(br#"{"v":1,"id":20,"req":{"type":"x"}}"#)
            .is_err()
    );
    assert!(gate.accept(&status(11)).is_ok());
    // 연결마다 따로 셉니다.
    assert!(RequestGate::new().accept(&status(1)).is_ok());
}

#[test]
fn origin_is_limited_to_512_bytes() {
    let origin = |len: usize| format!("https://{}", "a".repeat(len - "https://".len()));
    let mut gate = RequestGate::new();
    let ok = Request::new(
        1,
        Req::Site {
            tab_id: 1,
            origin: Some(origin(512)),
        },
    );
    assert!(gate.accept(&ok.encode().unwrap()).is_ok());
    let long = Request::new(
        2,
        Req::Site {
            tab_id: 1,
            origin: Some(origin(513)),
        },
    );
    assert_eq!(
        long.encode().unwrap_err(),
        ProtocolError::Invalid("request.origin")
    );
    let raw = format!(
        r#"{{"v":1,"id":2,"req":{{"type":"site","tabId":1,"origin":"{}"}}}}"#,
        origin(513)
    );
    assert_eq!(rejected(&mut gate, &raw), (2, ErrorCode::BadRequest));
}

#[test]
fn query_is_trimmed_then_limited_to_100_chars_and_400_bytes() {
    let accepts = |query: &str| {
        let raw = serde_json::json!({ "v": 1, "id": 1, "req": { "type": "search", "tabId": 1, "origin": null, "query": query } });
        RequestGate::new()
            .accept(raw.to_string().as_bytes())
            .is_ok()
    };
    assert!(accepts("a"));
    assert!(accepts(&format!("  {}\t\n", "a".repeat(100))));
    assert!(accepts(&"가".repeat(100))); // 300바이트
    assert!(accepts(&"😀".repeat(100))); // 400바이트
    assert!(!accepts(""));
    assert!(!accepts(" \u{3000}\t"));
    assert!(!accepts(&"a".repeat(101)));
    assert!(!accepts(&format!("{}😀", "a".repeat(397)))); // 98글자, 401바이트
    assert_eq!(
        Request::new(1, search_req(" ")).encode().unwrap_err(),
        ProtocolError::Invalid("request.query")
    );
}

#[test]
fn query_debug_hides_the_value() {
    let request = Request::new(1, search_req("test-secret-0001"));
    assert!(!format!("{request:?}").contains("test-secret-0001"));
    match &request.req {
        Req::Search { query, .. } => assert_eq!(query.trimmed(), "test-secret-0001"),
        _ => unreachable!(),
    }
}

#[test]
fn oversized_request_cannot_be_encoded() {
    // 정상 인자로는 4 KiB를 넘지 않습니다(출처 512바이트, 검색어 400바이트). 넘는 경우는 인자 검증이
    // 먼저 거부합니다.
    let request = Request::new(
        1,
        Req::Site {
            tab_id: 1,
            origin: Some("a".repeat(5000)),
        },
    );
    assert!(request.encode().is_err());
}

// ---------------------------------------------------------------------------------------------
// 응답

fn item(id: &str) -> Item {
    Item {
        id: id.into(),
        title: "GitHub".into(),
        username: Some("dev@example.com".into()),
        saved: Some(SavedAddress {
            scheme: "https".into(),
            host: "github.com".into(),
            registrable: Some("github.com".into()),
            port: None,
        }),
        matching: Matching::Match,
        reason: None,
        copy: CopyFlags {
            username: true,
            password: true,
        },
    }
}

fn github() -> Site {
    Site {
        scheme: WebScheme::Https,
        host: "github.com".into(),
        registrable: Some("github.com".into()),
        port: None,
    }
}

/// 앱이 만든 응답을 호스트가 해석해 같은 값을 얻는지 봅니다.
fn round_trip(request: &Request, response: Response) {
    let bytes = response.clone().encode();
    assert_eq!(decode_reply(&bytes, request).unwrap(), response);
}

#[test]
fn every_response_kind_round_trips() {
    let status = Request::new(1, Req::Status {});
    for state in [LinkState::Unlocked, LinkState::Locked, LinkState::Disabled] {
        round_trip(&status, Response::ok(1, OkBody::Status(StatusOk { state })));
    }

    let site = Request::new(2, site_req());
    let mut mismatch = item("fedcba9876543210fedcba9876543210");
    mismatch.matching = Matching::Mismatch;
    mismatch.reason = Some(MismatchReason::Scheme);
    mismatch.username = None;
    mismatch.saved = Some(SavedAddress {
        scheme: "ftp".into(),
        host: "[::1]".into(),
        registrable: None,
        port: Some(2121),
    });
    mismatch.copy = CopyFlags {
        username: false,
        password: true,
    };
    let body = SiteOk {
        site: Some(github()),
        items: vec![item(ENTRY), mismatch],
        more: true,
    };
    round_trip(&site, Response::ok(2, OkBody::Site(body)));
    let empty = SiteOk {
        site: None,
        items: vec![],
        more: false,
    };
    round_trip(&site, Response::ok(2, OkBody::Site(empty)));

    let search = Request::new(3, search_req("git"));
    let body = SearchOk {
        items: vec![item(ENTRY)],
        more: false,
    };
    round_trip(&search, Response::ok(3, OkBody::Search(body)));

    let copy = Request::new(4, copy_req());
    round_trip(
        &copy,
        Response::ok(4, OkBody::Copy(CopyOk::Copied { seconds: 30 })),
    );
    round_trip(
        &copy,
        Response::ok(4, OkBody::Copy(CopyOk::ConfirmInApp {})),
    );
    round_trip(&copy, Response::error(4, ErrorBody::rate_limited(6)));
    for code in [
        ErrorCode::BadRequest,
        ErrorCode::Disabled,
        ErrorCode::Locked,
        ErrorCode::NotFound,
        ErrorCode::FieldEmpty,
        ErrorCode::Conflict,
        ErrorCode::ConfirmPending,
        ErrorCode::ClipboardFailed,
        ErrorCode::Internal,
    ] {
        round_trip(&copy, Response::error(4, ErrorBody::new(code)));
    }
}

#[test]
fn response_json_matches_the_document() {
    let json = |r: Response| String::from_utf8(r.encode()).unwrap();
    assert_eq!(
        json(Response::ok(
            1,
            OkBody::Status(StatusOk {
                state: LinkState::Locked
            })
        )),
        r#"{"v":1,"id":1,"ok":{"state":"locked"}}"#
    );
    assert_eq!(
        json(Response::ok(
            2,
            OkBody::Copy(CopyOk::Copied { seconds: 30 })
        )),
        r#"{"v":1,"id":2,"ok":{"result":"copied","seconds":30}}"#
    );
    assert_eq!(
        json(Response::ok(3, OkBody::OpenApp(OpenAppOk { opened: True }))),
        r#"{"v":1,"id":3,"ok":{"opened":true}}"#
    );
    assert_eq!(
        json(Response::error(4, ErrorBody::rate_limited(6))),
        r#"{"v":1,"id":4,"err":{"code":"rate_limited","retryAfter":6}}"#
    );
    assert_eq!(
        json(Response::error(5, ErrorBody::new(ErrorCode::AppOffline))),
        r#"{"v":1,"id":5,"err":{"code":"app_offline"}}"#
    );
    let body = SiteOk {
        site: Some(github()),
        items: vec![item(ENTRY)],
        more: false,
    };
    assert_eq!(
        json(Response::ok(6, OkBody::Site(body))),
        concat!(
            r#"{"v":1,"id":6,"ok":{"site":{"scheme":"https","host":"github.com","registrable":"github.com","port":null},"#,
            r#""items":[{"id":"0123456789abcdef0123456789abcdef","title":"GitHub","username":"dev@example.com","#,
            r#""saved":{"scheme":"https","host":"github.com","registrable":"github.com","port":null},"#,
            r#""match":"match","reason":null,"copy":{"username":true,"password":true}}],"more":false}}"#
        )
    );
}

/// 규칙에 맞지 않는 응답은 같은 id의 internal 오류로 바뀝니다.
fn becomes_internal(response: Response) {
    let id = response.id();
    let bytes = response.encode();
    assert_eq!(
        bytes,
        format!(r#"{{"v":1,"id":{id},"err":{{"code":"internal"}}}}"#).into_bytes()
    );
}

#[test]
fn invalid_responses_become_internal() {
    becomes_internal(Response::error(1, ErrorBody::new(ErrorCode::RateLimited)));
    becomes_internal(Response::error(1, ErrorBody::rate_limited(0)));
    becomes_internal(Response::ok(1, OkBody::Copy(CopyOk::Copied { seconds: 5 })));
    becomes_internal(Response::ok(
        1,
        OkBody::Copy(CopyOk::Copied { seconds: 301 }),
    ));
    becomes_internal(Response::error(
        MAX_ID + 1,
        ErrorBody::new(ErrorCode::Locked),
    ));

    let site = |items: Vec<Item>| {
        OkBody::Site(SiteOk {
            site: Some(github()),
            items,
            more: false,
        })
    };
    let with = |change: fn(&mut Item)| {
        let mut it = item(ENTRY);
        change(&mut it);
        Response::ok(1, site(vec![it]))
    };
    becomes_internal(with(|it| it.id = "0123456789ABCDEF0123456789abcdef".into()));
    becomes_internal(with(|it| it.title = "a".repeat(MAX_TEXT_CHARS + 1)));
    becomes_internal(with(|it| {
        it.username = Some("a".repeat(MAX_TEXT_CHARS + 1))
    }));
    becomes_internal(with(|it| it.reason = Some(MismatchReason::Site)));
    becomes_internal(with(|it| it.matching = Matching::Mismatch));
    becomes_internal(with(|it| {
        it.saved.as_mut().unwrap().host = "GitHub.com".into()
    }));
    becomes_internal(with(|it| it.saved.as_mut().unwrap().host = String::new()));
    becomes_internal(with(|it| it.saved.as_mut().unwrap().host = "a".repeat(254)));
    becomes_internal(with(|it| {
        it.saved.as_mut().unwrap().host = "git hub.com".into()
    }));
    becomes_internal(with(|it| {
        it.saved.as_mut().unwrap().scheme = "HTTPS".into()
    }));
    becomes_internal(with(|it| it.saved.as_mut().unwrap().port = Some(0)));
    becomes_internal(with(|it| {
        it.saved.as_mut().unwrap().registrable = Some(String::new())
    }));

    becomes_internal(Response::ok(1, site(vec![item(ENTRY); MAX_SITE_ITEMS + 1])));
    let no_site = SiteOk {
        site: None,
        items: vec![item(ENTRY)],
        more: false,
    };
    becomes_internal(Response::ok(1, OkBody::Site(no_site)));
    let no_site_more = SiteOk {
        site: None,
        items: vec![],
        more: true,
    };
    becomes_internal(Response::ok(1, OkBody::Site(no_site_more)));
    let search = SearchOk {
        items: vec![item(ENTRY); MAX_SEARCH_ITEMS + 1],
        more: false,
    };
    becomes_internal(Response::ok(1, OkBody::Search(search)));
}

#[test]
fn clipped_text_is_accepted() {
    let mut it = item(ENTRY);
    it.title = clip_text(&"😀".repeat(500));
    it.username = Some(clip_text(&"가".repeat(201)));
    let request = Request::new(1, site_req());
    let body = SiteOk {
        site: Some(github()),
        items: vec![it],
        more: false,
    };
    round_trip(&request, Response::ok(1, OkBody::Site(body)));
}

#[test]
fn oversized_site_response_drops_items_from_the_end() {
    // 제목과 아이디가 4바이트 글자로 상한을 채우면 50개가 64 KiB를 넘습니다.
    let mut items = Vec::new();
    for n in 0..MAX_SITE_ITEMS {
        let mut it = item(&format!("{n:032x}"));
        it.title = clip_text(&"😀".repeat(300));
        it.username = Some(clip_text(&"😀".repeat(300)));
        items.push(it);
    }
    let request = Request::new(1, site_req());
    let body = SiteOk {
        site: Some(github()),
        items: items.clone(),
        more: false,
    };
    let bytes = Response::ok(1, OkBody::Site(body)).encode();
    assert!(bytes.len() <= RESPONSE_MAX);
    let decoded = decode_reply(&bytes, &request).unwrap();
    let Ok(OkBody::Site(got)) = decoded.outcome() else {
        panic!("site")
    };
    assert!(got.more);
    assert!(!got.items.is_empty() && got.items.len() < MAX_SITE_ITEMS);
    assert_eq!(got.items[..], items[..got.items.len()]);
}

#[test]
fn reply_must_match_the_request() {
    let status = Request::new(5, Req::Status {});
    let ok = Response::ok(
        5,
        OkBody::Status(StatusOk {
            state: LinkState::Unlocked,
        }),
    )
    .encode();
    // id가 다름
    let other = Request::new(6, Req::Status {});
    assert_eq!(
        decode_reply(&ok, &other).unwrap_err(),
        ProtocolError::Invalid("response.id")
    );
    // 종류가 다름(status의 답을 site 요청의 답으로)
    let site = Request::new(5, site_req());
    assert_eq!(
        decode_reply(&ok, &site).unwrap_err(),
        ProtocolError::Malformed
    );
    // open_app은 앱의 답이 없음
    let open = Request::new(5, Req::OpenApp {});
    assert!(decode_reply(&ok, &open).is_err());
    // 호스트만 내는 코드
    for code in [
        ErrorCode::VersionMismatch,
        ErrorCode::AppOffline,
        ErrorCode::AppUntrusted,
        ErrorCode::AppLaunchFailed,
    ] {
        let bytes = Response::error(5, ErrorBody::new(code)).encode();
        assert_eq!(
            decode_reply(&bytes, &status).unwrap_err(),
            ProtocolError::Invalid("response.err.code")
        );
    }
}

#[test]
fn malformed_replies_are_rejected() {
    let status = Request::new(1, Req::Status {});
    let cases = [
        r#"{"v":1,"id":1}"#,
        r#"{"v":1,"id":1,"ok":{"state":"locked"},"err":{"code":"internal"}}"#,
        r#"{"v":1,"id":1,"ok":null,"err":{"code":"internal"}}"#,
        r#"{"v":1,"id":1,"ok":{"state":"locked"},"err":null}"#,
        r#"{"v":2,"id":1,"ok":{"state":"locked"}}"#,
        r#"{"id":1,"ok":{"state":"locked"}}"#,
        r#"{"v":1,"id":1,"ok":{"state":"locked"},"x":0}"#,
        r#"{"v":1,"id":1,"ok":{"state":"locked","x":0}}"#,
        r#"{"v":1,"id":1,"ok":{"state":"open"}}"#,
        r#"{"v":1,"id":1,"ok":{"state":"locked"},"ok":{"state":"locked"}}"#,
        r#"{"v":1,"id":1,"err":{"code":"internal","retryAfter":3}}"#,
        r#"{"v":1,"id":1,"err":{"code":"rate_limited"}}"#,
        r#"{"v":1,"id":1,"err":{"code":"rate_limited","retryAfter":null}}"#,
        r#"{"v":1,"id":1,"err":{"code":"teapot"}}"#,
        r#"{"v":1,"id":1,"err":{"code":"internal","message":"x"}}"#,
    ];
    for case in cases {
        assert!(decode_reply(case.as_bytes(), &status).is_err(), "{case}");
    }

    let site = Request::new(1, site_req());
    let site_cases = [
        // 빠진 nullable 키
        r#"{"v":1,"id":1,"ok":{"items":[],"more":false}}"#,
        r#"{"v":1,"id":1,"ok":{"site":{"scheme":"https","host":"a.com","registrable":null},"items":[],"more":false}}"#,
        r#"{"v":1,"id":1,"ok":{"site":{"scheme":"ftp","host":"a.com","registrable":null,"port":null},"items":[],"more":false}}"#,
        r#"{"v":1,"id":1,"ok":{"site":null,"items":[],"more":false,"x":1}}"#,
    ];
    for case in site_cases {
        assert!(decode_reply(case.as_bytes(), &site).is_err(), "{case}");
    }

    let copy = Request::new(1, copy_req());
    let copy_cases = [
        r#"{"v":1,"id":1,"ok":{"result":"copied"}}"#,
        r#"{"v":1,"id":1,"ok":{"result":"copied","seconds":30,"value":"x"}}"#,
        r#"{"v":1,"id":1,"ok":{"result":"confirm_in_app","seconds":30}}"#,
        r#"{"v":1,"id":1,"ok":{"result":"pasted"}}"#,
    ];
    for case in copy_cases {
        assert!(decode_reply(case.as_bytes(), &copy).is_err(), "{case}");
    }
}

#[test]
fn open_app_ok_only_accepts_true() {
    let value: Result<OpenAppOk, _> = serde_json::from_str(r#"{"opened":false}"#);
    assert!(value.is_err());
    let value: OpenAppOk = serde_json::from_str(r#"{"opened":true}"#).unwrap();
    assert_eq!(value, OpenAppOk { opened: True });
}

#[test]
fn response_bytes_hold_only_what_the_app_put_in() {
    // 응답 타입에는 비밀값 칸이 없습니다. 공개 정보만 넣은 응답에 테스트 비밀값이 나오지 않는지
    // 도구로 봅니다. 앱의 응답 생성 테스트가 테스트 볼트로 같은 확인을 합니다.
    let body = SiteOk {
        site: Some(github()),
        items: vec![item(ENTRY)],
        more: false,
    };
    let bytes = Response::ok(1, OkBody::Site(body)).encode();
    assert_eq!(find_secret(&bytes, &["test-secret-0001"]), None);
    assert_eq!(find_secret(&bytes, &["dev@example.com"]), Some(0));
}
