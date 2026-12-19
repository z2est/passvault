//! 확장의 TypeScript 타입 `extension/src/protocol.gen.ts`를 만들고 커밋한 파일과 대조합니다. 다르면
//! 실패합니다.
//!
//! 메시지 타입을 바꿨으면 `PASSVAULT_WRITE_TS=1 cargo test -p passvault-host ts_export`로 파일을 다시
//! 쓰고 함께 커밋합니다. 다시 쓴 실행은 실패로 끝나므로(변수가 남아 있어도 어긋남을 놓치지 않게) 변수 없이
//! 한 번 더 돌립니다. 선언마다 `// prettier-ignore`를 붙여 저장소의 Prettier 검사가 만든 모양을
//! 바꾸지 않게 합니다. `ts-rs`가 필드마다 넣는 문서 주석(Rust 문서 링크가 든 JSDoc)은 빼고 선언을 한 줄로
//! 둡니다. 필드의 뜻은 원본 Rust 문서를 봅니다.

use std::path::PathBuf;

use ts_rs::{Config, TS};

use crate::identity::HOST_NAME;
use crate::protocol::{
    CLEAR_SECONDS, CopyField, CopyFlags, CopyOk, ErrorBody, ErrorCode, Item, LinkState, MAX_ID,
    MAX_QUERY_CHARS, MAX_SEARCH_ITEMS, MAX_SITE_ITEMS, Matching, MismatchReason, OkBody, OpenAppOk,
    Req, Request, ResponseJson, SavedAddress, SearchOk, Site, SiteOk, StatusOk, WebScheme,
};

const HEADER: &str = "\
// 만든 파일입니다. 손으로 고치지 않습니다.
// 원본: crates/host/src/protocol.rs
// 다시 만들기: PASSVAULT_WRITE_TS=1 cargo test -p passvault-host ts_export
";

fn render() -> String {
    let cfg = Config::new();
    let decls = [
        Request::decl(&cfg),
        Req::decl(&cfg),
        CopyField::decl(&cfg),
        ResponseJson::decl(&cfg),
        OkBody::decl(&cfg),
        StatusOk::decl(&cfg),
        LinkState::decl(&cfg),
        SiteOk::decl(&cfg),
        SearchOk::decl(&cfg),
        CopyOk::decl(&cfg),
        OpenAppOk::decl(&cfg),
        Site::decl(&cfg),
        WebScheme::decl(&cfg),
        Item::decl(&cfg),
        SavedAddress::decl(&cfg),
        Matching::decl(&cfg),
        MismatchReason::decl(&cfg),
        CopyFlags::decl(&cfg),
        ErrorBody::decl(&cfg),
        ErrorCode::decl(&cfg),
    ];
    let mut out = String::from(HEADER);
    for decl in decls {
        out.push_str("\n// prettier-ignore\nexport ");
        out.push_str(&strip_docs(&decl));
        out.push('\n');
    }
    // 확장이 손으로 따로 적던 상한과 호스트 이름도 같은 곳에서 만듭니다.
    let (clear_min, clear_max) = (CLEAR_SECONDS.start(), CLEAR_SECONDS.end());
    out.push_str(&format!(
        "\n// prettier-ignore\nexport const MAX_ID = {MAX_ID};\n\
         // prettier-ignore\nexport const MAX_QUERY_CHARS = {MAX_QUERY_CHARS};\n\
         // prettier-ignore\nexport const MAX_SITE_ITEMS = {MAX_SITE_ITEMS};\n\
         // prettier-ignore\nexport const MAX_SEARCH_ITEMS = {MAX_SEARCH_ITEMS};\n\
         // prettier-ignore\nexport const CLEAR_SECONDS_MIN = {clear_min};\n\
         // prettier-ignore\nexport const CLEAR_SECONDS_MAX = {clear_max};\n\
         // prettier-ignore\nexport const HOST_NAME = \"{HOST_NAME}\";\n"
    ));
    out
}

/// `ts-rs`가 필드 앞에 넣는 `\n/** … */\n`을 뺍니다.
fn strip_docs(decl: &str) -> String {
    let mut out = String::with_capacity(decl.len());
    let mut rest = decl;
    while let Some(start) = rest.find("\n/**") {
        let Some(len) = rest[start..].find("*/\n") else {
            break;
        };
        out.push_str(&rest[..start]);
        rest = &rest[start + len + "*/\n".len()..];
    }
    out.push_str(rest);
    out
}

#[test]
fn protocol_gen_ts_is_current() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../extension/src/protocol.gen.ts");
    let generated = render();
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    // 다시 쓴 실행도 실패로 끝내, 변수가 셸에 남아 있어도 어긋난 생성물이 통과하지 않게 합니다.
    let rewrite = committed != generated && std::env::var_os("PASSVAULT_WRITE_TS").is_some();
    if rewrite {
        std::fs::write(&path, &generated).unwrap();
    }
    assert!(
        committed == generated,
        "{}",
        if rewrite {
            "extension/src/protocol.gen.ts를 다시 만들었습니다. 확인해 커밋하고 다시 돌리십시오."
        } else {
            "extension/src/protocol.gen.ts가 메시지 타입과 다릅니다. \
             PASSVAULT_WRITE_TS=1 cargo test -p passvault-host ts_export로 다시 만드십시오."
        }
    );
}
