//! 공개 API: 메모장 텍스트 가져오기 파서 [`parse_import_text`].
//!
//! 형식별 예시(`.env`, 로그인 구분자, 제목 줄, URL, 이름표, 섞인 텍스트), 모호한 경우, 알아보지 못한
//! 줄이 버려지지 않음, 입력 거부와 상한, 오류에 입력이 들어가지 않음, proptest(패닉 없음, 상한 안, 모든
//! 줄이 한 후보에 듦)입니다. 예시 값은 실제 계정·비밀값이 아닙니다.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "테스트 코드"
)]

use passvault_core::limits::{
    Limit, MAX_IMPORT_CANDIDATES, MAX_IMPORT_ENV_VARS, MAX_IMPORT_LINE, MAX_IMPORT_TEXT,
    shared::{MAX_PUBLIC_VALUE, MAX_SECRET_FIELD_PLAINTEXT},
};
use passvault_core::{
    CoreError, EnvCandidate, ImportCandidate, ImportLines, LoginCandidate, SecretBytes,
    SecretString, UnrecognizedCandidate, parse_import_text,
};
use proptest::prelude::*;

fn parse(text: &str) -> Vec<ImportCandidate> {
    parse_bytes(text.as_bytes()).unwrap()
}

fn parse_bytes(bytes: &[u8]) -> Result<Vec<ImportCandidate>, CoreError> {
    parse_import_text(&SecretBytes::copy_from(&mut bytes.to_vec()))
}

fn s(v: &SecretString) -> String {
    v.expose(str::to_owned)
}

fn opt(v: &Option<SecretString>) -> Option<String> {
    v.as_ref().map(s)
}

fn lines(first: usize, last: usize) -> ImportLines {
    ImportLines { first, last }
}

fn env(c: &ImportCandidate) -> &EnvCandidate {
    match c {
        ImportCandidate::Env(e) => e,
        _ => panic!("환경변수 후보가 아님: {:?}", kind(c)),
    }
}

fn login(c: &ImportCandidate) -> &LoginCandidate {
    match c {
        ImportCandidate::Login(l) => l,
        _ => panic!("로그인 후보가 아님: {:?}", kind(c)),
    }
}

fn other(c: &ImportCandidate) -> &UnrecognizedCandidate {
    match c {
        ImportCandidate::Unrecognized(u) => u,
        _ => panic!("알아보지 못한 줄 후보가 아님: {:?}", kind(c)),
    }
}

fn kind(c: &ImportCandidate) -> &'static str {
    match c {
        ImportCandidate::Env(_) => "env",
        ImportCandidate::Login(_) => "login",
        ImportCandidate::Unrecognized(_) => "unrecognized",
        _ => "?",
    }
}

fn kinds(cs: &[ImportCandidate]) -> Vec<&'static str> {
    cs.iter().map(kind).collect()
}

/// (이름, 값) 목록.
fn vars(e: &EnvCandidate) -> Vec<(String, String)> {
    e.vars.iter().map(|v| (s(&v.name), s(&v.value))).collect()
}

/// 변수마다 줄 끝 주석.
fn var_comments(e: &EnvCandidate) -> Vec<Option<String>> {
    e.vars.iter().map(|v| opt(&v.comment)).collect()
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
        .collect()
}

/// (제목, URL, 아이디, 비밀번호).
fn login_fields(
    l: &LoginCandidate,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    (
        opt(&l.title),
        opt(&l.url),
        opt(&l.username),
        opt(&l.password),
    )
}

fn some(v: &str) -> Option<String> {
    Some(v.to_owned())
}

// ---- .env ----

#[test]
fn env_quotes_escapes_export_and_comments() {
    let text = concat!(
        "# 개발 서버\n",
        "export API_URL=https://api.example.com\n",
        "DB_USER = dev # 주석\n",
        "DB_PASS='p#ss \\n word'\n",
        "# 아래는 토큰\n",
        "TOKEN=\"line1\\nline2\\t\\\"q\\\" \\\\ \\$HOME \\x\" # 끝\n",
        "EMPTY=\n",
        "HASH=a#b\n",
        "TAB=\t\tv\t\n",
    );
    let cs = parse(text);
    assert_eq!(kinds(&cs), ["env"]);
    let e = env(&cs[0]);
    assert_eq!(e.lines, lines(1, 9));
    assert_eq!(opt(&e.title), some("개발 서버"));
    assert_eq!(
        vars(e),
        pairs(&[
            ("API_URL", "https://api.example.com"),
            ("DB_USER", "dev"),
            ("DB_PASS", "p#ss \\n word"),
            ("TOKEN", "line1\nline2\t\"q\" \\ $HOME \\x"),
            ("EMPTY", ""),
            ("HASH", "a#b"),
            ("TAB", "v"),
        ])
    );
    assert_eq!(
        e.comments.iter().map(s).collect::<Vec<_>>(),
        ["# 아래는 토큰"]
    );
    assert_eq!(e.vars[3].lines, lines(6, 6));
    // 줄 끝 주석은 버리지 않습니다.
    assert_eq!(
        var_comments(e),
        [None, some("# 주석"), None, some("# 끝"), None, None, None]
    );
}

/// 2-12: 큰따옴표 값의 ``\` ``를 풉니다. 앱의 `.env` 복사 셋째 모양(`\\`, `\"`, `\$`, ``\` ``, `\n`,
/// `\r`)이 같은 값으로 돌아옵니다. 작은따옴표 값과 따옴표 없는 값의 ``\` ``는 그대로입니다.
#[test]
fn env_double_quote_unescapes_backtick() {
    let cs = parse(concat!(
        "CMD=\"x'\\$(id)\\`id\\`\"\n",
        "ALL=\"a\\\\b\\\"c\\$d\\`e\\nf\\rg\"\n",
        "S='\\`'\n",
        "P=\\`\n",
    ));
    assert_eq!(
        vars(env(&cs[0])),
        pairs(&[
            ("CMD", "x'$(id)`id`"),
            ("ALL", "a\\b\"c$d`e\nf\rg"),
            ("S", "\\`"),
            ("P", "\\`"),
        ])
    );
}

/// 따옴표 값 뒤와 따옴표 없는 값 뒤의 줄 끝 주석.
#[test]
fn env_trailing_comments_are_kept() {
    let cs = parse("API_KEY=test-secret-0001 # 운영 키, 2027년 만료  \nB='x'#c\nC=\"y\"   # d\n");
    let e = env(&cs[0]);
    assert_eq!(
        vars(e),
        pairs(&[("API_KEY", "test-secret-0001"), ("B", "x"), ("C", "y")])
    );
    assert_eq!(
        var_comments(e),
        [some("# 운영 키, 2027년 만료"), some("#c"), some("# d")]
    );
}

/// base64 비밀값 한 줄은 변수 이름 후보가 되지 않습니다. 이름도 비밀 타입입니다.
#[test]
fn base64_secret_lines_are_not_env() {
    // `=`로만 된 값.
    let cs = parse(
        "dGVzdA==
",
    );
    assert_eq!(kinds(&cs), ["unrecognized"]);
    assert_eq!(s(&other(&cs[0]).text), "dGVzdA==");
    // 따옴표 없는 빈 값 변수 하나뿐인 묶음은 제목 줄과 함께 알아보지 못한 줄로 돌아갑니다.
    let cs = parse("서버 키\ndGVzdC1zZWNyZXQ=\n");
    assert_eq!(kinds(&cs), ["unrecognized"]);
    assert_eq!(s(&other(&cs[0]).text), "서버 키\ndGVzdC1zZWNyZXQ=");
    assert_eq!(other(&cs[0]).lines, lines(1, 2));
    let cs = parse("메모\n서버 키\nX= # 주석\n# 뒤 주석\n");
    assert_eq!(kinds(&cs), ["unrecognized"]);
    assert_eq!(other(&cs[0]).lines, lines(1, 4));
    // 다른 변수와 함께 있는 빈 값과 따옴표 빈 값은 그대로 받습니다.
    assert_eq!(
        vars(env(&parse("A=1\nEMPTY=\n")[0])),
        pairs(&[("A", "1"), ("EMPTY", "")])
    );
    assert_eq!(vars(env(&parse("Q=\"\"\n")[0])), pairs(&[("Q", "")]));
    // 같은 이름 때문에 앞 묶음이 빈 값 하나로 닫히면 그 줄은 제목이 되지 않습니다.
    let cs = parse("A=\nA=1\n");
    assert_eq!(kinds(&cs), ["unrecognized", "env"]);
    assert!(env(&cs[1]).title.is_none());
}

#[test]
fn env_groups_split_by_blank_lines_and_duplicates() {
    let text = "A=1\nB=2\n\nA=3\nA=4\r\nC=5\n";
    let cs = parse(text);
    assert_eq!(kinds(&cs), ["env", "env", "env"]);
    assert_eq!(vars(env(&cs[0])), pairs(&[("A", "1"), ("B", "2")]));
    assert_eq!(env(&cs[0]).lines, lines(1, 2));
    assert_eq!(vars(env(&cs[1])), pairs(&[("A", "3")]));
    // 같은 이름이 다시 나오면 값을 버리지 않고 새 묶음을 시작합니다.
    assert_eq!(vars(env(&cs[2])), pairs(&[("A", "4"), ("C", "5")]));
    assert_eq!(env(&cs[2]).lines, lines(5, 6));
}

#[test]
fn env_group_splits_at_the_var_limit() {
    let text: String = (0..=MAX_IMPORT_ENV_VARS)
        .map(|i| format!("V{i}=x\n"))
        .collect();
    let cs = parse(&text);
    assert_eq!(kinds(&cs), ["env", "env"]);
    assert_eq!(env(&cs[0]).vars.len(), MAX_IMPORT_ENV_VARS);
    assert_eq!(env(&cs[1]).vars.len(), 1);
}

#[test]
fn env_multiline_quoted_value() {
    let text = concat!(
        "KEY=\"-----BEGIN TEST KEY-----\r\n",
        "AAAA\\nBBBB\r\n",
        "-----END TEST KEY-----\"\r\n",
        "SINGLE='a\n",
        "b'\n",
        "NEXT=1\n",
    );
    let cs = parse(text);
    assert_eq!(kinds(&cs), ["env"]);
    let e = env(&cs[0]);
    assert_eq!(
        vars(e),
        pairs(&[
            (
                "KEY",
                "-----BEGIN TEST KEY-----\nAAAA\nBBBB\n-----END TEST KEY-----"
            ),
            ("SINGLE", "a\nb"),
            ("NEXT", "1"),
        ])
    );
    assert_eq!(e.vars[0].lines, lines(1, 3));
    assert_eq!(e.vars[1].lines, lines(4, 5));
}

#[test]
fn env_unclosed_or_trailing_quote_is_not_env() {
    // 닫는 따옴표가 빈 줄 전에 없으면 환경변수가 아니고, 뒤의 줄은 따로 봅니다.
    // 그 줄은 `이름=값` 꼴이라 뒤 묶음의 제목이 되지 않습니다.
    let cs = parse("A=\"open\nB=2\n\nC=\"x\"y\n\nD='x\n\nE=1\n");
    assert_eq!(
        kinds(&cs),
        ["unrecognized", "env", "unrecognized", "unrecognized", "env"]
    );
    assert_eq!(s(&other(&cs[0]).text), "A=\"open");
    assert!(env(&cs[1]).title.is_none());
    assert_eq!(vars(env(&cs[1])), pairs(&[("B", "2")]));
    assert_eq!(s(&other(&cs[2]).text), "C=\"x\"y");
    assert_eq!(s(&other(&cs[3]).text), "D='x");
    assert_eq!(vars(env(&cs[4])), pairs(&[("E", "1")]));
}

#[test]
fn env_name_must_follow_the_rule() {
    for line in ["1A=x", "A-B=x", "변수=x", "A B=x"] {
        let cs = parse(line);
        assert_eq!(kinds(&cs), ["unrecognized"], "{line}");
    }
    // `export` 자체도 이름이 될 수 있습니다.
    assert_eq!(vars(env(&parse("export=1")[0])), pairs(&[("export", "1")]));
}

// ---- 로그인 ----

#[test]
fn login_separators() {
    let text = concat!(
        "dev@example.com / test-pass-1\n",
        "\n",
        "dev@example.com:test-pass-2\n",
        "\n",
        "dev user\ttest pass 3\n",
        "\n",
        "dev/test-pass-4\n",
    );
    let cs = parse(text);
    assert_eq!(kinds(&cs), ["login"; 4]);
    let got: Vec<_> = cs.iter().map(|c| login_fields(login(c))).collect();
    assert_eq!(
        got,
        [
            (None, None, some("dev@example.com"), some("test-pass-1")),
            (None, None, some("dev@example.com"), some("test-pass-2")),
            (None, None, some("dev user"), some("test pass 3")),
            (None, None, some("dev"), some("test-pass-4")),
        ]
    );
}

#[test]
fn login_with_title_and_url_lines() {
    let text = concat!(
        "예시 사이트\n",
        "https://login.example.com/path\n",
        "dev@example.com / test-pass\n",
        "다른 사이트\n",
        "dev2@example.com:test-pass-2\n",
        "https://other.example.com\n",
    );
    let cs = parse(text);
    assert_eq!(kinds(&cs), ["login", "login"]);
    assert_eq!(
        login_fields(login(&cs[0])),
        (
            some("예시 사이트"),
            some("https://login.example.com/path"),
            some("dev@example.com"),
            some("test-pass")
        )
    );
    assert_eq!(login(&cs[0]).lines, lines(1, 3));
    assert_eq!(
        login_fields(login(&cs[1])),
        (
            some("다른 사이트"),
            some("https://other.example.com"),
            some("dev2@example.com"),
            some("test-pass-2")
        )
    );
    assert_eq!(login(&cs[1]).lines, lines(4, 6));
}

#[test]
fn login_from_labeled_lines() {
    let text = concat!(
        "사이트: 예시 쇼핑\n",
        "URL: https://shop.example.com\n",
        "아이디 : dev@example.com\n",
        "비밀번호: test pass:with/marks\n",
        "ID: second@example.com\n",
        "PW: test-pass-2\n",
    );
    let cs = parse(text);
    assert_eq!(kinds(&cs), ["login", "login"]);
    assert_eq!(
        login_fields(login(&cs[0])),
        (
            some("예시 쇼핑"),
            some("https://shop.example.com"),
            some("dev@example.com"),
            some("test pass:with/marks")
        )
    );
    // 이미 찬 칸(아이디)이 다시 나오면 새 후보입니다.
    assert_eq!(
        login_fields(login(&cs[1])),
        (None, None, some("second@example.com"), some("test-pass-2"))
    );
}

#[test]
fn login_needs_username_or_password() {
    // 제목과 URL만 있으면 로그인이 아니고 줄을 버리지 않습니다.
    let cs = parse("예시\nhttps://example.com\n\n비밀번호: only-pass\n");
    assert_eq!(kinds(&cs), ["unrecognized", "login"]);
    assert_eq!(s(&other(&cs[0]).text), "예시\nhttps://example.com");
    assert_eq!(other(&cs[0]).lines, lines(1, 2));
    assert_eq!(
        login_fields(login(&cs[1])),
        (None, None, None, some("only-pass"))
    );
}

// ---- 모호한 경우 ----

#[test]
fn ambiguous_separators_follow_the_documented_rule() {
    let cases = [
        // 먼저 나오는 구분자에서 나눕니다.
        ("dev@example.com:pa/ss", "dev@example.com", "pa/ss"),
        ("dev/pa:ss", "dev", "pa:ss"),
        ("dev/pa/ss", "dev", "pa/ss"),
        // 앞뒤가 공백인 `/`가 먼저입니다.
        ("de/v / pa:ss", "de/v", "pa:ss"),
        ("dev:x / pass", "dev:x", "pass"),
        // `=`가 들어도 왼쪽이 이름 규칙에 맞지 않으면 로그인입니다.
        ("dev:pa=ss", "dev", "pa=ss"),
        // 탭이 다른 구분자보다 먼저입니다.
        ("a/b:c\td e", "a/b:c", "d e"),
    ];
    for (line, user, pass) in cases {
        let cs = parse(line);
        assert_eq!(kinds(&cs), ["login"], "{line}");
        assert_eq!(
            login_fields(login(&cs[0])),
            (None, None, some(user), some(pass)),
            "{line}"
        );
    }
}

#[test]
fn ambiguous_lines_that_are_not_logins() {
    for line in [
        // 구분자 양쪽에 공백이 든 문장.
        "오늘 할 일: 장보기",
        "this / that thing",
        // 탭이 둘 이상.
        "a\tb\tc",
        // 한쪽이 빔.
        ":pass",
        "user/",
        "/usr/bin",
        // 사용자 정보가 든 URL과 다른 스킴.
        "https://dev:secret@example.com/",
        "ftp://example.com",
        // 값이 빈 이름표.
        "비밀번호:",
    ] {
        let cs = parse(line);
        assert_eq!(kinds(&cs), ["unrecognized"], "{line:?}");
        assert_eq!(s(&other(&cs[0]).text), line);
    }
    // 이름표 `URL:`의 값에 사용자 정보가 있어도 URL 후보가 되지 않습니다.
    // 제목 후보로도 가지 않습니다.
    let cs = parse("URL: dev:secret@example.com\ndev:pass\n");
    assert_eq!(kinds(&cs), ["unrecognized", "login"]);
    assert_eq!(
        login_fields(login(&cs[1])),
        (None, None, some("dev"), some("pass"))
    );
}

/// 비밀번호에 `#`·`?`·`/`가 든 사용자 정보 URL도 URL·제목 후보가 되지 않습니다.
#[test]
fn userinfo_is_judged_conservatively() {
    for first in [
        "https://dev:Pa#ss1@example.com",
        "URL: dev:pa?ss@example.com",
        "https://dev:pa/ss@example.com",
    ] {
        let cs = parse(&format!("{first}\ndev / test-pass\n"));
        assert_eq!(kinds(&cs), ["unrecognized", "login"], "{first}");
        assert_eq!(s(&other(&cs[0]).text), first);
        assert_eq!(
            login_fields(login(&cs[1])),
            (None, None, some("dev"), some("test-pass")),
            "{first}"
        );
    }
    // `@` 앞에 `:`가 없으면 경로의 `@`는 URL입니다.
    let cs = parse("https://example.com/@user\ndev:pw\n");
    assert_eq!(opt(&login(&cs[0]).url), some("https://example.com/@user"));
    // 포트 뒤의 `@`는 보수적으로 URL에서 뺍니다.
    assert_eq!(
        kinds(&parse("https://example.com:8443/@user")),
        ["unrecognized"]
    );
}

/// 로그인이 되지 못한 줄은 같은 단락의 앞 줄과 한 후보가 됩니다.
#[test]
fn failed_login_joins_the_preceding_lines() {
    for text in [
        "메모 A\n메모 B\nhttps://x.example.com",
        "메모 A\n제목: X",
        "메모 A\n#\nhttps://x.example.com",
    ] {
        let cs = parse(text);
        assert_eq!(kinds(&cs), ["unrecognized"], "{text}");
        assert_eq!(s(&other(&cs[0]).text), text);
    }
    // 뒤에 로그인이 이어지면 되돌린 줄과 앞 줄이 한 후보, 로그인이 따로입니다.
    let cs = parse("메모 A\n메모 B\nhttps://x.example.com\n제목: Y\ndev:pw");
    assert_eq!(kinds(&cs), ["unrecognized", "login"]);
    assert_eq!(other(&cs[0]).lines, lines(1, 3));
    assert_eq!(opt(&login(&cs[1]).title), some("Y"));
}

/// 주석 처리한 옛 변수는 제목이 되지 않습니다.
#[test]
fn commented_assignment_is_not_a_title() {
    let cs = parse("# API_KEY=old-value\nNEW=1\n");
    assert_eq!(kinds(&cs), ["unrecognized", "env"]);
    assert!(env(&cs[1]).title.is_none());
    let cs = parse("# 운영\nNEW=1\n");
    assert_eq!(opt(&env(&cs[0]).title), some("운영"));
}

/// 문서의 "모호한 경우"에 적은 인식 범위.
#[test]
fn documented_recognition_limits() {
    assert_eq!(
        login_fields(login(&parse("HOST: localhost")[0])),
        (None, None, some("HOST"), some("localhost"))
    );
    let two_lines = "사이트\ndev@example.com\ntest-pass";
    let cs = parse(two_lines);
    assert_eq!(kinds(&cs), ["unrecognized"]);
    assert_eq!(s(&other(&cs[0]).text), two_lines);
    assert_eq!(kinds(&parse("아이디：dev")), ["unrecognized"]);
    let cs = parse("A=1\n\u{FEFF}B=2\n");
    assert_eq!(kinds(&cs), ["env", "unrecognized"]);
    assert_eq!(vars(env(&cs[0])), pairs(&[("A", "1")]));
}

#[test]
fn equals_sign_means_env_and_id_label_wins() {
    let cs = parse("user=pw\n\nid:abc\n");
    assert_eq!(kinds(&cs), ["env", "login"]);
    assert_eq!(vars(env(&cs[0])), pairs(&[("user", "pw")]));
    assert_eq!(login_fields(login(&cs[1])), (None, None, some("abc"), None));
}

// ---- 섞인 텍스트와 알아보지 못한 줄 ----

#[test]
fn mixed_text_keeps_every_line() {
    let text = concat!(
        "메모 첫 줄\n",
        "메모 둘째 줄\n",
        "예시 메일\n",
        "dev@example.com / test-pass\n",
        "그냥 남긴 글\n",
        "\n",
        "# 스테이징\n",
        "STAGE_KEY=test-value\n",
        "# 끝 주석\n",
        "이어진 글\n",
        "\n",
        "   \n",
        "마지막 줄",
    );
    let cs = parse(text);
    assert_eq!(
        kinds(&cs),
        [
            "unrecognized",
            "login",
            "unrecognized",
            "env",
            "unrecognized",
            "unrecognized"
        ]
    );
    assert_eq!(s(&other(&cs[0]).text), "메모 첫 줄\n메모 둘째 줄");
    assert_eq!(other(&cs[0]).lines, lines(1, 2));
    assert_eq!(opt(&login(&cs[1]).title), some("예시 메일"));
    assert_eq!(login(&cs[1]).lines, lines(3, 4));
    assert_eq!(s(&other(&cs[2]).text), "그냥 남긴 글");
    let e = env(&cs[3]);
    assert_eq!(opt(&e.title), some("스테이징"));
    assert_eq!(e.lines, lines(7, 8));
    assert!(e.comments.is_empty());
    // 묶음 끝의 주석은 뒤의 줄과 함께 알아보지 못한 줄이 됩니다.
    assert_eq!(s(&other(&cs[4]).text), "# 끝 주석\n이어진 글");
    assert_eq!(other(&cs[4]).lines, lines(9, 10));
    assert_eq!(s(&other(&cs[5]).text), "마지막 줄");
    assert_eq!(other(&cs[5]).lines, lines(13, 13));
}

#[test]
fn unrecognized_text_is_kept_as_is() {
    let text = "  앞 공백과 뒤 공백  \r\n\t들여쓴 줄\n#\n";
    let cs = parse(text);
    assert_eq!(kinds(&cs), ["unrecognized"]);
    assert_eq!(
        s(&other(&cs[0]).text),
        "  앞 공백과 뒤 공백  \n\t들여쓴 줄\n#"
    );
    // `#`만 있는 줄은 제목이 되지 않고 남습니다.
    let cs = parse("#\nA=1\n");
    assert_eq!(kinds(&cs), ["unrecognized", "env"]);
    assert!(env(&cs[1]).title.is_none());
}

#[test]
fn empty_and_blank_inputs() {
    assert!(parse("").is_empty());
    assert!(parse("\n\r\n  \t\n").is_empty());
    assert!(parse("\u{FEFF}").is_empty());
}

// ---- 입력 검사와 상한 ----

#[test]
fn bom_is_stripped_and_line_numbers_kept() {
    let cs = parse("\u{FEFF}A=1\nB=2");
    assert_eq!(vars(env(&cs[0])), pairs(&[("A", "1"), ("B", "2")]));
    assert_eq!(cs[0].lines(), lines(1, 2));
}

#[test]
fn rejects_bad_text() {
    let cases: [(&[u8], CoreError); 8] = [
        (b"A=1\n\xFF\xFE", CoreError::Malformed("import.utf8")),
        (
            b"\xFF\xFEA\x00=\x001\x00",
            CoreError::Malformed("import.utf8"),
        ),
        (b"A\x00=1", CoreError::Malformed("import.nul")),
        (b"A=1\x1B[31m", CoreError::Malformed("import.control")),
        (b"A=1\x7F", CoreError::Malformed("import.control")),
        (
            "A=1\u{85}".as_bytes(),
            CoreError::Malformed("import.control"),
        ),
        (b"A=1\rB=2", CoreError::Malformed("import.control")),
        (b"A=1\x0C", CoreError::Malformed("import.control")),
    ];
    for (bytes, err) in cases {
        assert_eq!(parse_bytes(bytes).err(), Some(err), "{bytes:?}");
    }
    // `\r`은 `\n` 앞과 맨 끝에서만 받습니다.
    assert_eq!(parse("A=1\r\nB=2\r").len(), 1);
}

#[test]
fn text_limit_plus_one() {
    // 1,000바이트 줄로 채워 줄 상한에 걸리지 않게 합니다.
    let line = format!("{}\n", "a".repeat(999));
    let at = format!(
        "{}{}",
        line.repeat(MAX_IMPORT_TEXT / 1000),
        "a".repeat(MAX_IMPORT_TEXT % 1000)
    );
    assert_eq!(at.len(), MAX_IMPORT_TEXT);
    assert!(parse_bytes(at.as_bytes()).is_ok());
    let over = format!("{at}a");
    assert_eq!(
        parse_bytes(over.as_bytes()).err(),
        Some(CoreError::LimitExceeded(Limit::ImportText))
    );
}

#[test]
fn line_limit_plus_one() {
    let at = format!("{}\r\n", "a".repeat(MAX_IMPORT_LINE));
    let cs = parse(&at);
    assert_eq!(s(&other(&cs[0]).text).len(), MAX_IMPORT_LINE);
    let over = format!("x\n{}", "a".repeat(MAX_IMPORT_LINE + 1));
    assert_eq!(
        parse_bytes(over.as_bytes()).err(),
        Some(CoreError::LimitExceeded(Limit::ImportLine))
    );
}

#[test]
fn candidate_limit_plus_one() {
    let at = "a\n\n".repeat(MAX_IMPORT_CANDIDATES);
    assert_eq!(parse(&at).len(), MAX_IMPORT_CANDIDATES);
    let over = format!("{at}a");
    assert_eq!(
        parse_bytes(over.as_bytes()).err(),
        Some(CoreError::LimitExceeded(Limit::ImportCandidates))
    );
}

#[test]
fn errors_do_not_contain_input() {
    let marker = "MARKER-test-secret-7";
    let inputs: Vec<Vec<u8>> = vec![
        format!("{marker}\0").into_bytes(),
        format!("{marker}\x1B").into_bytes(),
        [marker.as_bytes(), b"\xFF"].concat(),
        format!("{marker}{}", "a".repeat(MAX_IMPORT_LINE)).into_bytes(),
        marker
            .repeat(MAX_IMPORT_TEXT / marker.len() + 1)
            .into_bytes(),
    ];
    for bytes in inputs {
        let e = parse_bytes(&bytes).err().unwrap();
        for shown in [format!("{e}"), format!("{e:?}")] {
            assert!(!shown.contains("MARKER"), "{shown}");
            assert!(!shown.contains("secret"), "{shown}");
        }
    }
}

// ---- proptest ----

/// 후보마다 줄 범위가 순서대로이고 겹치지 않으며, 빈 줄이 아닌 줄을 모두 덮고, 칸이 상한 안인지 봅니다.
fn check_invariants(text: &str, cs: &[ImportCandidate]) {
    let body = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let src_lines: Vec<&str> = body.split('\n').collect();
    let mut covered = vec![false; src_lines.len()];
    let mut prev_last = 0;
    for c in cs {
        let l = c.lines();
        assert!(l.first >= 1 && l.first <= l.last && l.last <= src_lines.len());
        assert!(l.first > prev_last, "겹치거나 순서가 다름");
        prev_last = l.last;
        for i in l.first..=l.last {
            covered[i - 1] = true;
        }
        let public = |v: &Option<SecretString>| {
            assert!(v.as_ref().is_none_or(|v| v.len() <= MAX_PUBLIC_VALUE));
        };
        let secret = |v: &SecretString| assert!(v.len() < MAX_SECRET_FIELD_PLAINTEXT);
        // 약한 내용 불변식: 파서가 떼지 않는 글자(이름표·`export`·구분자·따옴표·이스케이프 글자에 없음)는
        // 줄 범위와 후보 칸에 같은 수만큼 있습니다. 줄 끝 주석 같은 글이 말없이 사라지면 걸립니다.
        let source: String = src_lines[l.first - 1..l.last].join("\n");
        assert_eq!(kept(&source), kept(&fields_text(c)), "{source:?}");
        match c {
            ImportCandidate::Env(e) => {
                public(&e.title);
                assert!(!e.vars.is_empty() && e.vars.len() <= MAX_IMPORT_ENV_VARS);
                let mut prev = l.first - 1;
                for v in &e.vars {
                    assert_eq!(v.name.expose(passvault_core::validate_env_name), Ok(()));
                    secret(&v.value);
                    // 변수의 줄은 묶음 안에서 순서대로이고 겹치지 않습니다.
                    assert!(v.lines.first > prev && v.lines.first <= v.lines.last);
                    assert!(v.lines.last <= l.last);
                    prev = v.lines.last;
                }
            }
            ImportCandidate::Login(lg) => {
                public(&lg.title);
                public(&lg.url);
                public(&lg.username);
                assert!(lg.username.is_some() || lg.password.is_some());
            }
            ImportCandidate::Unrecognized(u) => secret(&u.text),
            _ => panic!("새 후보 종류"),
        }
    }
    for (i, line) in src_lines.iter().enumerate() {
        if !line.trim().is_empty() {
            assert!(covered[i], "{}번 줄이 어느 후보에도 없음", i + 1);
        }
    }
}

/// 파서가 떼지 않는 글자만 셉니다.
fn kept(s: &str) -> Vec<char> {
    let mut v: Vec<char> = s
        .chars()
        .filter(|c| matches!(c, '가' | '@' | '$' | 'Y' | '_' | '1' | '.'))
        .collect();
    v.sort_unstable();
    v
}

/// 후보의 모든 칸을 잇습니다.
fn fields_text(c: &ImportCandidate) -> String {
    let mut out = String::new();
    let mut add = |v: &SecretString| v.expose(|t| out.push_str(t));
    match c {
        ImportCandidate::Env(e) => {
            e.title.iter().for_each(&mut add);
            e.comments.iter().for_each(&mut add);
            for v in &e.vars {
                add(&v.name);
                add(&v.value);
                v.comment.iter().for_each(&mut add);
            }
        }
        ImportCandidate::Login(lg) => {
            for f in [&lg.title, &lg.url, &lg.username, &lg.password] {
                f.iter().for_each(&mut add);
            }
        }
        ImportCandidate::Unrecognized(u) => add(&u.text),
        _ => panic!("새 후보 종류"),
    }
    out
}

proptest! {
    /// 제어 문자 없는 유니코드 글이라 파서 본체까지 닿습니다.
    #[test]
    fn arbitrary_text_never_panics(text in "[\\PC\n\t]{0,400}") {
        let cs = parse_bytes(text.as_bytes()).unwrap();
        check_invariants(&text, &cs);
    }

    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        if let Ok(cs) = parse_bytes(&bytes) {
            check_invariants(std::str::from_utf8(&bytes).unwrap(), &cs);
        }
    }

    #[test]
    fn notepad_like_text_keeps_every_line(
        parts in proptest::collection::vec(
            prop_oneof![
                Just("\n"), Just("\r\n"), Just("\t"), Just(" "), Just("="), Just(":"),
                Just("/"), Just(" / "), Just("#"), Just("\""), Just("'"), Just("\\"),
                Just("export "), Just("KEY"), Just("_a1"), Just("https://"), Just("@"),
                Just("아이디"), Just("비밀번호"), Just("URL"), Just("제목"), Just("dev@example.com"),
                Just("가"), Just("\u{FEFF}"), Just("$"), Just("Y="), Just(" #"), Just(".1"),
            ],
            0..80,
        )
    ) {
        let text: String = parts.concat();
        let cs = parse_bytes(text.as_bytes()).unwrap();
        check_invariants(&text, &cs);
    }
}
