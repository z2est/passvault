//! 확장 주소 매칭.
//!
//! 확장 팝업이 보낸 탭 출처와 로그인 항목에 저장된 주소가 같은 사이트인지 정합니다. 위장 사이트(`paypa1.com`)에서
//! 진짜 비밀번호를 복사하는 일을 막는 판단이라, 판단은 앱만 하고 확장은 결과를 그립니다.
//! 볼트·창 상태가 없는 순수 함수입니다.
//!
//! - **정규화**([`Site::from_tab_origin`], [`Site::from_saved`]): 6.2. WHATWG URL(`url` 크레이트)로 해석하고 호스트를
//!   UTS 46 비전이 처리로 ASCII 소문자로 바꿉니다. 저장된 주소에 스킴이 없으면 `https`를 붙이고, 그 호스트가
//!   루프백이면 `http`를 붙입니다.
//! - **판정**([`judge`]): 6.3. IP·로컬·점 없는 이름·등록 도메인이 없는 호스트는 스킴·호스트·포트 정확 일치, 그 밖은
//!   등록 도메인(eTLD+1) 일치입니다. http 탭에서 https 항목은 `scheme`으로 맞지 않습니다.
//! - **표시**([`Site::label`], [`Site::warning_address`]): 6.4. 국제화 도메인은 punycode로 보입니다.
//! - **공용 접미사 목록**: 6.7. `psl` 크레이트가 목록을 코드로 넣습니다(ICANN과 PRIVATE 둘 다). 실행 중에 내려받거나
//!   파일을 읽지 않습니다.
//!
//! # Security
//!
//! - 탭 출처는 Chrome이 준 값이지만 믿지 않고 다시 해석합니다. 확장이 그린 `match` 값은 보지 않고 복사 때 다시
//!   판정합니다.
//! - 해석하지 못한 주소는 어느 쪽이든 맞지 않는 쪽으로 떨어집니다(탭은 `site`, 저장된 주소는 `no_address`).
//! - 빈 이름표(`a..example.com`, `.example.com`)는 해석하지 못함입니다. `psl`은 빈 이름표 앞에서 등록 도메인을 `.com`
//!   처럼 돌려주므로, 그대로 두면 `x..com`과 `y..com`이 같은 사이트가 됩니다.
//! - 제어 문자가 든 주소도 해석하지 못함입니다. WHATWG URL은 탭과 줄바꿈을 지우고 해석하므로, 스킴 판별이
//!   본 문자열과 파서가 본 문자열이 달라지지 않게 합니다.
//! - 비교는 바이트 비교입니다. 공개 칸끼리의 비교라 상수 시간이 필요 없습니다.

use url::{Host, Url};

/// 주소의 바이트 상한. 앞뒤 공백을 뗀 뒤에 봅니다.
const MAX_ADDRESS_LEN: usize = 2048;

/// `scheme:`으로 시작하면 `//` 없이도 스킴이 있다고 보는 스킴입니다(대소문자 무시). `http`·`https`는 슬래시
/// 없는 `https:example.com`(WHATWG에서 유효)을 위해 넣습니다. 나머지는 4번에서 맞출 수 없는 주소가
/// 됩니다.
const SCHEMES_WITHOUT_SLASHES: [&str; 17] = [
    "about",
    "blob",
    "chrome",
    "chrome-extension",
    "data",
    "file",
    "ftp",
    "http",
    "https",
    "javascript",
    "mailto",
    "sms",
    "ssh",
    "tel",
    "view-source",
    "ws",
    "wss",
];

/// 정규화한 주소의 스킴입니다. http·https 밖은 [`AddrError::Unmatchable`]입니다.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

/// 주소를 정규화하지 못한 까닭입니다. 판정에서는 둘 다 "없음"과 같게 다룹니다.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AddrError {
    /// 해석하지 못함(빈 이름표, 제어 문자)
    #[error("주소를 해석하지 못했습니다")]
    Invalid,
    /// 스킴이 http·https가 아님
    #[error("http·https 주소가 아닙니다")]
    Unmatchable,
    /// 탭 출처에 경로·쿼리·조각·사용자 정보가 있음
    #[error("출처가 아닙니다")]
    NotOrigin,
}

/// 6.2를 거친 주소입니다. 호스트는 ASCII 소문자이고 끝의 점이 없습니다.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Site {
    scheme: Scheme,
    host: String,
    /// 기본이 아닌 포트(`Url::port`)입니다. 기본 포트(http 80, https 443)는 `None`이라, 스킴과 함께 비교하면
    /// `port_or_known_default()` 비교와 같습니다.
    port: Option<u16>,
    /// 호스트 안에서 등록 도메인(eTLD+1)이 시작하는 바이트 위치입니다. IP·로컬·점 없는 이름과 호스트 자체가
    /// 공용 접미사인 경우는 `None`이고, 이 주소는 정확 일치 대상입니다. 호스트에서 정해지는 값입니다.
    registrable_start: Option<usize>,
}

/// 팝업 맨 위 주소를 그리는 두 조각입니다. `muted`는 흐리게, `bold`는 굵게 그리고 이어 붙이면 호스트(와
/// 포트)입니다.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Label {
    pub muted: String,
    pub bold: String,
}

/// 판정 결과입니다.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Match,
    Mismatch(Reason),
}

/// 맞지 않는 까닭입니다.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// 다른 사이트, 또는 탭 출처가 없거나 맞출 수 없음
    Site,
    /// 같은 등록 도메인인데 탭이 http, 저장된 주소가 https
    Scheme,
    /// 저장된 주소가 없거나 해석하지 못했거나 맞출 수 없음
    NoAddress,
}

impl Site {
    /// 팝업이 보낸 탭 출처를 정규화합니다. 스킴을 붙이지 않고(스킴 붙이기는 저장된 주소만), 경로가 `/`이고 쿼리·조각·
    /// 사용자 정보가 없는 출처만 받습니다. `null`은 [`AddrError::Invalid`]입니다.
    pub fn from_tab_origin(origin: &str) -> Result<Self, AddrError> {
        let url = parse(trimmed(origin)?)?;
        let site = Self::from_url(&url)?;
        let is_origin = url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none()
            && url.username().is_empty()
            && url.password().is_none();
        is_origin.then_some(site).ok_or(AddrError::NotOrigin)
    }

    /// 로그인 항목의 URL 칸을 정규화합니다. 경로·쿼리는 버립니다. 스킴이 없으면 `https://`를 붙이고, 해석한
    /// 호스트가 루프백이면 `http://`를 붙여 다시 해석합니다.
    pub fn from_saved(address: &str) -> Result<Self, AddrError> {
        let address = trimmed(address)?;
        if has_scheme(address) {
            return Self::from_url(&parse(address)?);
        }
        let url = parse(&format!("https://{address}"))?;
        // 스킴만 바꾸지 않고 다시 해석합니다. https로 해석한 `localhost:443`은 기본 포트라 포트가 지워져, 스킴만
        // 바꾸면 80이 됩니다.
        let url = if is_loopback(&url) {
            parse(&format!("http://{address}"))?
        } else {
            url
        };
        Self::from_url(&url)
    }

    /// 6.2 4~7번입니다.
    fn from_url(url: &Url) -> Result<Self, AddrError> {
        let scheme = match url.scheme() {
            "http" => Scheme::Http,
            "https" => Scheme::Https,
            _ => return Err(AddrError::Unmatchable),
        };
        let (host, registrable_start) = match url.host() {
            // IPv6는 `[::1]`처럼 대괄호를 씌워 씁니다.
            Some(ip @ (Host::Ipv4(_) | Host::Ipv6(_))) => (ip.to_string(), None),
            Some(Host::Domain(name)) => {
                let name = name.strip_suffix('.').unwrap_or(name);
                if name.split('.').any(str::is_empty) {
                    return Err(AddrError::Invalid);
                }
                (name.to_owned(), registrable_start(name))
            }
            None => return Err(AddrError::Invalid),
        };
        // 포트 0은 연결할 수 없는 값입니다. 확장 응답의 규칙도 받지 않으므로 여기서 해석하지 못함으로 둡니다.
        if url.port() == Some(0) {
            return Err(AddrError::Invalid);
        }
        Ok(Site {
            scheme,
            host,
            port: url.port(),
            registrable_start,
        })
    }

    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// ASCII 소문자 호스트입니다. IPv6는 `[::1]`처럼 대괄호를 씌웁니다.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// 등록 도메인(eTLD+1)입니다. IP·로컬·점 없는 이름과 호스트 자체가 공용 접미사인 경우는 `None`입니다.
    pub fn registrable(&self) -> Option<&str> {
        self.host.get(self.registrable_start?..)
    }

    /// 기본(80, 443)이 아닌 포트입니다.
    pub fn port(&self) -> Option<u16> {
        self.port
    }

    /// 호스트에 기본이 아닌 포트를 붙인 것입니다(`localhost:3000`).
    fn host_and_port(&self) -> String {
        match self.port {
            Some(port) => format!("{}:{port}", self.host),
            None => self.host.clone(),
        }
    }

    /// 팝업 맨 위 주소입니다. 등록 도메인이 있으면 그 앞부분을 흐리게, 등록 도메인을 굵게 그립니다(도메인은
    /// 포트를 보지 않으므로 붙이지 않음). 없으면 호스트와 포트 전체가 굵게입니다.
    pub fn label(&self) -> Label {
        match self.registrable_start {
            Some(start) => {
                let (muted, bold) = self.host.split_at(start);
                Label {
                    muted: muted.to_owned(),
                    bold: bold.to_owned(),
                }
            }
            None => Label {
                muted: String::new(),
                bold: self.host_and_port(),
            },
        }
    }

    /// 경고 문장에 쓰는 주소입니다. 등록 도메인, 없으면 호스트와 포트입니다. `with_scheme`이면 앞에 `https://`·
    /// `http://`를 붙입니다(`reason: 'scheme'`에서 두 주소를 구별하려고).
    pub fn warning_address(&self, with_scheme: bool) -> String {
        let address = self
            .registrable()
            .map_or_else(|| self.host_and_port(), str::to_owned);
        match (with_scheme, self.scheme) {
            (false, _) => address,
            (true, Scheme::Http) => format!("http://{address}"),
            (true, Scheme::Https) => format!("https://{address}"),
        }
    }
}

/// 6.3 판정입니다. 정규화하지 못한 주소는 `None`으로 넘깁니다(`Site::from_tab_origin(..).ok()`).
pub fn judge(tab: Option<&Site>, saved: Option<&Site>) -> Verdict {
    let Some(tab) = tab else {
        return Verdict::Mismatch(Reason::Site);
    };
    let Some(saved) = saved else {
        return Verdict::Mismatch(Reason::NoAddress);
    };
    match (tab.registrable(), saved.registrable()) {
        (Some(tab_domain), Some(saved_domain)) if tab_domain != saved_domain => {
            Verdict::Mismatch(Reason::Site)
        }
        (Some(_), Some(_)) if tab.scheme == Scheme::Http && saved.scheme == Scheme::Https => {
            Verdict::Mismatch(Reason::Scheme)
        }
        (Some(_), Some(_)) => Verdict::Match,
        // IP·로컬·점 없음·등록 도메인 없음이 한쪽이라도 있으면 스킴·호스트·포트 정확 일치입니다.
        // `registrable_start`는 호스트에서 정해지므로 `==`가 셋을 비교하는 것과 같습니다.
        _ if tab == saved => Verdict::Match,
        _ => Verdict::Mismatch(Reason::Site),
    }
}

/// 앞뒤 공백을 떼고 길이와 제어 문자를 봅니다.
fn trimmed(address: &str) -> Result<&str, AddrError> {
    let address = address.trim();
    if address.len() > MAX_ADDRESS_LEN || address.chars().any(char::is_control) {
        return Err(AddrError::Invalid);
    }
    Ok(address)
}

fn parse(address: &str) -> Result<Url, AddrError> {
    Url::parse(address).map_err(|_| AddrError::Invalid)
}

/// 저장된 주소에 스킴이 있는지 봅니다. 맨 앞이 `^[A-Za-z][A-Za-z0-9+.-]*:`이고, 그 뒤가 `//`이거나 그
/// 스킴이 [`SCHEMES_WITHOUT_SLASHES`]에 있으면 스킴이 있습니다. 위치를 보므로 경로·쿼리 속 `://`
/// (`example.com/?r=https://x`)는 세지 않고, `localhost:3000`은 `//`가 따르지 않아 스킴 없는 "호스트:포트"입니다.
fn has_scheme(address: &str) -> bool {
    let Some((head, rest)) = address.split_once(':') else {
        return false;
    };
    let mut bytes = head.bytes();
    let scheme_like = bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    scheme_like
        && (rest.starts_with("//")
            || SCHEMES_WITHOUT_SLASHES
                .iter()
                .any(|scheme| head.eq_ignore_ascii_case(scheme)))
}

/// "로컬": `localhost`이거나 `.localhost`로 끝나는 이름입니다.
fn is_local_name(name: &str) -> bool {
    name == "localhost" || name.ends_with(".localhost")
}

/// 루프백(`localhost`, `.localhost`로 끝나는 이름, `127.0.0.0/8`, `[::1]`)인지 봅니다.
fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Domain(name)) => is_local_name(name.strip_suffix('.').unwrap_or(name)),
        None => false,
    }
}

/// 이름 호스트의 등록 도메인 시작 위치입니다. `name`은 끝의 점을 뗀 ASCII 소문자이고 빈 이름표가 없습니다.
/// 로컬과 점 없는 이름(`intranet`, `router`)은 등록 도메인이 없습니다.
fn registrable_start(name: &str) -> Option<usize> {
    if is_local_name(name) || !name.contains('.') {
        return None;
    }
    // psl은 목록에 없는 최상위 도메인에 기본 규칙 `*`를 씁니다. 등록 도메인은 `name`의 끝 부분입니다.
    psl::domain_str(name).map(|domain| name.len() - domain.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MATCH: Verdict = Verdict::Match;
    const SITE: Verdict = Verdict::Mismatch(Reason::Site);
    const SCHEME: Verdict = Verdict::Mismatch(Reason::Scheme);
    const NO_ADDRESS: Verdict = Verdict::Mismatch(Reason::NoAddress);

    fn verdict(tab: &str, saved: &str) -> Verdict {
        judge(
            Site::from_tab_origin(tab).ok().as_ref(),
            Site::from_saved(saved).ok().as_ref(),
        )
    }

    fn assert_cases(cases: &[(&str, &str, Verdict)]) {
        for &(tab, saved, expected) in cases {
            assert_eq!(verdict(tab, saved), expected, "탭 {tab:?}, 저장 {saved:?}");
        }
    }

    fn saved(address: &str) -> Site {
        Site::from_saved(address).unwrap()
    }

    /// 저장한 주소와 탭 주소의 맞춤 표입니다. `null` 행은 [`missing_tab_never_matches`]입니다.
    #[test]
    fn table_6_8() {
        assert_cases(&[
            ("https://github.com", "https://github.com/login", MATCH),
            ("https://login.example.com", "example.com", MATCH),
            ("https://examp1e.com", "https://example.com", SITE),
            ("https://example.co.kr", "https://other.co.kr", SITE),
            ("https://alice.github.io", "https://bob.github.io", SITE),
            ("https://github.io", "https://github.io", MATCH),
            ("http://example.com", "https://example.com", SCHEME),
            ("https://example.com", "http://example.com", MATCH),
            ("http://example.com", "example.com", SCHEME),
            ("https://xn--exmple-cua.com", "https://example.com", SITE),
            (
                "https://xn--bcher-kva.example",
                "https://bücher.example",
                MATCH,
            ),
            ("https://EXAMPLE.com.", "https://example.com", MATCH),
            ("http://192.168.0.1", "http://192.168.0.1/admin", MATCH),
            ("http://192.168.0.1:8080", "http://192.168.0.1", SITE),
            ("https://192.168.0.1", "http://192.168.0.1", SITE),
            ("http://localhost:3000", "http://localhost:3000", MATCH),
            ("http://localhost:3000", "http://localhost:5173", SITE),
            ("http://app.localhost", "http://localhost", SITE),
            ("http://router", "http://router", MATCH),
            ("http://[::1]:8080", "http://[::1]:8080", MATCH),
            ("http://localhost:3000", "localhost:3000", MATCH),
            ("https://localhost:3000", "localhost:3000", SITE),
            ("https://example.com", "example.com:8443", MATCH),
            ("http://192.168.0.1:8080", "192.168.0.1:8080", SITE),
            ("https://intranet:8080", "intranet:8080", MATCH),
            ("https://example.com", "mailto:dev@example.com", NO_ADDRESS),
            ("https://example.com", "ftp://example.com", NO_ADDRESS),
            ("https://example.com", "", NO_ADDRESS),
            ("https://foo.internal", "https://bar.foo.internal", MATCH),
            ("https://example.com:8443", "https://example.com", MATCH),
            // 스킴은 맨 앞에서만 봅니다.
            (
                "http://localhost:3000",
                "localhost:3000/login?next=http://localhost:3000/",
                MATCH,
            ),
            ("https://example.com", "example.com/?r=https://x", MATCH),
            ("https://example.com", "https:example.com", MATCH),
            ("http://example.com", "http:example.com", MATCH),
            // 빈 이름표는 해석하지 못함
            ("https://x..com", "https://y..com", SITE),
        ]);
    }

    /// "`null`(`chrome://newtab`) | 아무 항목 | 이 사이트의 항목 없음"(탭을 먼저 봄).
    #[test]
    fn missing_tab_never_matches() {
        assert_eq!(Site::from_tab_origin("null"), Err(AddrError::Invalid));
        assert_eq!(
            Site::from_tab_origin("chrome://newtab"),
            Err(AddrError::Unmatchable)
        );
        for address in [
            "https://example.com",
            "example.com",
            "http://localhost",
            "",
            "mailto:dev@example.com",
        ] {
            assert_eq!(verdict("null", address), SITE, "{address:?}");
            assert_eq!(
                judge(None, Site::from_saved(address).ok().as_ref()),
                SITE,
                "{address:?}"
            );
        }
    }

    #[test]
    fn non_http_schemes_are_unmatchable() {
        for address in [
            "data:text/html,hi",
            "blob:https://example.com/uuid",
            "file:///etc/passwd",
            "about:blank",
            "javascript:alert(1)",
            "JavaScript:alert(1)",
            "chrome-extension://abcdefghijklmnop/popup.html",
            "chrome://settings",
            "view-source:https://example.com",
            "ftp://example.com",
            "ws://example.com",
            "wss://example.com",
            "ssh:dev@example.com",
            "tel:+1000",
            "sms:+1000",
            "mailto:dev@example.com",
            "custom://example.com",
        ] {
            assert_eq!(
                Site::from_saved(address),
                Err(AddrError::Unmatchable),
                "{address:?}"
            );
        }
        for origin in [
            "file://",
            "chrome-extension://abcdefghijklmnop",
            "ftp://example.com",
            "data:,",
        ] {
            assert_eq!(
                Site::from_tab_origin(origin),
                Err(AddrError::Unmatchable),
                "{origin:?}"
            );
        }
    }

    /// 스킴이 있는지는 맨 앞의 `scheme://` 또는 알려진 스킴과 `:`로만 봅니다.
    #[test]
    fn scheme_detection_looks_at_the_start_only() {
        assert!(has_scheme("https://example.com"));
        assert!(has_scheme("HTTPS://example.com"));
        assert!(has_scheme("https:example.com"));
        assert!(has_scheme("mailto:dev@example.com"));
        assert!(has_scheme("custom+x.y-z://host"));
        assert!(!has_scheme("example.com"));
        assert!(!has_scheme("localhost:3000"));
        assert!(!has_scheme("example.com:8443/path"));
        assert!(!has_scheme("intranet:8080"));
        assert!(!has_scheme("192.168.0.1:8080"));
        assert!(!has_scheme(
            "localhost:3000/login?next=http://localhost:3000/"
        ));
        assert!(!has_scheme("example.com/?r=https://x"));
        assert!(!has_scheme("example.com/#https://x"));
        assert!(!has_scheme("1http://example.com"));
        assert!(!has_scheme("://example.com"));
        assert!(!has_scheme("dev@example.com"));

        // 경로·쿼리 속 `://`가 있어도 호스트는 앞부분입니다.
        let site = saved("example.com/?r=https://evil.test");
        assert_eq!((site.scheme(), site.host()), (Scheme::Https, "example.com"));
        let site = saved("localhost:3000/login?next=http://evil.test/");
        assert_eq!(
            (site.scheme(), site.host(), site.port),
            (Scheme::Http, "localhost", Some(3000))
        );
        // 사용자 정보가 든 스킴 없는 주소도 호스트는 `@` 뒤입니다.
        assert_eq!(saved("dev:pw@example.com").host(), "example.com");
    }

    /// 스킴 없는 주소는 https, 그 호스트가 루프백이면 http입니다.
    #[test]
    fn default_scheme_for_saved_addresses() {
        for (address, scheme, port) in [
            ("localhost", Scheme::Http, 80),
            ("localhost:3000", Scheme::Http, 3000),
            ("LOCALHOST:3000", Scheme::Http, 3000),
            ("localhost.:3000", Scheme::Http, 3000),
            ("app.localhost:5173", Scheme::Http, 5173),
            ("127.0.0.1:8080", Scheme::Http, 8080),
            ("127.5.6.7", Scheme::Http, 80),
            ("[::1]:8080", Scheme::Http, 8080),
            // https로 해석하면 지워지는 기본 포트도 http로 다시 해석해 남깁니다.
            ("localhost:443", Scheme::Http, 443),
            ("localhost:80", Scheme::Http, 80),
            ("192.168.0.1:8080", Scheme::Https, 8080),
            ("10.0.0.1", Scheme::Https, 443),
            ("[fe80::1]", Scheme::Https, 443),
            ("intranet:8080", Scheme::Https, 8080),
            ("router", Scheme::Https, 443),
            ("example.com", Scheme::Https, 443),
            ("example.com:8443", Scheme::Https, 8443),
            ("notlocalhost", Scheme::Https, 443),
            ("localhost.example.com", Scheme::Https, 443),
        ] {
            let site = saved(address);
            let effective_port = site.port.unwrap_or(match site.scheme() {
                Scheme::Http => 80,
                Scheme::Https => 443,
            });
            assert_eq!(
                (site.scheme(), effective_port),
                (scheme, port),
                "{address:?}"
            );
        }
        // 스킴을 적어 저장하면 루프백도 적은 대로입니다.
        assert_eq!(saved("https://localhost:3000").scheme(), Scheme::Https);
        assert_eq!(
            verdict("https://localhost:3000", "https://localhost:3000"),
            MATCH
        );
        assert_eq!(verdict("http://127.0.0.1:8080", "127.0.0.1:8080"), MATCH);
        assert_eq!(verdict("http://[::1]:8080", "[::1]:8080"), MATCH);
    }

    /// PRIVATE 영역과 기본 규칙.
    #[test]
    fn public_suffix_list_includes_private_section() {
        assert_eq!(
            saved("https://foo.github.io").registrable(),
            Some("foo.github.io")
        );
        assert_eq!(
            saved("https://a.b.blogspot.com").registrable(),
            Some("b.blogspot.com")
        );
        assert_eq!(saved("https://github.io").registrable(), None);
        assert_eq!(
            psl::suffix(b"github.io").and_then(|s| s.typ()),
            Some(psl::Type::Private)
        );
        assert_eq!(
            psl::suffix(b"co.kr").and_then(|s| s.typ()),
            Some(psl::Type::Icann)
        );
        assert_eq!(saved("https://co.kr").registrable(), None);
        assert_eq!(
            saved("https://www.example.co.kr").registrable(),
            Some("example.co.kr")
        );
        // 목록에 없는 최상위 도메인은 마지막 이름표가 접미사입니다.
        assert_eq!(
            saved("https://foo.internal").registrable(),
            Some("foo.internal")
        );
        assert_eq!(
            saved("https://a.b.foo.internal").registrable(),
            Some("foo.internal")
        );
        assert_eq!(psl::suffix(b"internal").and_then(|s| s.typ()), None);

        assert_cases(&[
            ("https://foo.github.io", "https://foo.github.io/repo", MATCH),
            (
                "https://evil.blogspot.com",
                "https://good.blogspot.com",
                SITE,
            ),
            ("https://github.io", "https://alice.github.io", SITE),
            ("https://alice.github.io", "https://github.io", SITE),
            ("https://www.example.co.kr", "example.co.kr", MATCH),
        ]);
    }

    /// UTS 46 비전이 처리로 ASCII로 바꾼 뒤 비교합니다.
    #[test]
    fn idn_homographs_do_not_match() {
        // 키릴 а(U+0430)
        let cyrillic = saved("https://exаmple.com");
        assert!(cyrillic.host().starts_with("xn--"), "{}", cyrillic.host());
        assert_eq!(verdict("https://example.com", "https://exаmple.com"), SITE);
        assert_eq!(
            verdict(
                &format!("https://{}", cyrillic.host()),
                "https://example.com"
            ),
            SITE
        );
        assert_eq!(
            verdict(&format!("https://{}", cyrillic.host()), "exаmple.com"),
            MATCH
        );
        // 전각 문자와 대문자는 UTS 46 대응으로 같은 ASCII가 됩니다.
        assert_eq!(verdict("https://example.com", "ＥＸＡＭＰＬＥ.com"), MATCH);
        // 비전이 처리: ß는 ss로 바뀌지 않습니다.
        assert_eq!(saved("https://faß.de").host(), "xn--fa-hia.de");
        assert_eq!(verdict("https://fass.de", "https://faß.de"), SITE);
        // 표시는 punycode입니다.
        assert_eq!(
            saved("https://bücher.example").label().bold,
            "xn--bcher-kva.example"
        );
    }

    #[test]
    fn invalid_addresses() {
        for address in [
            "",
            "   ",
            "https://",
            "https://example.com..",
            "example.com..",
            "a..example.com",
            ".example.com",
            "https://.",
            "http://exa mple.com",
            "exa\tmple.com",
            "example.com\n/path",
            "https://example.com:99999",
            "intranet:port",
        ] {
            assert_eq!(
                Site::from_saved(address),
                Err(AddrError::Invalid),
                "{address:?}"
            );
        }
        assert_eq!(
            Site::from_tab_origin("https://a..com"),
            Err(AddrError::Invalid)
        );
        // 2,048바이트까지는 받고 넘으면 실패합니다(앞뒤 공백은 빼고 셈).
        let host = format!("{}.com", "a".repeat(59));
        let longest = format!(
            "  {host}/{}  ",
            "p".repeat(MAX_ADDRESS_LEN - host.len() - 1)
        );
        assert!(Site::from_saved(&longest).is_ok());
        let too_long = format!("{host}/{}", "p".repeat(MAX_ADDRESS_LEN - host.len()));
        assert_eq!(Site::from_saved(&too_long), Err(AddrError::Invalid));
    }

    /// 탭 `origin`: 경로 `/`, 쿼리·조각·사용자 정보 없음.
    #[test]
    fn tab_origin_shape() {
        for origin in [
            "https://example.com",
            "https://example.com/",
            "http://localhost:3000",
            "http://[::1]:8080",
        ] {
            assert!(Site::from_tab_origin(origin).is_ok(), "{origin:?}");
        }
        for origin in [
            "https://example.com/login",
            "https://example.com/?a=b",
            "https://example.com/#x",
            "https://dev@example.com",
            "https://dev:pw@example.com",
        ] {
            assert_eq!(
                Site::from_tab_origin(origin),
                Err(AddrError::NotOrigin),
                "{origin:?}"
            );
        }
        // 탭 출처에는 스킴을 붙이지 않습니다.
        assert_eq!(
            Site::from_tab_origin("example.com"),
            Err(AddrError::Invalid)
        );
        assert_eq!(
            Site::from_tab_origin("localhost:3000"),
            Err(AddrError::Unmatchable)
        );
    }

    /// 공격 입력 갈래를 회귀 테스트로 둡니다. `url`·`psl` 판을 올릴 때 바뀌면 잡습니다.
    #[test]
    fn attack_input_regressions() {
        assert_cases(&[
            // IPv4 표기 변형은 WHATWG가 127.0.0.1로 바꿉니다(같은 IP).
            ("http://2130706433", "127.0.0.1", MATCH),
            ("http://0x7f.1", "127.0.0.1", MATCH),
            ("http://0177.0.0.1", "127.0.0.1", MATCH),
            // IPv4-mapped IPv6는 IPv4 호스트와 다릅니다.
            ("http://[::ffff:127.0.0.1]", "127.0.0.1", SITE),
            ("https://[::ffff:c0a8:1]", "https://192.168.0.1", SITE),
            // 스킴 없는 `[::ffff:127.0.0.1]`은 루프백이 아니라 https입니다(맞지 않는 쪽).
            (
                "http://[::ffff:7f00:1]:3000",
                "[::ffff:127.0.0.1]:3000",
                SITE,
            ),
            // 퍼센트 인코딩 호스트.
            (
                "https://example.com%2eevil.test",
                "https://example.com",
                SITE,
            ),
            ("https://exa%6Dple.com", "example.com", MATCH),
            // PSL ICANN 와일드카드(*.ck): evil.ck는 등록 도메인이 없어 정확 일치 대상입니다.
            ("https://evil.ck", "https://foo.evil.ck", SITE),
            ("https://www.ck", "https://www.ck/login", MATCH),
            ("https://evil.co.uk", "https://co.uk", SITE),
            // 포트 0은 해석하지 못함입니다.
            ("https://example.com:0", "https://example.com", SITE),
            ("https://example.com", "https://example.com:0", NO_ADDRESS),
        ]);
        assert_eq!(saved("https://www.ck").registrable(), Some("www.ck"));
        assert_eq!(
            saved("https://foo.evil.ck").registrable(),
            Some("foo.evil.ck")
        );
        // 역슬래시·사용자 정보가 든 탭 출처는 출처가 아닙니다.
        for origin in [
            "https://evil.test\\@example.com",
            "https://example.com\\@evil.test",
            "https://dev@example.com",
        ] {
            assert_eq!(
                Site::from_tab_origin(origin),
                Err(AddrError::NotOrigin),
                "{origin:?}"
            );
        }
        // Chrome의 `URL.origin`이 내지 않는 비정규 표기도 같은 호스트로 정규화되어 받습니다. 6.8 표의
        // `https://EXAMPLE.com.`처럼 정규 표기만 받도록 좁히면 표의 행이 바뀌므로 넓게 둡니다.
        for origin in [
            "http:///example.com",
            "https://exa%6Dple.com",
            "HTTPS://Example.COM",
        ] {
            let site = Site::from_tab_origin(origin).unwrap();
            assert_eq!(site.host(), "example.com", "{origin:?}");
        }
    }

    /// 6.3의 나머지 규칙: 포트, 스킴, 정확 일치.
    #[test]
    fn judge_rules() {
        assert_cases(&[
            // 도메인은 포트를 보지 않습니다.
            (
                "https://example.com:8443",
                "https://example.com:9443",
                MATCH,
            ),
            // 기본 포트를 적어도 같습니다.
            ("https://example.com", "https://example.com:443", MATCH),
            ("http://localhost", "http://localhost:80", MATCH),
            // 로컬은 스킴까지 봅니다.
            ("http://localhost:3000", "https://localhost:3000", SITE),
            ("https://router", "http://router", SITE),
            // IP와 이름은 같은 기기여도 다릅니다.
            ("http://127.0.0.1:3000", "http://localhost:3000", SITE),
            ("http://localhost:3000", "http://127.0.0.1:3000", SITE),
            // 한쪽만 등록 도메인이 없으면 정확 일치입니다.
            ("https://example.com", "https://router", SITE),
            ("https://router", "https://router.example.com", SITE),
            // http 저장, http 탭은 맞습니다.
            ("http://login.example.com", "http://example.com", MATCH),
            // 하위 도메인끼리도 등록 도메인이 같으면 맞습니다.
            ("https://a.example.com", "https://b.example.com", MATCH),
            // 등록 도메인이 접미사처럼 끝나는 다른 도메인은 다릅니다.
            ("https://notexample.com", "https://example.com", SITE),
            ("https://example.com.evil.test", "https://example.com", SITE),
            // 등록 도메인이 다르면 스킴보다 사이트가 먼저입니다.
            ("http://evil.test", "https://example.com", SITE),
        ]);
    }

    /// 6.4 표시용 주소.
    #[test]
    fn display() {
        for (address, muted, bold) in [
            ("https://login.example.com", "login.", "example.com"),
            ("https://a.b.example.co.kr:8443", "a.b.", "example.co.kr"),
            ("https://example.com", "", "example.com"),
            ("https://github.io", "", "github.io"),
            ("https://github.io:8443", "", "github.io:8443"),
            ("localhost:3000", "", "localhost:3000"),
            ("http://192.168.0.1:80", "", "192.168.0.1"),
            ("http://[::1]:8080", "", "[::1]:8080"),
            ("intranet:8080", "", "intranet:8080"),
        ] {
            let expected = Label {
                muted: muted.to_owned(),
                bold: bold.to_owned(),
            };
            assert_eq!(saved(address).label(), expected, "{address:?}");
        }

        let site = saved("https://login.example.com:8443/path");
        assert_eq!(site.warning_address(false), "example.com");
        assert_eq!(site.warning_address(true), "https://example.com");
        assert_eq!(
            Site::from_tab_origin("http://example.com")
                .unwrap()
                .warning_address(true),
            "http://example.com"
        );
        assert_eq!(
            saved("localhost:3000").warning_address(false),
            "localhost:3000"
        );
        assert_eq!(
            saved("https://github.io").warning_address(false),
            "github.io"
        );
    }
}
