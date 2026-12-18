//! 메모장 텍스트 가져오기 파서. 규칙은 [`parse_import_text`] 문서에 있습니다.

use crate::limits::{
    Limit, MAX_IMPORT_CANDIDATES, MAX_IMPORT_ENV_VARS, MAX_IMPORT_LINE, MAX_IMPORT_TEXT,
};
use crate::secret::Writer;
use crate::{CoreError, SecretBytes, SecretString, validate_env_name};

/// 후보가 나온 입력 줄의 범위. 1부터 세고 양끝을 포함합니다. 앞의 UTF-8 BOM은 첫 줄의 일부로 셉니다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportLines {
    /// 첫 줄 번호.
    pub first: usize,
    /// 마지막 줄 번호.
    pub last: usize,
}

/// 가져올 항목 후보 하나([`parse_import_text`]). 후보 하나가 볼트 항목 하나가 됩니다. 사용자가 화면에서
/// 고르고 고친 뒤 앱이 항목으로 만듭니다.
///
/// # Security
///
/// 입력에서 복사한 글자는 환경변수 이름까지 모두 비밀 타입([`SecretString`])에 담깁니다. 분류는
/// 짐작이라 비밀값이 제목·아이디·URL·변수 이름 자리에 잘못 들어갈 수 있기 때문입니다(`dGVzdA==` 같은
/// base64 한 줄은 변수 이름 규칙에 맞음). 공개 칸 자리의 값은 사용자가 화면에서 고른 뒤 앱이 공개
/// 칸으로 씁니다. 그래서 이 타입과 안의 타입에는 `Debug`, `Clone`, `Serialize`가 없습니다.
#[non_exhaustive]
pub enum ImportCandidate {
    /// 환경변수 묶음(`.env` 줄).
    Env(EnvCandidate),
    /// 로그인(아이디·비밀번호).
    Login(LoginCandidate),
    /// 알아보지 못한 줄. 메모 후보이거나 사용자가 고를 줄입니다.
    Unrecognized(UnrecognizedCandidate),
}

impl ImportCandidate {
    /// 후보가 나온 입력 줄.
    pub fn lines(&self) -> ImportLines {
        match self {
            Self::Env(c) => c.lines,
            Self::Login(c) => c.lines,
            Self::Unrecognized(c) => c.lines,
        }
    }
}

/// 환경변수 묶음 후보. 빈 줄로 나뉜 `KEY=value` 줄의 묶음입니다.
///
/// # Security
///
/// 값, 제목, 주석은 [`SecretString`]입니다. 제목은 사용자가 고른 뒤 공개 칸이 됩니다.
#[non_exhaustive]
pub struct EnvCandidate {
    /// 묶음이 나온 줄(제목 줄 포함).
    pub lines: ImportLines,
    /// 제목 후보: 묶음 바로 앞의 알아보지 못한 줄이나 주석 줄(`#`을 떼고 앞뒤 공백을 뗌).
    pub title: Option<SecretString>,
    /// 변수. 입력 순서이고 이름이 겹치지 않습니다.
    pub vars: Vec<EnvVarCandidate>,
    /// 묶음 안 변수 사이의 주석 줄(줄 그대로). 환경변수 항목에는 메모 칸이 없으므로 앱은
    /// 가져오지 않고 미리보기에 그 수를 알립니다(줄 끝 주석도 같음).
    pub comments: Vec<SecretString>,
}

/// 환경변수 하나.
///
/// # Security
///
/// 이름, 값, 줄 끝 주석은 [`SecretString`]입니다. 이름은 사용자가 고른 뒤 공개 칸(칸 경로
/// `["env", 이름]`)이 됩니다. 앱은 항목을 쓸 때 `expose` 안에서 칸 경로로 넘깁니다.
#[non_exhaustive]
pub struct EnvVarCandidate {
    /// 변수가 나온 줄. 여러 줄에 걸친 따옴표 값이면 닫는 따옴표 줄까지입니다.
    pub lines: ImportLines,
    /// 변수 이름. [`crate::validate_env_name`]을 통과했습니다.
    pub name: SecretString,
    /// 값. 따옴표를 벗기고 큰따옴표 안의 이스케이프를 푼 값입니다.
    pub value: SecretString,
    /// 줄 끝 주석(`#`부터 줄 끝까지, 뒤 공백을 뗌). 따옴표 없는 값의 공백 뒤 `#`, 닫는 따옴표 뒤의
    /// `#`입니다. 환경변수 항목에는 메모 칸이 없으므로 앱은 가져오지 않고 미리보기에 그 수를 알립니다.
    pub comment: Option<SecretString>,
}

/// 로그인 후보. 아이디와 비밀번호 중 적어도 하나가 있습니다.
///
/// # Security
///
/// 모든 칸이 [`SecretString`]입니다. 아이디, URL, 제목은 사용자가 고른 뒤 공개 칸이 되고, 그 전에는
/// 비밀번호가 잘못 들어갔을 수 있는 입력 일부로 다룹니다.
#[non_exhaustive]
pub struct LoginCandidate {
    /// 후보가 나온 줄(제목 줄 포함).
    pub lines: ImportLines,
    /// 제목 후보: 바로 앞의 알아보지 못한 줄이나 `제목:` 같은 이름표 줄.
    pub title: Option<SecretString>,
    /// URL 후보: `http(s)://` 줄이나 `URL:` 같은 이름표 줄. 사용자 정보(`이름:비밀번호@`)가 든 URL은
    /// 받지 않습니다.
    pub url: Option<SecretString>,
    /// 아이디.
    pub username: Option<SecretString>,
    /// 비밀번호.
    pub password: Option<SecretString>,
}

/// 알아보지 못한 줄. 같은 단락(빈 줄 사이)에서 이어진 줄을 하나로 묶습니다.
#[non_exhaustive]
pub struct UnrecognizedCandidate {
    /// 줄 범위.
    pub lines: ImportLines,
    /// 줄을 그대로 `\n`으로 이은 글. 줄 끝의 `\r`은 뗍니다.
    pub text: SecretString,
}

/// 사용자가 붙여 넣거나 고른 텍스트를 가져올 항목 후보로 나눕니다.
/// 후보를 볼트에 넣는 일(crdt 연산)과 화면은 앱의 일입니다.
///
/// # 입력 검사
///
/// 다음이면 후보를 만들지 않고 거부합니다. 일부만 가져오지 않습니다.
///
/// - [`MAX_IMPORT_TEXT`](crate::limits::MAX_IMPORT_TEXT)(512KiB)를 넘으면
///   `LimitExceeded(ImportText)`. UTF-8로 풀기 전에 봅니다.
/// - 앞의 UTF-8 BOM(`EF BB BF`)은 뗍니다. 나머지가 올바른 UTF-8이 아니면 `Malformed("import.utf8")`.
///   UTF-16 텍스트와 CP949 같은 옛 인코딩이 여기에 걸립니다.
/// - NUL이 있으면 `Malformed("import.nul")`.
/// - 탭, 줄바꿈(`\n`), `\n` 바로 앞이나 맨 끝의 `\r` 밖의 제어 문자(C0, DEL, C1)가 있으면
///   `Malformed("import.control")`. 홀로 쓴 `\r`(옛 Mac 줄바꿈)도 여기에 걸립니다.
/// - 한 줄(줄바꿈 제외)이 [`MAX_IMPORT_LINE`](crate::limits::MAX_IMPORT_LINE)(64KiB)를 넘으면
///   `LimitExceeded(ImportLine)`.
/// - 후보가 [`MAX_IMPORT_CANDIDATES`](crate::limits::MAX_IMPORT_CANDIDATES)(20,000)를 넘으면
///   `LimitExceeded(ImportCandidates)`.
///
/// 이 상한으로 제목·아이디·URL 후보는 공개 칸 상한(64KiB) 안에, 값·메모는 비밀 칸 상한(1MiB) 안에
/// 듭니다.
///
/// # 줄의 판단 순서
///
/// 줄은 `\n`으로 나누고(`\r\n`도 받음), 앞뒤 공백을 뗀 줄로 아래를 차례로 봅니다. 먼저 맞는 것이
/// 그 줄의 종류입니다.
///
/// 1. **빈 줄**(공백만): 단락을 나눕니다. 열린 후보를 닫습니다.
/// 2. **주석**(`#`으로 시작): 환경변수 묶음 안이면 묶음의 주석, 아니면 알아보지 못한 줄입니다.
/// 3. **환경변수**(`.env`): `[export ]이름=값`. 이름은 [`crate::validate_env_name`]을 통과해야 하고
///    `=` 앞뒤 공백을 받습니다.
///    - 따옴표 없는 값은 앞뒤 공백을 떼고, 공백 뒤의 `#`부터는 줄 끝 주석입니다(`A=b#c`의 값은 `b#c`).
///      줄 끝 주석은 버리지 않고 [`EnvVarCandidate::comment`]에 담습니다.
///    - 따옴표 없는 값이 `=`로만 되어 있으면(`dGVzdA==`) 환경변수가 아닙니다. 패딩 있는 base64 비밀값
///      한 줄이기 쉽기 때문입니다.
///    - 작은따옴표 값은 그대로이고 이스케이프가 없습니다.
///    - 큰따옴표 값은 `\n`, `\r`, `\t`, `\"`, `\\`, `\$`, ``\` ``를 풀고, 그 밖의 `\x`는 그대로 둡니다.
///      앱의 `.env` 복사(셋째 모양)가 쓰는 이스케이프를 모두 풀어 복사 → 붙여넣기가 같은 값으로 돌아옵니다.
///    - 따옴표 값은 여러 줄에 걸칠 수 있습니다(PEM 키 등). 닫는 따옴표가 빈 줄이나 입력 끝보다 먼저
///      나와야 하고, 닫는 따옴표 뒤에는 공백과 `#` 주석(줄 끝 주석)만 올 수 있습니다. 아니면 이 줄은
///      환경변수가 아닙니다(다음 순서로 봄).
///    - `${VAR}` 같은 치환은 하지 않습니다.
/// 4. **이름표 줄**: `이름표: 값`(첫 `:`에서 나눔, 값이 비지 않음). 이름표는 대소문자를 가리지
///    않습니다.
///    - 제목: `제목`, `이름`, `사이트`, `서비스`, `title`, `name`, `site`, `service`
///    - URL: `url`, `주소`, `링크`, `웹사이트`, `홈페이지`, `link`, `website`, `homepage`
///    - 아이디: `아이디`, `계정`, `사용자`, `사용자명`, `이메일`, `id`, `user`, `username`, `login`,
///      `email`, `e-mail`
///    - 비밀번호: `비밀번호`, `비번`, `패스워드`, `암호`, `password`, `passwd`, `pass`, `pw`, `pwd`
/// 5. **URL 줄**: 공백이 없고 `http://`·`https://`로 시작하는 줄. `://`이 든 다른 줄은 알아보지 못한
///    줄입니다(아이디·비밀번호로 나누지 않음).
/// 6. **아이디·비밀번호 줄**: 다음 차례로 처음 맞는 구분자에서 나눕니다. 왼쪽이 아이디, 오른쪽이
///    비밀번호이고 둘 다 비지 않아야 합니다.
///    1. 탭: 정확히 두 칸(탭이 하나). 칸 안의 공백을 받습니다. 탭이 둘 이상이면 알아보지 못한 줄입니다.
///    2. 앞뒤가 공백인 `/`(`아이디 / 비밀번호`) 중 첫째.
///    3. `:`와 `/` 중 **먼저 나오는 것**(`아이디:비밀번호`, `아이디/비밀번호`).
///
///    2와 3은 양쪽에 공백이 없어야 합니다(문장의 `:`와 `/`를 나누지 않으려고).
/// 7. 그 밖은 **알아보지 못한 줄**입니다.
///
/// # 후보 묶기
///
/// - 같은 단락에서 이어진 환경변수 줄(사이의 주석 포함)은 한 묶음입니다. 이름이 이미 묶음에 있거나
///   [`MAX_IMPORT_ENV_VARS`](crate::limits::MAX_IMPORT_ENV_VARS)(999)개가 차면 새 묶음을
///   시작합니다(값을 버리지 않으려고). 묶음 끝의 주석은 묶음이 아니라 뒤의 줄과 함께 봅니다.
/// - 따옴표 없는 빈 값(`X=`) 변수 하나뿐인 묶음은 닫을 때 알아보지 못한 줄로 돌아갑니다(`=` 패딩
///   하나인 base64 비밀값 한 줄). 다른 변수와 함께 있는 `EMPTY=`는 그대로 받습니다.
/// - 로그인은 제목·URL·아이디·비밀번호 칸을 채워 가며 만듭니다. 아이디·비밀번호 줄은 두 칸을, 이름표
///   줄과 URL 줄은 한 칸을 채웁니다. 이미 찬 칸을 다시 채우려는 줄, 다른 종류의 줄, 빈 줄이 오면
///   후보를 닫습니다. 아이디나 비밀번호가 없으면 로그인이 아니고 그 줄은 알아보지 못한 줄로 돌아갑니다.
///   돌아간 줄은 같은 단락의 바로 앞 알아보지 못한 줄과 한 후보가 됩니다(후보가 확정될 때까지 앞 줄을
///   내지 않음).
/// - **제목 줄**: 환경변수 묶음이나 로그인이 시작될 때 같은 단락에서 바로 앞 줄이 알아보지 못한 줄이나
///   주석 줄이면 그 줄이 제목 후보입니다(주석은 `#`을 뗌). `#`을 떼고 나서 비거나, `이름=값` 꼴(왼쪽이 변수
///   이름 규칙에 맞음: 주석 처리한 옛 변수, 따옴표가 닫히지 않은 변수 줄)이거나, `://`이 들거나 `@` 앞에 `:`가 있으면(사용자 정보가
///   든 URL) 제목으로 쓰지 않습니다. 그보다
///   앞의 알아보지 못한 줄은 따로 알아보지 못한 줄 후보가 됩니다. 이름표 줄 `제목:`으로 시작하는
///   로그인은 앞 줄을 제목으로 쓰지 않습니다.
/// - 알아보지 못한 줄은 버리지 않습니다. 같은 단락에서 이어진 것을 한 후보로 묶습니다.
///
/// 빈 줄이 아닌 줄은 모두 정확히 한 후보의 `lines` 안에 들고, 후보는 줄 순서대로 나옵니다.
///
/// # 모호한 경우
///
/// - 비밀번호에 `/`나 `:`가 든 경우: 먼저 나오는 구분자에서 나누므로 `dev@example.com:pa/ss`는 아이디
///   `dev@example.com`, 비밀번호 `pa/ss`이고, `dev/pa:ss`는 아이디 `dev`, 비밀번호 `pa:ss`입니다.
///   아이디에 `/`나 `:`가 들면 잘못 나뉩니다. 이때는 `아이디 / 비밀번호`처럼 공백을 둔 `/`나 탭이
///   먼저입니다.
/// - `=`가 든 줄은 왼쪽이 변수 이름 규칙에 맞으면 환경변수입니다(`user=pw`도 변수 `user`). 아니면
///   다음 순서로 봅니다(`dev:pa=ss`는 로그인).
/// - `id:값`, `pw:값`은 이름표 줄입니다. 아이디가 `id`인 로그인으로 보지 않습니다.
/// - `10:30`, `src/main.rs` 같은 줄도 아이디·비밀번호 줄로 봅니다. 사용자가 화면에서 고칩니다.
/// - 사용자 정보가 든 URL은 URL 후보가 되지 않습니다(비밀번호가 공개 칸으로 가지 않게). 보수적으로
///   봅니다. 스킴 뒤(없으면 처음)부터 첫 `/`·`?`·`#` 앞에 `@`가 있거나, 스킴 뒤에 `@`가 있고 그 앞에
///   `:`가 있으면 사용자 정보입니다. 그래서 `https://dev:Pa#ss@example.com`, `dev:pa/ss@example.com`도
///   걸리고, `https://example.com:8443/@user`도 URL이 아닙니다(알아보지 못한 줄, 손해 없음).
/// - `HOST: localhost` 같은 YAML·설정 줄은 아이디 `HOST`, 비밀번호 `localhost`인 로그인입니다
///   (`10:30`과 같은 종류).
/// - 아이디와 비밀번호를 서로 다른 줄에 이름표 없이 쓴 꼴(`사이트` / `dev@example.com` /
///   `test-pass`)은 한 덩어리의 알아보지 못한 줄입니다.
/// - 전각 콜론(`아이디：dev`)은 이름표·구분자로 보지 않습니다(구분자로 넓히면 문장을 잘못 나눔).
/// - 입력 중간 줄 머리의 U+FEFF(파일을 이어 붙인 경우)는 떼지 않습니다. 그 줄은 환경변수가 되지
///   않고 알아보지 못한 줄입니다.
///
/// - 제목은 바로 앞 줄로 짐작하므로 비밀값만 적은 줄이나 `DB-PASS=…`처럼 이름 규칙에 맞지 않는 줄은
///   여전히 제목 후보가 될 수 있습니다. `=` 패딩 하나인 base64 줄도 다른 변수와 붙어 있으면 변수가
///   됩니다. 그래서 모든 칸을 비밀 타입으로 두고, 공개 칸으로 쓰는 것은 사용자가 확인한 뒤입니다.
///
/// 어느 경우든 줄을 버리지 않으므로 사용자가 화면에서 후보 종류와 칸을 고칩니다.
///
/// # Security
///
/// - 입력은 비밀값이 섞인 평문이라 [`SecretBytes`]로 받고, 클로저 안에서 그 버퍼를 직접 읽습니다
///   (`&str` 조각, 사본 없음). 줄 위치 목록(바이트 위치)만 따로 둡니다.
/// - 후보의 칸은 입력 조각을 정확한 크기의 [`SecretString`]으로 복사합니다. 따옴표 값의 이스케이프를
///   풀거나 여러 줄을 이을 때는 입력 조각 길이로 미리 잡은 비밀 버퍼에 쓰고, 정확한 크기로 옮긴 뒤 그
///   버퍼를 지웁니다. `String`·`Vec<u8>` 사본을 만들지 않습니다.
/// - 오류에는 고정 위치 이름과 상한 종류만 담고 입력 일부를 담지 않습니다.
/// - 입력은 데이터로만 다룹니다. 실행하거나 치환하지 않고, 파일이나 네트워크에 닿지
///   않습니다. 화면에 HTML로 그리지 않는 것은 앱의 일입니다.
/// - 양방향 서식 문자(U+202A ~ U+202E, U+2066 ~ U+2069)는 제어 문자가 아니라 받습니다. 제목·아이디를
///   화면에 그릴 때 앱이 다룹니다.
/// - 입력 원본(앱이 넘긴 버퍼, 원본 파일, 메모장 탭 상태)을 지우는 것은 호출한 쪽과 흔적 정리
///   안내의 일입니다.
pub fn parse_import_text(input: &SecretBytes) -> Result<Vec<ImportCandidate>, CoreError> {
    input.expose(|bytes| {
        let text = Text::new(check_text(bytes)?)?;
        let mut b = Builder::new(&text);
        let mut i = 0;
        while i < text.len() {
            i = b.line(i)? + 1;
        }
        b.finish()
    })
}

/// 크기, UTF-8, NUL, 제어 문자를 봅니다. BOM을 뗀 글을 돌려줍니다.
fn check_text(bytes: &[u8]) -> Result<&str, CoreError> {
    if bytes.len() > MAX_IMPORT_TEXT {
        return Err(CoreError::LimitExceeded(Limit::ImportText));
    }
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let src = std::str::from_utf8(bytes).map_err(|_| CoreError::Malformed("import.utf8"))?;
    let mut chars = src.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\0' => return Err(CoreError::Malformed("import.nul")),
            '\t' | '\n' => {}
            '\r' if matches!(chars.peek(), None | Some('\n')) => {}
            c if c.is_control() => return Err(CoreError::Malformed("import.control")),
            _ => {}
        }
    }
    Ok(src)
}

/// 검사한 입력과 줄 위치.
struct Text<'a> {
    src: &'a str,
    /// 줄마다 (시작, 끝) 바이트 위치. 끝은 `\r\n`·`\n`을 뺀 위치입니다.
    lines: Vec<(usize, usize)>,
}

impl<'a> Text<'a> {
    fn new(src: &'a str) -> Result<Self, CoreError> {
        let mut lines = Vec::new();
        let mut start = 0;
        let ends = src
            .match_indices('\n')
            .map(|(k, _)| k)
            .chain(std::iter::once(src.len()));
        for end in ends {
            let line = src.get(start..end).unwrap_or_default();
            let trimmed = start + line.strip_suffix('\r').unwrap_or(line).len();
            if trimmed - start > MAX_IMPORT_LINE {
                return Err(CoreError::LimitExceeded(Limit::ImportLine));
            }
            lines.push((start, trimmed));
            start = end + 1;
        }
        Ok(Self { src, lines })
    }

    fn len(&self) -> usize {
        self.lines.len()
    }

    fn line(&self, i: usize) -> &'a str {
        self.lines
            .get(i)
            .and_then(|&(s, e)| self.src.get(s..e))
            .unwrap_or_default()
    }

    /// 줄 `i`의 시작 바이트 위치.
    fn start(&self, i: usize) -> usize {
        self.lines.get(i).map_or(self.src.len(), |&(s, _)| s)
    }

    /// 줄 `i`의 끝 바이트 위치(줄바꿈 제외).
    fn end(&self, i: usize) -> usize {
        self.lines.get(i).map_or(self.src.len(), |&(_, e)| e)
    }

    /// 바이트 범위의 글. 범위가 틀리면 빈 글입니다(일어나지 않음).
    fn slice(&self, start: usize, end: usize) -> &'a str {
        self.src.get(start..end).unwrap_or_default()
    }
}

/// 0부터 센 줄 범위(양끝 포함).
#[derive(Clone, Copy)]
struct Span {
    first: usize,
    last: usize,
}

impl Span {
    fn one(i: usize) -> Self {
        Self { first: i, last: i }
    }

    fn lines(self) -> ImportLines {
        ImportLines {
            first: self.first + 1,
            last: self.last + 1,
        }
    }
}

/// 환경변수 줄. 따옴표 값이면 `last`가 닫는 따옴표 줄입니다.
struct EnvLine<'a> {
    name: &'a str,
    value: RawValue<'a>,
    /// 줄 끝 주석(`#`부터).
    comment: Option<&'a str>,
    first: usize,
    last: usize,
}

/// 풀기 전의 값(입력 조각).
enum RawValue<'a> {
    /// 따옴표 없는 값(주석과 앞뒤 공백을 뗀 것).
    Plain(&'a str),
    /// 작은따옴표 안. 여러 줄이면 `\r`이 들 수 있습니다.
    Single(&'a str),
    /// 큰따옴표 안(이스케이프를 풀기 전).
    Double(&'a str),
}

/// 로그인 칸.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    Title,
    Url,
    User,
    Password,
}

/// 로그인 후보에 채울 줄.
enum Fill<'a> {
    Pair(&'a str, &'a str),
    Label(Slot, &'a str),
}

const TITLE_LABELS: &[&str] = &[
    "제목",
    "이름",
    "사이트",
    "서비스",
    "title",
    "name",
    "site",
    "service",
];
const URL_LABELS: &[&str] = &[
    "url",
    "주소",
    "링크",
    "웹사이트",
    "홈페이지",
    "link",
    "website",
    "homepage",
];
const USER_LABELS: &[&str] = &[
    "아이디",
    "계정",
    "사용자",
    "사용자명",
    "이메일",
    "id",
    "user",
    "username",
    "login",
    "email",
    "e-mail",
];
const PASSWORD_LABELS: &[&str] = &[
    "비밀번호",
    "비번",
    "패스워드",
    "암호",
    "password",
    "passwd",
    "pass",
    "pw",
    "pwd",
];

/// 환경변수 줄을 읽습니다. 따옴표 값이면 다음 줄까지 봅니다.
fn parse_env<'a>(text: &Text<'a>, i: usize) -> Option<EnvLine<'a>> {
    let (name, after) = split_assignment(text.line(i))?;
    let rest = after.trim_start();
    let quote = match rest.chars().next() {
        Some(q @ ('"' | '\'')) => q,
        _ => {
            let (value, comment) = split_inline_comment(after);
            if !value.is_empty() && value.bytes().all(|b| b == b'=') {
                return None;
            }
            return Some(EnvLine {
                name,
                value: RawValue::Plain(value),
                comment,
                first: i,
                last: i,
            });
        }
    };
    // rest는 줄의 끝 조각이므로 입력 안의 위치를 줄 끝에서 구합니다.
    let open = text.end(i) - rest.len();
    let mut from = open + 1;
    let mut j = i;
    loop {
        let seg = text.slice(from, text.end(j));
        if let Some(k) = find_close(seg, quote) {
            let close = from + k;
            let tail = text.slice(close + 1, text.end(j)).trim();
            if !(tail.is_empty() || tail.starts_with('#')) {
                return None;
            }
            let raw = text.slice(open + 1, close);
            let value = if quote == '"' {
                RawValue::Double(raw)
            } else {
                RawValue::Single(raw)
            };
            return Some(EnvLine {
                name,
                value,
                comment: (!tail.is_empty()).then_some(tail),
                first: i,
                last: j,
            });
        }
        j += 1;
        if j >= text.len() || text.line(j).trim().is_empty() {
            return None;
        }
        from = text.start(j);
    }
}

/// 따옴표 없는 값을 (값, 줄 끝 주석)으로 나눕니다. 주석은 공백 뒤의 `#`부터이고, 둘 다 앞뒤 공백을
/// 뗍니다.
fn split_inline_comment(after: &str) -> (&str, Option<&str>) {
    let mut prev_ws = false;
    for (k, c) in after.char_indices() {
        if c == '#' && prev_ws {
            let (value, comment) = after.split_at(k);
            return (value.trim(), Some(comment.trim_end()));
        }
        prev_ws = c.is_whitespace();
    }
    (after.trim(), None)
}

/// `[export ]이름=…`을 (이름, `=` 뒤)로 나눕니다. 이름은 변수 이름 규칙에 맞아야 하고 `=` 앞 공백을
/// 받습니다.
fn split_assignment(line: &str) -> Option<(&str, &str)> {
    let t = line.trim_start();
    let t = t
        .strip_prefix("export")
        .filter(|rest| rest.starts_with([' ', '\t']))
        .map_or(t, str::trim_start);
    let (name, after) = t.split_once('=')?;
    let name = name.trim_end();
    validate_env_name(name).ok()?;
    Some((name, after))
}

/// 한 줄 안에서 닫는 따옴표의 위치. 큰따옴표는 `\`가 다음 글자를 건너뛰게 합니다.
fn find_close(seg: &str, quote: char) -> Option<usize> {
    let mut escaped = false;
    for (k, c) in seg.char_indices() {
        if escaped {
            escaped = false;
        } else if quote == '"' && c == '\\' {
            escaped = true;
        } else if c == quote {
            return Some(k);
        }
    }
    None
}

/// 이름표 줄 `이름표: 값`.
fn parse_label(t: &str) -> Option<(Slot, &str)> {
    let (label, value) = t.split_once(':')?;
    let label = label.trim();
    let is = |list: &[&str]| list.iter().any(|l| l.eq_ignore_ascii_case(label));
    let slot = if is(TITLE_LABELS) {
        Slot::Title
    } else if is(URL_LABELS) {
        Slot::Url
    } else if is(USER_LABELS) {
        Slot::User
    } else if is(PASSWORD_LABELS) {
        Slot::Password
    } else {
        return None;
    };
    let value = value.trim();
    (!value.is_empty()).then_some((slot, value))
}

/// URL에 사용자 정보가 있을 수 있는지(보수적). 스킴 뒤(없으면 처음)부터 첫 `/`·`?`·`#` 앞에 `@`가
/// 있거나, 스킴 뒤 어딘가의 `@` 앞에 `:`가 있으면 그렇게 봅니다. 메모장에 적은 비밀번호에는 `#`·`?`·
/// `/`가 흔해 표준 해석보다 넓게 봅니다.
fn has_userinfo(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let in_authority = rest
        .split(['/', '?', '#'])
        .next()
        .is_some_and(|authority| authority.contains('@'));
    in_authority || colon_before_at(rest)
}

/// 어떤 `@` 앞에 `:`가 있는지(`아이디:비밀번호@` 꼴).
fn colon_before_at(s: &str) -> bool {
    s.find(':')
        .zip(s.rfind('@'))
        .is_some_and(|(colon, at)| colon < at)
}

/// 제목으로 쓰지 않을 글: 비었거나, `이름=값` 꼴(왼쪽이 변수 이름 규칙에 맞음)이거나,
/// URL 후보에서 뺀 꼴(`://`이 들거나 `@` 앞에 `:`가 있음)입니다. 비밀값이 공개 칸 자리로 가지 않게
/// 합니다.
fn unfit_title(title: &str) -> bool {
    title.is_empty()
        || split_assignment(title).is_some()
        || title.contains("://")
        || colon_before_at(title)
}

/// URL 줄: 공백이 없고 `http://`·`https://`로 시작하며 사용자 정보가 없습니다.
fn parse_url(t: &str) -> Option<&str> {
    let has_host = ["http://", "https://"].iter().any(|p| {
        t.get(..p.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(p))
            .then(|| t.get(p.len()..))
            .flatten()
            .is_some_and(|rest| !rest.is_empty())
    });
    (has_host && !t.contains(char::is_whitespace) && !has_userinfo(t)).then_some(t)
}

/// 아이디·비밀번호 줄.
fn parse_pair(t: &str) -> Option<(&str, &str)> {
    if let Some((user, password)) = t.split_once('\t') {
        if password.contains('\t') {
            return None;
        }
        let (user, password) = (user.trim(), password.trim());
        return (!user.is_empty() && !password.is_empty()).then_some((user, password));
    }
    let k = spaced_slash(t).or_else(|| t.find([':', '/']))?;
    let (user, rest) = t.split_at(k);
    let (user, password) = (user.trim(), rest.get(1..)?.trim());
    let plain = |s: &str| !s.is_empty() && !s.contains(char::is_whitespace);
    (plain(user) && plain(password)).then_some((user, password))
}

/// 앞뒤가 공백인 첫 `/`의 위치.
fn spaced_slash(t: &str) -> Option<usize> {
    t.match_indices('/').map(|(k, _)| k).find(|&k| {
        let before = t.get(..k).and_then(|s| s.chars().next_back());
        let after = t.get(k + 1..).and_then(|s| s.chars().next());
        before.is_some_and(char::is_whitespace) && after.is_some_and(char::is_whitespace)
    })
}

/// 로그인 칸을 채우는 줄인지 봅니다(판단 순서 4 ~ 6).
fn classify_login(t: &str) -> Option<Fill<'_>> {
    if let Some((slot, value)) = parse_label(t) {
        return (slot != Slot::Url || !has_userinfo(value)).then_some(Fill::Label(slot, value));
    }
    if t.contains("://") {
        return parse_url(t).map(|url| Fill::Label(Slot::Url, url));
    }
    parse_pair(t).map(|(user, password)| Fill::Pair(user, password))
}

/// 제목으로 쓸 글: 앞뒤 공백을 떼고, 주석이면 앞의 `#`을 뗍니다.
fn title_text(line: &str) -> &str {
    line.trim().trim_start_matches('#').trim()
}

/// 만들고 있는 환경변수 묶음.
struct EnvBuild<'a> {
    /// 후보 앞(제목 줄 앞)의 같은 단락 알아보지 못한 줄. 후보가 확정될 때 먼저 내고, 되지 못하면
    /// 후보의 줄과 합쳐 알아보지 못한 줄로 돌려놓습니다.
    held: Option<Span>,
    span: Span,
    title: Option<&'a str>,
    vars: Vec<EnvLine<'a>>,
    comments: Vec<usize>,
    /// 마지막 변수 뒤의 주석 줄. 다음 변수가 오면 `comments`로, 아니면 알아보지 못한 줄로 갑니다.
    pending: Option<Span>,
}

impl EnvBuild<'_> {
    /// 따옴표 없는 빈 값 변수 하나뿐인 묶음(`=` 패딩 하나인 base64 비밀값 한 줄이기 쉬움).
    fn is_lone_empty(&self) -> bool {
        matches!(self.vars.as_slice(), [var] if matches!(var.value, RawValue::Plain("")))
    }
}

/// 만들고 있는 로그인.
struct LoginBuild<'a> {
    /// 후보 앞(제목 줄 앞)의 같은 단락 알아보지 못한 줄. 후보가 확정될 때 먼저 내고, 되지 못하면
    /// 후보의 줄과 합쳐 알아보지 못한 줄로 돌려놓습니다.
    held: Option<Span>,
    span: Span,
    title: Option<&'a str>,
    url: Option<&'a str>,
    user: Option<&'a str>,
    password: Option<&'a str>,
}

impl<'a> LoginBuild<'a> {
    fn slot(&mut self, slot: Slot) -> &mut Option<&'a str> {
        match slot {
            Slot::Title => &mut self.title,
            Slot::Url => &mut self.url,
            Slot::User => &mut self.user,
            Slot::Password => &mut self.password,
        }
    }

    /// `fill`이 이미 찬 칸을 다시 채우려는지.
    fn conflicts(&self, fill: &Fill<'_>) -> bool {
        match *fill {
            Fill::Pair(..) => self.user.is_some() || self.password.is_some(),
            Fill::Label(Slot::Title, _) => self.title.is_some(),
            Fill::Label(Slot::Url, _) => self.url.is_some(),
            Fill::Label(Slot::User, _) => self.user.is_some(),
            Fill::Label(Slot::Password, _) => self.password.is_some(),
        }
    }

    fn apply(&mut self, fill: Fill<'a>) {
        match fill {
            Fill::Pair(user, password) => {
                self.user = Some(user);
                self.password = Some(password);
            }
            Fill::Label(slot, value) => *self.slot(slot) = Some(value),
        }
    }
}

/// 열린 후보.
enum Open<'a> {
    None,
    Env(EnvBuild<'a>),
    Login(LoginBuild<'a>),
}

/// 줄을 차례로 받아 후보를 만듭니다.
struct Builder<'t, 'a> {
    text: &'t Text<'a>,
    out: Vec<ImportCandidate>,
    /// 아직 후보가 되지 않은, 같은 단락에서 이어진 알아보지 못한 줄.
    others: Option<Span>,
    open: Open<'a>,
}

impl<'t, 'a> Builder<'t, 'a> {
    fn new(text: &'t Text<'a>) -> Self {
        Self {
            text,
            out: Vec::new(),
            others: None,
            open: Open::None,
        }
    }

    /// 줄 `i`를 받고, 그 줄로 끝난 마지막 줄을 돌려줍니다(여러 줄 값이면 뒤의 줄).
    fn line(&mut self, i: usize) -> Result<usize, CoreError> {
        let t = self.text.line(i).trim();
        if t.is_empty() {
            self.end_paragraph()?;
            return Ok(i);
        }
        if t.starts_with('#') {
            if let Open::Env(g) = &mut self.open {
                g.pending = Some(g.pending.map_or(Span::one(i), |p| Span { last: i, ..p }));
            } else {
                self.other(i)?;
            }
            return Ok(i);
        }
        if let Some(env) = parse_env(self.text, i) {
            let last = env.last;
            self.env(i, env)?;
            return Ok(last);
        }
        match classify_login(t) {
            Some(fill) => self.login(i, fill)?,
            None => self.other(i)?,
        }
        Ok(i)
    }

    fn finish(mut self) -> Result<Vec<ImportCandidate>, CoreError> {
        self.end_paragraph()?;
        Ok(self.out)
    }

    /// 후보를 냅니다. 상한을 넘으면 거기서 멈춥니다.
    fn push(&mut self, c: ImportCandidate) -> Result<(), CoreError> {
        if self.out.len() >= MAX_IMPORT_CANDIDATES {
            return Err(CoreError::LimitExceeded(Limit::ImportCandidates));
        }
        self.out.push(c);
        Ok(())
    }

    fn end_paragraph(&mut self) -> Result<(), CoreError> {
        self.close()?;
        self.flush_others()
    }

    fn other(&mut self, i: usize) -> Result<(), CoreError> {
        self.close()?;
        self.add_others(Span::one(i));
        Ok(())
    }

    fn env(&mut self, i: usize, env: EnvLine<'a>) -> Result<(), CoreError> {
        let fits = matches!(&self.open, Open::Env(g)
            if g.vars.len() < MAX_IMPORT_ENV_VARS && g.vars.iter().all(|v| v.name != env.name));
        if !fits {
            self.close()?;
            let (held, first, title) = self.take_title(i);
            self.open = Open::Env(EnvBuild {
                held,
                span: Span { first, last: i },
                title,
                vars: Vec::new(),
                comments: Vec::new(),
                pending: None,
            });
        }
        let Open::Env(g) = &mut self.open else {
            return Ok(());
        };
        if let Some(p) = g.pending.take() {
            g.comments.extend(p.first..=p.last);
        }
        g.span.last = env.last;
        g.vars.push(env);
        Ok(())
    }

    fn login(&mut self, i: usize, fill: Fill<'a>) -> Result<(), CoreError> {
        let fits = matches!(&self.open, Open::Login(rec) if !rec.conflicts(&fill));
        if !fits {
            self.close()?;
            let (held, first, title) = if matches!(fill, Fill::Label(Slot::Title, _)) {
                (self.others.take(), i, None)
            } else {
                self.take_title(i)
            };
            self.open = Open::Login(LoginBuild {
                held,
                span: Span { first, last: i },
                title,
                url: None,
                user: None,
                password: None,
            });
        }
        let Open::Login(rec) = &mut self.open else {
            return Ok(());
        };
        rec.span.last = i;
        rec.apply(fill);
        Ok(())
    }

    /// 후보가 시작되는 줄 `i`의 제목: 바로 앞의 알아보지 못한 줄. (그 앞의 알아보지 못한 줄, 후보의 첫
    /// 줄, 제목)을 돌려줍니다. 앞의 줄은 후보가 확정될 때까지 내지 않고 후보가 들고 있습니다.
    fn take_title(&mut self, i: usize) -> (Option<Span>, usize, Option<&'a str>) {
        let Some(span) = self.others.take() else {
            return (None, i, None);
        };
        // 알아보지 못한 줄은 빈 줄에서 후보가 되므로 언제나 바로 앞 줄에서 끝납니다.
        debug_assert_eq!(span.last + 1, i);
        let title = title_text(self.text.line(span.last));
        if unfit_title(title) {
            return (Some(span), i, None);
        }
        let held = (span.first < span.last).then(|| Span {
            first: span.first,
            last: span.last - 1,
        });
        (held, span.last, Some(title))
    }

    /// 열린 후보를 닫습니다. 후보가 되지 못한 줄(로그인이 아닌 칸 모음, 빈 값 하나뿐인 묶음, 묶음 끝의
    /// 주석)은 들고 있던 앞 줄과 함께 알아보지 못한 줄로 돌려놓습니다.
    fn close(&mut self) -> Result<(), CoreError> {
        match std::mem::replace(&mut self.open, Open::None) {
            Open::None => Ok(()),
            Open::Env(g) => {
                let pending = g.pending;
                if g.is_lone_empty() {
                    self.add_others(with_held(g.held, g.span));
                } else {
                    self.push_env(g)?;
                }
                if let Some(p) = pending {
                    self.add_others(p);
                }
                Ok(())
            }
            Open::Login(rec) if rec.user.is_some() || rec.password.is_some() => {
                self.push_login(rec)
            }
            Open::Login(rec) => {
                self.add_others(with_held(rec.held, rec.span));
                Ok(())
            }
        }
    }

    /// 알아보지 못한 줄에 이어 붙입니다. 같은 단락에서 바로 이어지는 줄만 옵니다.
    fn add_others(&mut self, span: Span) {
        self.others = Some(match self.others {
            Some(s) => {
                debug_assert_eq!(s.last + 1, span.first);
                Span {
                    first: s.first,
                    last: span.last,
                }
            }
            None => span,
        });
    }

    fn flush_others(&mut self) -> Result<(), CoreError> {
        match self.others.take() {
            Some(span) => self.push_unrecognized(span),
            None => Ok(()),
        }
    }

    fn push_unrecognized(&mut self, span: Span) -> Result<(), CoreError> {
        let text = self.text;
        let joined = build(
            text.end(span.last).saturating_sub(text.start(span.first)),
            |w| {
                for i in span.first..=span.last {
                    if i > span.first {
                        w.push(b"\n")?;
                    }
                    w.push(text.line(i).as_bytes())?;
                }
                Some(())
            },
        )?;
        self.push(ImportCandidate::Unrecognized(UnrecognizedCandidate {
            lines: span.lines(),
            text: joined,
        }))
    }

    fn push_env(&mut self, g: EnvBuild<'a>) -> Result<(), CoreError> {
        if let Some(held) = g.held {
            self.push_unrecognized(held)?;
        }
        let mut vars = Vec::with_capacity(g.vars.len());
        for var in g.vars {
            vars.push(EnvVarCandidate {
                lines: Span {
                    first: var.first,
                    last: var.last,
                }
                .lines(),
                name: SecretString::copy_from_str(var.name),
                value: decode_value(&var.value)?,
                comment: var.comment.map(SecretString::copy_from_str),
            });
        }
        let comments = g
            .comments
            .iter()
            .map(|&i| SecretString::copy_from_str(self.text.line(i)))
            .collect();
        self.push(ImportCandidate::Env(EnvCandidate {
            lines: g.span.lines(),
            title: g.title.map(SecretString::copy_from_str),
            vars,
            comments,
        }))
    }

    fn push_login(&mut self, rec: LoginBuild<'a>) -> Result<(), CoreError> {
        if let Some(held) = rec.held {
            self.push_unrecognized(held)?;
        }
        let copy = |s: Option<&str>| s.map(SecretString::copy_from_str);
        self.push(ImportCandidate::Login(LoginCandidate {
            lines: rec.span.lines(),
            title: copy(rec.title),
            url: copy(rec.url),
            username: copy(rec.user),
            password: copy(rec.password),
        }))
    }
}

/// 들고 있던 앞 줄과 후보의 줄을 합친 범위(둘은 이어져 있음).
fn with_held(held: Option<Span>, span: Span) -> Span {
    Span {
        first: held.map_or(span.first, |h| h.first),
        last: span.last,
    }
}

/// 값을 풉니다. 여러 줄 값의 `\r`은 줄바꿈의 일부라 뗍니다(입력 검사가 `\r`을 `\n` 앞에만 둠).
fn decode_value(value: &RawValue<'_>) -> Result<SecretString, CoreError> {
    match *value {
        RawValue::Plain(s) => Ok(SecretString::copy_from_str(s)),
        RawValue::Single(s) => build(s.len(), |w| {
            s.split('\r').try_for_each(|part| w.push(part.as_bytes()))
        }),
        RawValue::Double(s) => build(s.len(), |w| unescape(s, w)),
    }
}

/// 큰따옴표 안의 이스케이프를 풉니다. 결과는 입력보다 길지 않습니다.
fn unescape(s: &str, w: &mut Writer<'_>) -> Option<()> {
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        let out = match c {
            '\r' => continue,
            '\\' => {
                let mapped = match chars.peek() {
                    Some('n') => Some('\n'),
                    Some('r') => Some('\r'),
                    Some('t') => Some('\t'),
                    Some(&c @ ('"' | '\\' | '$' | '`')) => Some(c),
                    _ => None,
                };
                if mapped.is_some() {
                    chars.next();
                }
                mapped.unwrap_or('\\')
            }
            c => c,
        };
        w.push_char(out)?;
    }
    Some(())
}

/// `cap`바이트로 미리 잡은 비밀 버퍼에 쓰고 정확한 크기의 [`SecretString`]으로 옮깁니다
/// ([`SecretBytes::write_exact`]). 자리가 모자라면 `Malformed("import")`입니다(일어나지 않음).
fn build(
    cap: usize,
    write: impl FnOnce(&mut Writer<'_>) -> Option<()>,
) -> Result<SecretString, CoreError> {
    SecretBytes::write_exact(cap, write)
        .and_then(SecretString::from_utf8)
        .ok_or(CoreError::Malformed("import"))
}
