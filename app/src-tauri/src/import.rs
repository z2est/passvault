//! 메모장 텍스트 가져오기.
//!
//! 화면이 붙여 넣은(또는 파일에서 읽은) 글을 core `parse_import_text`로 나눠 미리 보여 주고([`preview`]), 고른 줄만
//! 항목으로 만들어 한 번에 저장합니다([`save`]). 저장할 때 글을 다시 나누므로 화면은 값을 보내지 않고 고른 줄의
//! 번호와 제목만 보냅니다. Tauri에 기대지 않아 테스트가 열린 볼트의 키와 본문으로 돌립니다.
//!
//! - **미리보기**: 줄마다 종류, 제목, 아이디·URL(로그인), 변수 이름(환경변수), 첫 줄(인식하지 못한 줄)만 보냅니다.
//!   비밀번호, 변수 값, 메모 본문은 보내지 않습니다.
//! - **저장**: 로그인은 제목·URL·아이디(공개 칸)와 비밀번호(비밀 칸), 환경변수 묶음은 제목과 변수, 인식하지 못한 줄은
//!   제목(첫 줄)과 메모(줄 전체)입니다. 환경변수 묶음의 주석(줄 끝 주석 포함)은 환경변수 항목에 메모 칸이 없어
//!   가져오지 않습니다.
//!
//! # Security
//!
//! - 입력은 [`SecretText`]로 받아 [`SecretBytes`]로 옮기고(받은 버퍼를 지움) core가 그 버퍼를 직접 읽습니다. 입력은
//!   데이터로만 다룹니다(실행·치환 없음, core 문서).
//! - 미리보기로 화면에 가는 글은 사용자가 이미 붙여 넣은 글의 일부입니다. 그래도 core 후보의 비밀 타입에서 바로
//!   직렬화하고 사본을 남기지 않습니다. Tauri가 만드는 응답 JSON과 WebView의 문자열은 지울 수 없습니다.
//! - 결과·오류에 입력 일부, 줄 번호, 경로를 담지 않습니다. 오류는 고정 코드(`import_*`)뿐입니다.
//! - 원본 파일은 지우지 않습니다. 정리는 화면이 안내합니다.

use std::collections::BTreeSet;

use passvault_core::limits::Limit;
use passvault_core::{
    CoreError, ImportCandidate, SecretBytes, SecretString, VaultDir, parse_import_text,
};
use passvault_crdt::{EntryKind, VaultBody, paths};
use serde::ser::{SerializeStruct, Serializer};
use serde::{Deserialize, Serialize};

use crate::commands::CommandError;
use crate::commands::edit::write;
use crate::edit::{SecretText, Writer, write_env_vars};
use crate::state::{AppState, EditSlot};
use crate::unlock::OpenVault;

/// core 가져오기 오류를 화면 코드로 바꿉니다.
pub(crate) fn import_error(error: CoreError) -> CommandError {
    match error {
        CoreError::LimitExceeded(Limit::ImportText) => CommandError::ImportTooLarge,
        CoreError::LimitExceeded(Limit::ImportLine) => CommandError::ImportLineTooLong,
        CoreError::LimitExceeded(Limit::ImportCandidates) => CommandError::ImportTooMany,
        CoreError::Malformed("import.utf8") => CommandError::ImportNotUtf8,
        CoreError::Malformed("import.nul" | "import.control") => CommandError::ImportControl,
        _ => CommandError::InvalidArgument,
    }
}

/// 입력을 나눕니다. 받은 버퍼는 지웁니다.
pub(crate) fn parse(text: &mut SecretText) -> Result<Vec<ImportCandidate>, CommandError> {
    parse_bytes(&text.take_bytes())
}

/// 이미 비밀 버퍼에 담긴 입력을 나눕니다(파일에서 읽은 글).
pub(crate) fn parse_bytes(input: &SecretBytes) -> Result<Vec<ImportCandidate>, CommandError> {
    parse_import_text(input).map_err(import_error)
}

/// 미리보기의 줄 하나. 비밀 타입에서 바로 직렬화합니다. `Debug`가 없습니다.
pub(crate) enum PreviewRow {
    /// 로그인. 아이디나 비밀번호 중 하나는 있습니다. 비밀번호는 있는지만 보냅니다(흔적 정리의 "비밀번호" 줄).
    Login {
        title: Option<SecretString>,
        url: Option<SecretString>,
        username: Option<SecretString>,
        password: bool,
    },
    /// 환경변수 묶음. 변수 이름과 가져오지 않는 주석 줄 수만 보냅니다.
    Env {
        title: Option<SecretString>,
        names: Vec<SecretString>,
        comments: usize,
    },
    /// 인식하지 못한 줄. 메모로 가져올 때의 제목(첫 줄)만 보냅니다. 첫 줄이 비밀값처럼 보이면 보내지 않고(`None`)
    /// 화면이 번호 제목("메모 1")을 씁니다([`note_title`]).
    Note { title: Option<SecretString> },
}

/// 비밀 타입 칸 하나를 문자열(없으면 `null`)로 씁니다.
struct Shown<'a>(Option<&'a SecretString>);

impl Serialize for Shown<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Some(value) => value.expose(|text| serializer.serialize_str(text)),
            None => serializer.serialize_none(),
        }
    }
}

/// 변수 이름 목록.
struct Names<'a>(&'a [SecretString]);

impl Serialize for Names<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(|name| Shown(Some(name))))
    }
}

impl Serialize for PreviewRow {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Login {
                title,
                url,
                username,
                password,
            } => {
                let mut out = serializer.serialize_struct("PreviewRow", 5)?;
                out.serialize_field("kind", "login")?;
                out.serialize_field("title", &Shown(title.as_ref()))?;
                out.serialize_field("url", &Shown(url.as_ref()))?;
                out.serialize_field("username", &Shown(username.as_ref()))?;
                out.serialize_field("password", password)?;
                out.end()
            }
            Self::Env {
                title,
                names,
                comments,
            } => {
                let mut out = serializer.serialize_struct("PreviewRow", 4)?;
                out.serialize_field("kind", "env")?;
                out.serialize_field("title", &Shown(title.as_ref()))?;
                out.serialize_field("names", &Names(names))?;
                out.serialize_field("comments", comments)?;
                out.end()
            }
            Self::Note { title } => {
                let mut out = serializer.serialize_struct("PreviewRow", 2)?;
                out.serialize_field("kind", "note")?;
                out.serialize_field("title", &Shown(title.as_ref()))?;
                out.end()
            }
        }
    }
}

/// `import_preview`의 결과.
#[derive(Serialize)]
pub(crate) struct ImportPreview {
    pub(crate) rows: Vec<PreviewRow>,
}

/// 메모 제목으로 쓰지 않는 첫 줄의 길이(공백 없는 한 낱말일 때). 키·토큰 한 줄이 흔히 이보다 깁니다.
const SECRET_LIKE_CHARS: usize = 20;

/// 인식하지 못한 줄을 메모로 가져올 때의 제목(첫 줄, 앞뒤 공백을 뗌). 제목은 공개 칸이라, 첫 줄이 비밀값처럼
/// 보이면(공백이 없는 한 낱말이면서 줄이 하나뿐이거나 20자 이상: 홀로 적은 키·토큰·비밀번호) 쓰지 않고 `None`입니다.
/// 그때 화면은 번호 제목을 씁니다.
fn note_title(text: &SecretString) -> Option<SecretString> {
    text.expose(|text| {
        let mut lines = text.lines();
        let first = lines.next().unwrap_or_default().trim();
        let one_word = !first.chars().any(char::is_whitespace);
        let single = lines.next().is_none();
        if one_word && (single || first.chars().count() >= SECRET_LIKE_CHARS) {
            None
        } else {
            Some(SecretString::copy_from(&mut first.to_owned()))
        }
    })
}

/// 후보를 미리보기 줄로 바꿉니다. 값(비밀번호, 변수 값, 메모 본문)은 버립니다.
pub(crate) fn preview(candidates: Vec<ImportCandidate>) -> ImportPreview {
    let rows = candidates
        .into_iter()
        .filter_map(|candidate| match candidate {
            ImportCandidate::Login(c) => Some(PreviewRow::Login {
                password: c.password.is_some(),
                title: c.title,
                url: c.url,
                username: c.username,
            }),
            ImportCandidate::Env(c) => Some(PreviewRow::Env {
                title: c.title,
                // 환경변수 항목에는 메모 칸이 없어 주석(변수 사이 줄, 줄 끝)은 가져오지 않습니다. 그 수를 알립니다.
                comments: c.comments.len() + c.vars.iter().filter(|v| v.comment.is_some()).count(),
                names: c.vars.into_iter().map(|var| var.name).collect(),
            }),
            ImportCandidate::Unrecognized(c) => Some(PreviewRow::Note {
                title: note_title(&c.text),
            }),
            // core가 새 종류를 더하면(non_exhaustive) 저장도 거부하므로 줄로 보이지 않습니다.
            _ => None,
        })
        .collect();
    ImportPreview { rows }
}

/// 가져올 줄 하나.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ImportPick {
    /// 미리보기 줄의 번호(0부터).
    pub(crate) index: usize,
    /// 항목 제목(공개 칸). 화면이 보인 제목이고, 빈 문자열이면 제목 없이 만듭니다.
    pub(crate) title: String,
}

/// `import_save`의 결과.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ImportSaved {
    /// 만든 항목 수.
    pub(crate) count: usize,
    /// 디스크 파일이 앱 밖에서 바뀌어 그 내용과 병합한 뒤 저장했습니다.
    pub(crate) merged: bool,
}

/// 고른 줄이 비지 않고, 번호가 겹치지 않고 범위 안인지 봅니다. 미리보기와 저장 사이에 글이 바뀌었으면(줄 수가
/// 다름) `invalid_argument`입니다.
fn check_picks(picks: &[ImportPick], total: usize, found: usize) -> Result<(), CommandError> {
    let mut seen = BTreeSet::new();
    let ok = total == found
        && !picks.is_empty()
        && picks
            .iter()
            .all(|p| p.index < found && seen.insert(p.index));
    if ok {
        Ok(())
    } else {
        Err(CommandError::InvalidArgument)
    }
}

/// 후보 하나를 새 항목으로 씁니다.
fn write_candidate(
    w: &Writer<'_>,
    body: &mut VaultBody,
    candidate: ImportCandidate,
    title: &str,
) -> Result<(), CommandError> {
    let kind = match &candidate {
        ImportCandidate::Login(_) => EntryKind::Login,
        ImportCandidate::Env(_) => EntryKind::Env,
        ImportCandidate::Unrecognized(_) => EntryKind::Note,
        _ => return Err(CommandError::InvalidArgument),
    };
    let id = w.create(body, kind)?;
    w.text(body, id, &paths::title(), title)?;
    match candidate {
        ImportCandidate::Login(c) => {
            if let Some(url) = c.url {
                url.expose(|url| w.text(body, id, &paths::url(), url))?;
            }
            if let Some(username) = c.username {
                username.expose(|username| w.text(body, id, &paths::username(), username))?;
            }
            if let Some(password) = c.password {
                w.secret(body, id, &paths::password(), password)?;
            }
        }
        ImportCandidate::Env(c) => write_env_vars(w, body, id, c.vars)?,
        ImportCandidate::Unrecognized(c) => w.secret(body, id, &paths::notes(), c.text)?,
        _ => return Err(CommandError::InvalidArgument),
    }
    Ok(())
}

/// 고른 줄을 항목으로 만들어 한 번에 저장합니다(`import_save`). 하나라도 실패하면 아무것도 쓰지 않습니다.
///
/// # Errors
///
/// 고른 줄이 비었거나 번호가 맞지 않거나 미리보기와 줄 수가 다르면 `invalid_argument`, 볼트 상한(항목 20,000개 등)을
/// 넘으면 `limit_exceeded`, 저장하지 못하면 `save_failed`·`vault_changed`입니다.
pub(crate) fn save(
    dir: &VaultDir,
    open: &mut OpenVault,
    slot: &mut EditSlot,
    candidates: Vec<ImportCandidate>,
    picks: &[ImportPick],
    total: usize,
) -> Result<ImportSaved, CommandError> {
    check_picks(picks, total, candidates.len())?;
    let mut chosen: Vec<Option<ImportCandidate>> = candidates.into_iter().map(Some).collect();
    let ((), saved) = write(dir, open, slot, |w, body| {
        for pick in picks {
            let candidate = chosen
                .get_mut(pick.index)
                .and_then(Option::take)
                .ok_or(CommandError::InvalidArgument)?;
            write_candidate(w, body, candidate, &pick.title)?;
        }
        Ok(())
    })?;
    Ok(ImportSaved {
        count: picks.len(),
        merged: saved.merged,
    })
}

/// `import_preview`의 몸통: 부른 창이 지금 main 창이고 볼트가 열려 있을 때만 글을 나눕니다(아니면 `vault_locked`).
pub(crate) fn preview_in(
    state: &AppState,
    window: &str,
    text: &mut SecretText,
) -> Result<ImportPreview, CommandError> {
    state.with_open(window, |_| Ok(()))?;
    Ok(preview(parse(text)?))
}

/// `import_save`의 몸통: 창·잠금을 보고, 붙여 넣은 글이면 열린 볼트를 꺼내기 전에 나눕니다. `text`가 없으면 파일
/// 열기로 읽어 둔 글([`OpenedFile`])을 씁니다(없으면 `invalid_argument`). 쓸 때 창·잠금을 다시 봅니다. 저장하면 읽어 둔
/// 글을 버립니다.
pub(crate) fn save_in(
    state: &AppState,
    window: &str,
    text: Option<&mut SecretText>,
    picks: &[ImportPick],
    total: usize,
) -> Result<ImportSaved, CommandError> {
    state.with_open(window, |_| Ok(()))?;
    let pasted = text.map(parse).transpose()?;
    state.with_dir(|dir| {
        state.edit(window, |open, slot| {
            let candidates = match pasted {
                Some(candidates) => candidates,
                None => {
                    let file = slot.import.as_ref().ok_or(CommandError::InvalidArgument)?;
                    parse_bytes(&file.text)?
                }
            };
            let saved = save(dir, open, slot, candidates, picks, total)?;
            slot.import = None;
            Ok(saved)
        })
    })
}

/// 파일 열기로 읽어 둔 글(`import_open_file`). 화면으로 보내지 않고 잠금 상태(`EditSlot`)에 두었다가 `import_save`가
/// 씁니다. 잠그거나 `import_close_file`·저장하면 버립니다(평문은 `SecretBytes`의 `Drop`이 지움).
/// `Debug`가 없습니다.
pub(crate) struct OpenedFile {
    text: SecretBytes,
}

/// `import_open_file`의 결과: 고른 파일의 이름과 미리보기 줄(`import_preview`와 같은 모양). 글은 담지 않습니다.
#[derive(Serialize)]
pub(crate) struct ImportFile {
    name: String,
    rows: Vec<PreviewRow>,
}

/// 읽은 파일을 붙여넣기와 같은 검사(`import_*`)로 나눠, 둘 글과 화면에 보낼 결과로 나눕니다.
pub(crate) fn open_file(
    name: String,
    text: SecretBytes,
) -> Result<(OpenedFile, ImportFile), CommandError> {
    let rows = preview(parse_bytes(&text)?).rows;
    Ok((OpenedFile { text }, ImportFile { name, rows }))
}

#[cfg(test)]
mod tests {
    use passvault_core::{EntryId, FieldPath};
    use serde_json::{Value, json};

    use super::*;
    use crate::test_support::{created, unlock};
    use crate::vault_view;

    fn parsed(text: &str) -> Vec<ImportCandidate> {
        parse(&mut SecretText::new(text)).unwrap()
    }

    fn pick(index: usize, title: &str) -> ImportPick {
        ImportPick {
            index,
            title: title.into(),
        }
    }

    const SAMPLE: &str = concat!(
        "GitHub\n",
        "dev@example.com / example-pass-1\n",
        "\n",
        "# Stripe\n",
        "API_KEY=sk_test_example\n",
        "DATABASE_URL=\"postgres://localhost/app\"\n",
        "\n",
        "회의 3시\n",
        "둘째 줄\n",
    );

    /// 미리보기에는 값(비밀번호, 변수 값, 메모 본문)이 없고, 줄마다 종류·제목·아이디·변수 이름이 있습니다.
    #[test]
    fn preview_shows_no_values() {
        let shown = serde_json::to_value(preview(parsed(SAMPLE))).unwrap();
        assert_eq!(
            shown,
            json!({ "rows": [
                { "kind": "login", "title": "GitHub", "url": null, "username": "dev@example.com", "password": true },
                { "kind": "env", "title": "Stripe", "names": ["API_KEY", "DATABASE_URL"], "comments": 0 },
                { "kind": "note", "title": "회의 3시" },
            ]})
        );
        let text = shown.to_string();
        for secret in [
            "example-pass-1",
            "sk_test_example",
            "postgres://",
            "둘째 줄",
        ] {
            assert!(!text.contains(secret), "{secret}가 미리보기에 있습니다");
        }
    }

    /// 입력 오류는 고정 코드입니다(상한, 제어 문자, NUL, UTF-8이 아님).
    #[test]
    fn rejects_limits_and_control_characters() {
        let code = |bytes: Vec<u8>| {
            let error = parse_bytes(&SecretBytes::copy_from(&mut bytes.clone())).err();
            error.map(|e| serde_json::to_value(e).unwrap()["code"].clone())
        };
        let big = vec![b'a'; passvault_core::limits::MAX_IMPORT_TEXT + 1];
        assert_eq!(code(big), Some(json!("import_too_large")));
        let long = vec![b'a'; passvault_core::limits::MAX_IMPORT_LINE + 1];
        assert_eq!(code(long), Some(json!("import_line_too_long")));
        assert_eq!(code(b"a\x07b".to_vec()), Some(json!("import_control")));
        assert_eq!(code(b"a\0b".to_vec()), Some(json!("import_control")));
        assert_eq!(code(b"a\rb".to_vec()), Some(json!("import_control")));
        assert_eq!(code(b"\xFF\xFE".to_vec()), Some(json!("import_not_utf8")));
        let many = "a/b\n\n".repeat(passvault_core::limits::MAX_IMPORT_CANDIDATES + 1);
        assert!(many.len() <= passvault_core::limits::MAX_IMPORT_TEXT);
        assert_eq!(code(many.into_bytes()), Some(json!("import_too_many")));
    }

    fn reveal(open: &OpenVault, id: &EntryId, path: &FieldPath) -> String {
        let revealed = vault_view::reveal(&open.unlocked.keys, &open.body, id, path).unwrap();
        serde_json::to_value(revealed).unwrap()["value"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn find(open: &OpenVault, title: &str) -> (EntryId, Value) {
        let list = serde_json::to_value(vault_view::list(&open.body)).unwrap();
        let item = list
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["title"] == title)
            .unwrap();
        let id = vault_view::entry_id(item["id"].as_str().unwrap()).unwrap();
        let detail = serde_json::to_value(
            vault_view::detail(&open.unlocked.keys, &open.body, &id, &open.blobs.unreadable)
                .unwrap(),
        )
        .unwrap();
        (id, detail)
    }

    /// 고른 줄만 항목이 되고, 다시 열면 같습니다(완료 기준). 고르지 않은 줄(메모)은 만들지 않습니다.
    #[test]
    fn saves_picked_rows_and_reopens_the_same() {
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        let saved = save(
            &dir,
            &mut open,
            &mut slot,
            parsed(SAMPLE),
            &[pick(0, "GitHub"), pick(1, "Stripe")],
            3,
        )
        .unwrap();
        assert_eq!(saved.count, 2);
        assert!(!saved.merged);

        let open = unlock(&dir);
        assert_eq!(
            vault_view::list(&open.body).len(),
            2,
            "고르지 않은 메모 줄은 만들지 않습니다"
        );
        let (login, detail) = find(&open, "GitHub");
        assert_eq!(detail["kind"], "login");
        assert_eq!(reveal(&open, &login, &paths::password()), "example-pass-1");
        assert!(detail.to_string().contains("dev@example.com"));
        let (env, _) = find(&open, "Stripe");
        let api = paths::env("API_KEY").unwrap();
        let db = paths::env("DATABASE_URL").unwrap();
        assert_eq!(reveal(&open, &env, &api), "sk_test_example");
        assert_eq!(reveal(&open, &env, &db), "postgres://localhost/app");
    }

    /// 인식하지 못한 줄을 고르면 메모가 되고, 본문은 줄 전체입니다.
    #[test]
    fn unrecognized_row_becomes_a_note() {
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        save(
            &dir,
            &mut open,
            &mut slot,
            parsed(SAMPLE),
            &[pick(2, "회의 3시")],
            3,
        )
        .unwrap();
        let open = unlock(&dir);
        let (note, detail) = find(&open, "회의 3시");
        assert_eq!(detail["kind"], "note");
        assert_eq!(reveal(&open, &note, &paths::notes()), "회의 3시\n둘째 줄");
    }

    /// 빈 고르기, 겹친 번호, 범위 밖 번호, 미리보기와 다른 줄 수는 아무것도 쓰지 않고 거부합니다.
    #[test]
    fn rejects_bad_picks_without_writing() {
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        let cases: [(Vec<ImportPick>, usize); 4] = [
            (vec![], 3),
            (vec![pick(0, "a"), pick(0, "b")], 3),
            (vec![pick(3, "a")], 3),
            (vec![pick(0, "a")], 4),
        ];
        for (picks, total) in cases {
            let error = save(&dir, &mut open, &mut slot, parsed(SAMPLE), &picks, total)
                .err()
                .unwrap();
            assert_eq!(error, CommandError::InvalidArgument);
        }
        assert!(vault_view::list(&unlock(&dir).body).is_empty());
    }

    /// `.env` 복사(셋째 모양)를 그대로 가져오면 `` ` ``·`$`·`\`·따옴표·줄바꿈이 든 값이 같은 값으로 돌아옵니다.
    #[test]
    fn env_copy_round_trips_through_import() {
        let value = "x'$(id)`id` \\ \"q\"\nline2";
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        let edit: crate::edit::EntryEdit = serde_json::from_value(json!({
            "id": null, "kind": "env", "title": "Original", "tags": null, "username": null,
            "url": null, "password": null, "notes": null,
            "vars": [{ "name": "CMD", "from": null, "value": value }],
            "envPaste": null, "file": false,
        }))
        .unwrap();
        let original = crate::commands::edit::save_entry(&dir, &mut open, &mut slot, edit).unwrap();
        let original = vault_view::entry_id(&original.id).unwrap();
        let copied =
            vault_view::with_env_text(&open.unlocked.keys, &open.body, &original, |text| {
                Ok(text.to_owned())
            })
            .unwrap();
        assert!(
            copied.contains("\\`"),
            "셋째 모양(큰따옴표)이어야 합니다: {copied}"
        );
        save(
            &dir,
            &mut open,
            &mut slot,
            parsed(&copied),
            &[pick(0, "Copied")],
            1,
        )
        .unwrap();
        let open = unlock(&dir);
        let (env, _) = find(&open, "Copied");
        assert_eq!(reveal(&open, &env, &paths::env("CMD").unwrap()), value);
    }

    /// 파일에서 연 글은 화면으로 가지 않고(결과는 이름과 줄뿐), 저장은 둔 글을 쓰고 버립니다. 둔 글이 없으면
    /// `invalid_argument`이고, 잠그면 둔 글이 사라집니다.
    #[test]
    fn opened_file_stays_in_rust() {
        use crate::state::Slot;

        let (_tmp, dir) = created();
        let state = AppState::new(dir.path().to_path_buf());
        state.attach_window("main");
        let epoch = state.begin_unlock("main").unwrap();
        state
            .install(epoch, Slot::Open(Box::new(unlock(&dir))))
            .unwrap();
        let mut bytes = SAMPLE.as_bytes().to_vec();
        let (file, shown) =
            open_file("notes.txt".into(), SecretBytes::copy_from(&mut bytes)).unwrap();
        let shown = serde_json::to_string(&shown).unwrap();
        assert!(shown.contains("notes.txt") && shown.contains("GitHub"));
        for secret in ["example-pass-1", "sk_test_example", "둘째 줄"] {
            assert!(!shown.contains(secret), "{secret}가 화면으로 갑니다");
        }
        let picks = [pick(0, "GitHub")];
        assert_eq!(
            save_in(&state, "main", None, &picks, 3).err(),
            Some(CommandError::InvalidArgument),
            "둔 글이 없으면 거부합니다"
        );
        state
            .edit("main", |_, slot| {
                slot.import = Some(file);
                Ok(())
            })
            .unwrap();
        assert_eq!(save_in(&state, "main", None, &picks, 3).unwrap().count, 1);
        assert!(
            state
                .edit("main", |_, slot| Ok(slot.import.is_none()))
                .unwrap(),
            "저장하면 둔 글을 버립니다"
        );
        let open = unlock(&dir);
        let (login, _) = find(&open, "GitHub");
        assert_eq!(reveal(&open, &login, &paths::password()), "example-pass-1");

        let mut bytes = SAMPLE.as_bytes().to_vec();
        let (file, _) = open_file("notes.txt".into(), SecretBytes::copy_from(&mut bytes)).unwrap();
        state
            .edit("main", |_, slot| {
                slot.import = Some(file);
                Ok(())
            })
            .unwrap();
        state.lock();
        state.attach_window("main-1");
        let epoch = state.begin_unlock("main-1").unwrap();
        state
            .install(epoch, Slot::Open(Box::new(unlock(&dir))))
            .unwrap();
        assert!(
            state
                .edit("main-1", |_, slot| Ok(slot.import.is_none()))
                .unwrap()
        );
    }

    /// 주석 수를 알리고, 비밀값처럼 보이는 첫 줄은 메모 제목으로 보내지 않습니다.
    #[test]
    fn preview_counts_comments_and_hides_secret_like_titles() {
        let text = concat!(
            "# Stripe\n",
            "API_KEY=sk_test_example # 운영 키\n",
            "# 아래는 DB\n",
            "DB_URL=postgres://localhost/app\n",
            "\n",
            "test-token-0001\n",
            "\n",
            "AKIAEXAMPLEEXAMPLE0001\n",
            "둘째 줄\n",
            "\n",
            "router\n",
            "admin 비밀번호는 금고에\n",
            "\n",
            "회의 3시\n",
        );
        let shown = serde_json::to_value(preview(parsed(text))).unwrap();
        let rows = shown["rows"].as_array().unwrap();
        assert_eq!(rows[0]["comments"], 2, "변수 사이 주석과 줄 끝 주석");
        let titles: Vec<&Value> = rows[1..].iter().map(|row| &row["title"]).collect();
        assert_eq!(
            titles,
            [
                &json!(null),
                &json!(null),
                &json!("router"),
                &json!("회의 3시")
            ]
        );
        assert!(!shown.to_string().contains("test-token-0001"));
        assert!(!shown.to_string().contains("AKIAEXAMPLE"));
    }

    /// 다른 창이나 잠근 뒤의 미리보기·저장은 `vault_locked`이고 아무것도 쓰지 않습니다(완료 기준).
    #[test]
    fn refuses_other_windows_and_locked_vault() {
        use crate::state::Slot;

        let (_tmp, dir) = created();
        let state = AppState::new(dir.path().to_path_buf());
        state.attach_window("main");
        let epoch = state.begin_unlock("main").unwrap();
        state
            .install(epoch, Slot::Open(Box::new(unlock(&dir))))
            .unwrap();
        let text = || SecretText::new(SAMPLE);
        let picks = [pick(0, "GitHub")];
        assert!(preview_in(&state, "main", &mut text()).is_ok());
        for window in ["main-1", "other"] {
            assert_eq!(
                preview_in(&state, window, &mut text()).err(),
                Some(CommandError::VaultLocked)
            );
            assert_eq!(
                save_in(&state, window, Some(&mut text()), &picks, 3).err(),
                Some(CommandError::VaultLocked)
            );
        }
        state.lock();
        assert_eq!(
            preview_in(&state, "main", &mut text()).err(),
            Some(CommandError::VaultLocked)
        );
        assert_eq!(
            save_in(&state, "main", Some(&mut text()), &picks, 3).err(),
            Some(CommandError::VaultLocked)
        );
        assert!(vault_view::list(&unlock(&dir).body).is_empty());

        // 다시 열면 같은 몸통으로 씁니다.
        state.attach_window("main-1");
        let epoch = state.begin_unlock("main-1").unwrap();
        state
            .install(epoch, Slot::Open(Box::new(unlock(&dir))))
            .unwrap();
        let saved = save_in(&state, "main-1", Some(&mut text()), &picks, 3).unwrap();
        assert_eq!(saved.count, 1);
        assert_eq!(vault_view::list(&unlock(&dir).body).len(), 1);
    }

    /// 많은 줄(수천 개)을 한 번에 가져오는 시간을 잽니다(완료 기준 "대량 가져오기 시간"). 결과는 보고에 적습니다.
    /// `cargo test -p passvault-app import_cost -- --ignored --nocapture`
    #[test]
    #[ignore = "시간 측정(보고용)"]
    #[allow(clippy::print_stdout, reason = "잰 시간을 출력함")]
    fn import_cost() {
        use std::time::Instant;
        let rows = 5_000;
        let text: String = (0..rows)
            .map(|i| format!("site-{i}\nuser-{i}@example.com / example-pass-{i}\n\n"))
            .collect();
        let (_tmp, dir) = created();
        let mut open = unlock(&dir);
        let mut slot = EditSlot::default();
        let started = Instant::now();
        let candidates = parsed(&text);
        let parsed_at = started.elapsed();
        let shown = serde_json::to_string(&preview(parsed(&text))).unwrap();
        let previewed_at = started.elapsed();
        let picks: Vec<ImportPick> = (0..rows).map(|i| pick(i, &format!("site-{i}"))).collect();
        save(&dir, &mut open, &mut slot, candidates, &picks, rows).unwrap();
        let saved_at = started.elapsed();
        println!(
            "rows={rows} parse={parsed_at:?} preview(parse+json {} bytes)={:?} save={:?}",
            shown.len(),
            previewed_at - parsed_at,
            saved_at - previewed_at,
        );
        assert_eq!(vault_view::list(&unlock(&dir).body).len(), rows);
    }
}
