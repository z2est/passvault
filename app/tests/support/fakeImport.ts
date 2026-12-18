// 가짜 메모장 가져오기 해석입니다(가짜 백엔드의 import_preview·import_save). 실제 규칙은 core
// `parse_import_text`이고, 여기서는 예시 글(importText.ts)에 필요한 몇 가지 꼴만
// 흉내 냅니다.
import {
  MAX_IMPORT_ROWS,
  MAX_IMPORT_TEXT,
  type CommandError,
  type ImportRow,
} from '../../src/lib/ipc';

export { FAKE_IMPORT_TEXT, fakeImportText } from './importText';

const ENV_LINE = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/;
const LOGIN_LINE = /^(.+?) \/ (.+)$/;

/** 탭·줄바꿈·줄바꿈 앞 \r 밖의 제어 문자나 NUL이 있습니다(core 입력 검사). */
function hasControl(text: string): boolean {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code === 9 || code === 10) continue;
    if (code === 13 && (i + 1 === text.length || text.charCodeAt(i + 1) === 10)) continue;
    if (code < 32 || (code >= 0x7f && code <= 0x9f)) return true;
  }
  return false;
}

export function fakeImport(text: string): { rows: ImportRow[] } | CommandError['code'] {
  if (new TextEncoder().encode(text).length > MAX_IMPORT_TEXT) return 'import_too_large';
  if (hasControl(text)) return 'import_control';
  const rows: ImportRow[] = [];
  /** 같은 단락의 알아보지 못한 줄(다음 후보의 제목이 되거나 메모 줄이 됨)입니다. */
  let held: string[] = [];
  let env: { title: string | null; names: string[]; comments: number } | undefined;
  const flushHeld = () => {
    const first = held[0];
    if (first !== undefined) {
      // 실제 Rust(import.rs note_title)처럼 비밀값처럼 보이는 첫 줄은 제목으로 보내지 않습니다.
      const secretLike = !/\s/.test(first) && (held.length === 1 || first.length >= 20);
      rows.push({ kind: 'note', title: secretLike ? null : first });
    }
    held = [];
  };
  const takeTitle = (): string | null => {
    const title = held.pop() ?? null;
    flushHeld();
    return title;
  };
  const closeEnv = () => {
    if (env !== undefined) rows.push({ kind: 'env', ...env });
    env = undefined;
  };
  for (const raw of text.split('\n')) {
    const line = raw.replace(/\r$/, '').trim();
    if (line === '') {
      closeEnv();
      flushHeld();
      continue;
    }
    if (env !== undefined && line.startsWith('#')) {
      env.comments += 1;
      continue;
    }
    const envName = ENV_LINE.exec(line)?.[1];
    if (envName !== undefined) {
      if (env === undefined) env = { title: takeTitle(), names: [], comments: 0 };
      env.names.push(envName);
      if (/\s#/.test(line)) env.comments += 1;
      continue;
    }
    closeEnv();
    const login = LOGIN_LINE.exec(line);
    if (login !== null) {
      const title = takeTitle();
      rows.push({ kind: 'login', title, url: null, username: login[1] ?? '', password: true });
      continue;
    }
    held.push(line);
  }
  closeEnv();
  flushHeld();
  if (rows.length > MAX_IMPORT_ROWS) return 'import_too_many';
  return { rows };
}
