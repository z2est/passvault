// 편집 화면의 순수 함수입니다. 화면 컴포넌트(screens/main/Edit.svelte)가 쓰고 editForm.test.ts가
// 봅니다.
// 비밀값은 다루지 않습니다. 비밀 칸은 SecretInput이 저장할 때 칸에서 읽습니다.
import type { EntryDetail, EntryKind, FieldView } from './ipc';

/** 환경변수 이름 규칙(256바이트 이하)입니다. */
const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const MAX_ENV_NAME = 256;

function isEnvName(name: string): boolean {
  return name.length <= MAX_ENV_NAME && ENV_NAME.test(name);
}

/** 태그 칸의 글자를 태그 목록으로 나눕니다. 쉼표로 나누고 앞뒤 공백을 떼며, 빈 것과 겹친 것을 뺍니다. */
export function parseTags(text: string): string[] {
  const tags: string[] = [];
  for (const part of text.split(',')) {
    const tag = part.trim();
    if (tag !== '' && !tags.includes(tag)) tags.push(tag);
  }
  return tags;
}

/** 태그 목록을 칸의 글자로 잇습니다("infra, work"). Rust가 이름 순으로 줍니다. */
export function tagsText(tags: readonly string[]): string {
  return tags.join(', ');
}

/** 두 태그 목록이 같은 집합인지 봅니다(순서 무시). */
export function sameTags(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((tag) => b.includes(tag));
}

/** 상세의 공개 칸 첫 값입니다. 충돌한 칸은 도트 순 첫 값입니다. */
export function textOf(detail: EntryDetail | undefined, name: string): string {
  const field = detail?.fields.find(
    (f): f is Extract<FieldView, { class: 'text' }> => f.class === 'text' && f.path[0] === name,
  );
  return field?.values[0] ?? '';
}

/** 상세에 값이 있는 비밀 칸인지 봅니다(편집 화면의 "바꾸지 않음" 칸). */
export function hasSecret(detail: EntryDetail | undefined, path: readonly string[]): boolean {
  const key = path.join('/');
  return detail?.fields.some((f) => f.class === 'secret' && f.path.join('/') === key) ?? false;
}

/** 공개 칸의 바뀐 값입니다. 처음 보인 값과 같으면 null(바꾸지 않음)입니다. */
export function changed(initial: string, current: string): string | null {
  return initial === current ? null : current;
}

/** 편집 화면의 환경변수 한 줄입니다. 값은 담지 않습니다(SecretInput). */
export interface EnvRow {
  /** 줄을 가리키는 키(화면 안에서만)입니다. */
  key: number;
  /** 이름 칸의 글자입니다. 이름은 공개입니다(병합의 키). */
  name: string;
  /** 처음 보인 이름입니다. 새 줄은 null입니다. */
  from: string | null;
  /** 충돌한 변수입니다. 고르기 전에는 이름과 값을 바꿀 수 없습니다. */
  conflict: boolean;
}

/** 상세의 환경변수로 편집 줄을 만듭니다(이름 순, Rust가 경로 순으로 줌). */
export function envRows(detail: EntryDetail | undefined): EnvRow[] {
  return (detail?.fields ?? [])
    .filter((f) => f.path[0] === 'env')
    .map((f, key) => ({
      key,
      name: f.path[1] ?? '',
      from: f.path[1] ?? '',
      conflict: f.class === 'secret' && f.conflict !== null,
    }));
}

/**
 * 환경변수 이름 칸마다의 오류: 규칙에 맞지 않음, 겹침, 없음(undefined)입니다. 충돌한 줄은 고를 때까지 이름을 바꿀 수
 * 없어 오류를 두지 않지만 겹침은 셉니다. 이름을 한 번만 세어 칸을 고칠 때마다 줄 수의 제곱을 돌지 않습니다.
 */
export function envNameErrors(rows: readonly EnvRow[]): ('invalid' | 'duplicate' | undefined)[] {
  const counts = new Map<string, number>();
  for (const row of rows) counts.set(row.name, (counts.get(row.name) ?? 0) + 1);
  return rows.map((row) => {
    if (row.conflict) return undefined;
    if (!isEnvName(row.name)) return 'invalid';
    return (counts.get(row.name) ?? 0) > 1 ? 'duplicate' : undefined;
  });
}

/** 새 항목의 종류 순서입니다. */
export const KIND_ORDER: readonly EntryKind[] = ['login', 'env', 'file', 'note'];
