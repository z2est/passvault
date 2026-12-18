// 메인 화면의 거르기(사이드바의 종류·충돌·태그)와 개수입니다. 목록은 Rust가 준 공개 정보뿐입니다.
import type { Messages } from '@passvault/ui';
import type { EntryKind, ListItem } from '../../lib/ipc';

export type Filter =
  | { type: 'all' }
  | { type: 'kind'; kind: EntryKind }
  | { type: 'conflicts' }
  | { type: 'tag'; tag: string };

export function matchesFilter(item: ListItem, filter: Filter): boolean {
  switch (filter.type) {
    case 'all':
      return true;
    case 'kind':
      return item.kind === filter.kind;
    case 'conflicts':
      return item.conflict;
    case 'tag':
      return item.tags.includes(filter.tag);
  }
}

export function countItems(items: ListItem[]) {
  const kinds: Record<EntryKind, number> = { login: 0, env: 0, file: 0, note: 0 };
  let conflicts = 0;
  for (const item of items) {
    if (item.kind !== null) kinds[item.kind] += 1;
    if (item.conflict) conflicts += 1;
  }
  return { all: items.length, kinds, conflicts };
}

/** 모든 항목의 태그(중복 없이, 글자 코드 순)입니다. 태그는 OR-Set이라 입력 순서가 없습니다. */
export function allTags(items: ListItem[]): string[] {
  return [...new Set(items.flatMap((item) => item.tags))].sort();
}

/** 지금 거르기의 항목 수입니다(중간 구간 탐색 버튼). 태그만 목록에서 셉니다. */
export function countFor(
  filter: Filter,
  counts: ReturnType<typeof countItems>,
  items: ListItem[],
): number {
  switch (filter.type) {
    case 'all':
      return counts.all;
    case 'kind':
      return counts.kinds[filter.kind];
    case 'conflicts':
      return counts.conflicts;
    case 'tag':
      return items.filter((item) => item.tags.includes(filter.tag)).length;
  }
}

/** 지금 거르기의 이름입니다(중간 구간 탐색 버튼). */
export function filterName(filter: Filter, t: Messages['main']): string {
  switch (filter.type) {
    case 'all':
      return t.all;
    case 'kind':
      return t.kinds[filter.kind];
    case 'conflicts':
      return t.needsResolving;
    case 'tag':
      return t.tag(filter.tag);
  }
}
