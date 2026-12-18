// 메인 화면의 표시 문구를 만듭니다(시각, 파일 크기, 칸 이름표). 값은 Rust가 준 공개 정보뿐입니다.
import type { Messages } from '@passvault/ui';
import type { ListItem } from './ipc';

const DAY_MS = 86_400_000;

function startOfDay(ms: number): Date {
  const date = new Date(ms);
  date.setHours(0, 0, 0, 0);
  return date;
}

/** 두 날의 달력 날짜 차이(일)입니다. 일광 절약 시간의 23·25시간 날도 하루로 셉니다. */
function dayDiff(from: Date, to: Date): number {
  return Math.round((to.getTime() - from.getTime()) / DAY_MS);
}

export type When =
  | { kind: 'today' }
  | { kind: 'yesterday' }
  | { kind: 'days'; n: number }
  | { kind: 'lastWeek' }
  | { kind: 'date'; date: Date; sameYear: boolean };

/**
 * 수정 시각(유닉스 초)을 사람이 읽는 말로 나눕니다.
 * 오늘(미래 포함) → 어제 → 2~6일 전 → 지난주(월요일 시작) → 날짜입니다.
 */
export function classifyWhen(seconds: number, now: number): When {
  const day = startOfDay(seconds * 1000);
  const today = startOfDay(now);
  const diff = dayDiff(day, today);
  if (diff <= 0) return { kind: 'today' };
  if (diff === 1) return { kind: 'yesterday' };
  if (diff <= 6) return { kind: 'days', n: diff };
  const weekStart = new Date(today);
  weekStart.setDate(today.getDate() - ((today.getDay() + 6) % 7));
  const lastWeekStart = new Date(weekStart);
  lastWeekStart.setDate(weekStart.getDate() - 7);
  if (day >= lastWeekStart && day < weekStart) return { kind: 'lastWeek' };
  return { kind: 'date', date: day, sameYear: day.getFullYear() === today.getFullYear() };
}

/** 목록의 시각("어제") 또는 문장 안의 시각("yesterday")입니다. */
export function whenText(t: Messages['main'], when: When, inline = false): string {
  const words = inline ? t.whenInline : t.when;
  switch (when.kind) {
    case 'today':
      return words.today;
    case 'yesterday':
      return words.yesterday;
    case 'days':
      return words.daysAgo(when.n);
    case 'lastWeek':
      return words.lastWeek;
    case 'date':
      return t.date(when.date, when.sameYear);
  }
}

/**
 * 파일 크기(바이트 10진수 문자열)를 "2.3 KB"처럼 적습니다. 10 미만은 소수 한 자리, 그 위는 정수입니다. 10진수가
 * 아니면 적지 않습니다(crdt `paths::file_size`: 이 칸은 검사하지 않는 표시용 값).
 */
export function fileSizeText(size: string | null): string {
  if (size === null || !/^(0|[1-9]\d{0,15})$/.test(size)) return '';
  let value = Number(size);
  if (value < 1024) return `${value} B`;
  for (const unit of ['KB', 'MB', 'GB']) {
    value /= 1024;
    if (value < 1024 || unit === 'GB') {
      const shown = value < 10 ? Math.round(value * 10) / 10 : Math.round(value);
      return `${shown} ${unit}`;
    }
  }
  return '';
}

/** 목록 줄의 보조 문구 한 가지입니다. 로그인은 아이디, 환경변수는 변수 수, 파일은 크기, 메모는 태그입니다. */
export function listSub(messages: Messages, item: ListItem): string {
  switch (item.kind) {
    case 'login':
      return item.username ?? item.url ?? '';
    case 'env':
      return messages.count.variables(item.envCount);
    case 'file':
      return fileSizeText(item.fileSize);
    default:
      return item.tags.map(messages.main.tag).join(' ');
  }
}

/** 목록과 상세의 제목입니다. 제목이 없으면 파일 이름, 그것도 없으면 "제목 없음"입니다. */
export function titleText(
  messages: Messages,
  item: { title: string | null; fileName: string | null },
): string {
  return item.title ?? item.fileName ?? messages.main.untitled;
}

/**
 * 칸 경로의 이름표입니다. 추가 칸은 이름도 비밀이라 번호로 적습니다(`extras`는 추가 칸 ID 순서). inline이면 문장 안의
 * 이름("Show password")입니다.
 */
export function fieldLabel(
  t: Messages['main'],
  path: string[],
  extras: string[],
  inline = false,
): string {
  const names = inline ? t.fieldInline : t.field;
  const [head, second, third] = path;
  if (head === 'env') return second ?? '';
  if (head === 'extra') {
    const n = extras.indexOf(second ?? '') + 1;
    return third === 'name' ? names.extraName(n) : names.extraValue(n);
  }
  switch (head) {
    case 'username':
      return names.username;
    case 'password':
      return names.password;
    case 'url':
      return names.url;
    case 'notes':
      return names.notes;
    case 'title':
      return names.title;
    case 'file_name':
      return names.fileName;
    case 'file_size':
      return names.fileSize;
    default:
      return names.file;
  }
}

/** 상세·편집 머리의 보조 줄("어제 수정")입니다. 수정 시각이 없으면 undefined입니다. */
export function editedText(
  t: Messages['main'],
  updatedAt: number | null,
  now: number,
): string | undefined {
  return updatedAt === null ? undefined : t.edited(whenText(t, classifyWhen(updatedAt, now), true));
}

/** 메모리(MiB)를 "1 GiB"처럼 적습니다. 1024의 배수가 아니면 MiB입니다. */
export function memoryText(mib: number): string {
  return mib % 1024 === 0 ? `${mib / 1024} GiB` : `${mib} MiB`;
}
