// 편집 화면(desktop-edit, -env, -note, -file)의 항목입니다(테스트 전용). 수정 시각은
// "어제"(FAKE_NOW 기준)입니다. 비밀 칸은 경로만 있습니다(편집 화면은 기존 비밀값을 받지 않음).
import type { EntryDetail, FieldView } from '../../src/lib/ipc';
import { FAKE_NOW, hexId } from '../support/fakeVault';

export const EDIT_CASES = ['login', 'env', 'note', 'file'] as const;
export type EditCase = (typeof EDIT_CASES)[number];

export function isEditCase(value: unknown): value is EditCase {
  return EDIT_CASES.includes(value as EditCase);
}

const yesterday = Math.floor(FAKE_NOW / 1000) - 24 * 60 * 60;
const text = (name: string, value: string): FieldView => ({
  class: 'text',
  path: [name],
  values: [value],
  conflict: null,
});
const secret = (...path: string[]): FieldView => ({ class: 'secret', path, conflict: null });

export function editDetail(editCase: EditCase, locale: 'ko' | 'en'): EntryDetail {
  const base = { id: hexId(1), updatedAt: yesterday, conflict: false, fileName: null };
  switch (editCase) {
    case 'login':
      return {
        ...base,
        kind: 'login',
        title: 'GitHub',
        tags: ['infra', 'work'],
        fields: [
          secret('notes'),
          secret('password'),
          text('title', 'GitHub'),
          text('url', 'github.com'),
          text('username', 'dev@example.com'),
        ],
      };
    case 'env':
      return {
        ...base,
        kind: 'env',
        title: 'api-server / production',
        tags: ['infra', 'work'],
        fields: [
          secret('env', 'API_KEY'),
          secret('env', 'DATABASE_URL'),
          secret('env', 'JWT_SECRET'),
          secret('env', 'REDIS_URL'),
          text('title', 'api-server / production'),
        ],
      };
    case 'note': {
      const title = locale === 'ko' ? '공유기 관리자' : 'Router admin';
      return {
        ...base,
        kind: 'note',
        title,
        tags: ['personal'],
        fields: [secret('notes'), text('title', title)],
      };
    }
    case 'file':
      return {
        ...base,
        kind: 'file',
        title: 'gcp-service-account.json',
        fileName: 'gcp-service-account.json',
        tags: ['infra'],
        fields: [
          { class: 'file', path: ['file'], unreadable: false },
          text('file_name', 'gcp-service-account.json'),
          text('file_size', '2355'),
          text('title', 'gcp-service-account.json'),
        ],
      };
  }
}
