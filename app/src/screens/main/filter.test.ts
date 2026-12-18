// 사이드바 태그는 이름 순(글자 코드 순)입니다.
import { describe, expect, it } from 'vitest';
import type { ListItem } from '../../lib/ipc';
import { allTags } from './filter';

function item(tags: string[]): ListItem {
  return {
    id: tags.join(','),
    kind: 'note',
    title: 't',
    username: null,
    url: null,
    fileName: null,
    fileSize: null,
    envCount: 0,
    tags,
    updatedAt: null,
    conflict: false,
  };
}

describe('allTags', () => {
  it('항목 순서와 상관없이 이름 순이고 중복이 없습니다', () => {
    expect(allTags([item(['work', 'infra']), item(['personal', 'infra']), item(['api'])])).toEqual([
      'api',
      'infra',
      'personal',
      'work',
    ]);
  });

  it('글자 코드 순이라 대문자가 소문자보다 앞입니다', () => {
    expect(allTags([item(['beta', 'Zed', 'alpha'])])).toEqual(['Zed', 'alpha', 'beta']);
  });
});
