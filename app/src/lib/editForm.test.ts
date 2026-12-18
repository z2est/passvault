// 편집 화면의 순수 함수(태그 나누기, 환경변수 이름 확인, 바뀐 칸)를 봅니다.
import { describe, expect, it } from 'vitest';
import { changed, envNameErrors, parseTags, sameTags, type EnvRow } from './editForm';

const row = (name: string, key: number): EnvRow => ({ key, name, from: null, conflict: false });

describe('편집 칸', () => {
  it('태그는 쉼표로 나누고 앞뒤 공백, 빈 것, 겹친 것을 뺍니다', () => {
    expect(parseTags(' work, , infra ,work,')).toEqual(['work', 'infra']);
    expect(parseTags('')).toEqual([]);
    expect(sameTags(['infra', 'work'], ['work', 'infra'])).toBe(true);
    expect(sameTags(['infra'], ['infra', 'work'])).toBe(false);
  });

  it('환경변수 이름은 core 규칙이고 겹치면 알립니다', () => {
    const rows = [row('API_KEY', 0), row('1BAD', 1), row('API_KEY', 2), row('_ok9', 3)];
    expect(envNameErrors(rows)).toEqual(['duplicate', 'invalid', 'duplicate', undefined]);
    expect(envNameErrors([row('A'.repeat(257), 0)])).toEqual(['invalid']);
    expect(envNameErrors([row('', 0)])).toEqual(['invalid']);
    // 충돌한 줄은 오류를 두지 않지만, 같은 이름의 다른 줄은 겹침입니다.
    const conflict = { ...row('API_KEY', 4), conflict: true };
    expect(envNameErrors([conflict, row('API_KEY', 5)])).toEqual([undefined, 'duplicate']);
  });

  it('처음 보인 값과 같은 공개 칸은 바꾸지 않음(null)입니다', () => {
    expect(changed('GitHub', 'GitHub')).toBeNull();
    expect(changed('GitHub', '')).toBe('');
    expect(changed('', 'Example')).toBe('Example');
  });
});
