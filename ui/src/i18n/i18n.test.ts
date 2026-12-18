import { describe, expect, it } from 'vitest';
import { messages } from './index';

describe('문구', () => {
  it('개수가 들어가는 문구는 매개변수로 만듭니다', () => {
    expect(messages.ko.count.variables(6)).toBe('변수 6개');
    expect(messages.en.count.variables(6)).toBe('6 variables');
    expect(messages.en.count.variables(1)).toBe('1 variable');
  });

  it('이름이 들어가는 문구는 매개변수로 만듭니다', () => {
    expect(messages.ko.label.showValue('DATABASE_URL')).toBe('DATABASE_URL 값 보기');
    expect(messages.en.label.showValue('DATABASE_URL')).toBe('Show DATABASE_URL value');
  });
});

describe('목적격 조사', () => {
  it('받침에 따라 을과 를을 고릅니다', () => {
    expect(messages.ko.toast.copied('GitHub 비밀번호')).toBe('GitHub 비밀번호를 복사했습니다');
    expect(messages.ko.toast.copied('DATABASE_URL')).toBe('DATABASE_URL을 복사했습니다');
    expect(messages.ko.toast.copied('API_KEY')).toBe('API_KEY를 복사했습니다');
    expect(messages.ko.toast.copied('아이디')).toBe('아이디를 복사했습니다');
    expect(messages.ko.toast.copied('메모')).toBe('메모를 복사했습니다');
    expect(messages.ko.toast.copied('JWT_SECRET 값')).toBe('JWT_SECRET 값을 복사했습니다');
    expect(messages.ko.toast.copiedByExtension('GitHub 비밀번호')).toBe(
      '확장 요청으로 GitHub 비밀번호를 복사했습니다',
    );
  });

  it('시간이 들어가는 문구는 매개변수로 만듭니다', () => {
    expect(messages.ko.toast.clearsIn(27)).toBe('27초 뒤 삭제');
    expect(messages.en.toast.clearsIn(27)).toBe('Clears in 27s');
    expect(messages.ko.conflict.needsChoice(2)).toBe('값 2개 · 선택 필요');
    expect(messages.en.conflict.needsChoice(2)).toBe('2 values · choose one');
  });
});

describe('메인 화면 문구', () => {
  it('검색 결과 없음은 와·과를 고르고, 기기 수는 셉니다', () => {
    expect(messages.ko.main.empty.noMatch('api')).toBe("'api'와 일치하는 항목이 없습니다");
    expect(messages.ko.main.empty.noMatch('깃헙')).toBe("'깃헙'과 일치하는 항목이 없습니다");
    expect(messages.en.main.empty.noMatch('api')).toBe('No items match ‘api’');
    expect(messages.ko.main.banner.what('API_KEY', 2)).toBe(
      'API_KEY를 기기 두 대에서 각각 수정했습니다.',
    );
    expect(messages.ko.main.banner.what('API_KEY', 5)).toBe(
      'API_KEY를 기기 5대에서 각각 수정했습니다.',
    );
    expect(messages.en.main.banner.what('API_KEY', 2)).toBe('API_KEY was edited on two devices.');
    expect(messages.ko.main.lockLabel(9, 42)).toBe('지금 잠그기, 9분 42초 뒤 자동 잠금');
    expect(messages.ko.main.remaining(9, 2)).toBe('9:02');
  });
});
