// 메인 화면의 표시 문구(시각, 파일 크기, 칸 이름표)를 확인합니다.
import { messages } from '@passvault/ui';
import { describe, expect, it } from 'vitest';
import { classifyWhen, fieldLabel, fileSizeText, whenText } from './format';

/** 2026-12-10 목요일 10시(기기 시간대), 가짜 백엔드의 FAKE_NOW와 같습니다. */
const NOW = new Date(2026, 11, 10, 10).getTime();
const at = (month: number, day: number, year = 2026) =>
  Math.floor(new Date(year, month - 1, day, 15).getTime() / 1000);

describe('수정 시각', () => {
  it('오늘, 어제, N일 전, 지난주(월요일 시작), 날짜로 나눕니다', () => {
    const ko = (seconds: number) => whenText(messages.ko.main, classifyWhen(seconds, NOW));
    const en = (seconds: number) => whenText(messages.en.main, classifyWhen(seconds, NOW));
    expect(ko(at(12, 10))).toBe('오늘');
    expect(ko(at(12, 11))).toBe('오늘');
    expect(ko(at(12, 9))).toBe('어제');
    expect(ko(at(12, 7))).toBe('3일 전');
    expect(ko(at(12, 4))).toBe('6일 전');
    expect(ko(at(12, 2))).toBe('지난주');
    expect(ko(at(11, 30))).toBe('지난주');
    expect(ko(at(11, 28))).toBe('11월 28일');
    expect(ko(at(11, 28, 2025))).toBe('2025년 11월 28일');
    expect(en(at(12, 9))).toBe('Yesterday');
    expect(en(at(12, 2))).toBe('Last week');
    expect(en(at(11, 28))).toBe('Nov 28');
  });

  it('문장 안에서는 영어를 소문자로 씁니다', () => {
    const edited = (locale: 'ko' | 'en', seconds: number) =>
      messages[locale].main.edited(
        whenText(messages[locale].main, classifyWhen(seconds, NOW), true),
      );
    expect(edited('ko', at(12, 9))).toBe('어제 수정');
    expect(edited('en', at(12, 9))).toBe('Edited yesterday');
    expect(edited('en', at(11, 28))).toBe('Edited Nov 28');
  });
});

describe('파일 크기', () => {
  it('10 미만은 소수 한 자리, 그 위는 정수이고 10진수가 아니면 적지 않습니다', () => {
    expect(fileSizeText('96')).toBe('96 B');
    expect(fileSizeText('2355')).toBe('2.3 KB');
    expect(fileSizeText('3174')).toBe('3.1 KB');
    expect(fileSizeText('14336')).toBe('14 KB');
    expect(fileSizeText('5242880')).toBe('5 MB');
    expect(fileSizeText('012')).toBe('');
    expect(fileSizeText('1e3')).toBe('');
    expect(fileSizeText(null)).toBe('');
  });
});

describe('칸 이름표', () => {
  it('환경변수는 변수 이름, 추가 칸은 번호입니다', () => {
    const t = messages.ko.main;
    const extras = ['b'.repeat(32), 'a'.repeat(32)];
    expect(fieldLabel(t, ['env', 'API_KEY'], extras)).toBe('API_KEY');
    expect(fieldLabel(t, ['extra', 'a'.repeat(32), 'value'], extras)).toBe('추가 칸 2 값');
    expect(fieldLabel(t, ['password'], extras)).toBe('비밀번호');
  });
});
