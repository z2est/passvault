import { describe, expect, it } from 'vitest';
import type { Item } from '../protocol.gen';
import { siteLabel, warningFor } from './address';

const site = (
  host: string,
  registrable: string | null,
  scheme: 'http' | 'https' = 'https',
  port: number | null = null,
) => ({
  scheme,
  host,
  registrable,
  port,
});

const item = (overrides: Partial<Item>): Item => ({
  id: '0'.repeat(32),
  title: 'Example',
  username: 'dev@example.com',
  saved: site('example.com', 'example.com'),
  match: 'mismatch',
  reason: 'site',
  copy: { username: true, password: true },
  ...overrides,
});

describe('맨 위 주소', () => {
  it('등록 도메인 앞부분과 등록 도메인으로 나눕니다', () => {
    expect(siteLabel(site('login.examp1e.com', 'examp1e.com'))).toEqual({
      prefix: 'login.',
      strong: 'examp1e.com',
    });
  });

  it('등록 도메인이 없으면 호스트와 포트를 굵게 적습니다', () => {
    expect(siteLabel(site('192.168.0.1', null, 'http', 8080))).toEqual({
      prefix: '',
      strong: '192.168.0.1:8080',
    });
  });
});

describe('경고', () => {
  it('맞는 항목은 경고가 없습니다', () => {
    expect(
      warningFor(item({ match: 'match', reason: null }), site('example.com', 'example.com')),
    ).toBeNull();
  });

  it('다른 사이트는 두 등록 도메인을 적습니다', () => {
    expect(warningFor(item({}), site('login.examp1e.com', 'examp1e.com'))).toEqual({
      kind: 'site',
      saved: 'example.com',
      site: 'examp1e.com',
    });
  });

  it('스킴만 다르면 스킴까지 적습니다', () => {
    expect(
      warningFor(item({ reason: 'scheme' }), site('example.com', 'example.com', 'http')),
    ).toEqual({
      kind: 'site',
      saved: 'https://example.com',
      site: 'http://example.com',
    });
  });

  it('저장된 주소가 없으면 한 문장입니다', () => {
    expect(
      warningFor(item({ reason: 'no_address', saved: null }), site('example.com', 'example.com')),
    ).toEqual({ kind: 'no_address' });
  });

  it('주소를 읽을 수 없는 페이지에서는 저장된 주소만 적습니다', () => {
    expect(warningFor(item({}), null)).toEqual({ kind: 'unreadable', saved: 'example.com' });
  });
});
