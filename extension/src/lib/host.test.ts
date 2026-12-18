import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Request } from '../protocol.gen';
import { HostClient, readOk, REPLY_TIMEOUT_MS, type LostReason, type Transport } from './host';

/** 보낸 요청을 모으고, 시험이 응답을 직접 넣는 통로입니다. */
function manual() {
  const sent: Request[] = [];
  let message: (m: unknown) => void = () => undefined;
  let disconnect: (r: LostReason) => void = () => undefined;
  const transport: Transport = {
    post: (m) => sent.push(m),
    onMessage: (l) => (message = l),
    onDisconnect: (l) => (disconnect = l),
  };
  return {
    sent,
    transport,
    message: (m: unknown) => message(m),
    disconnect: (r: LostReason) => disconnect(r),
  };
}

const ITEM = {
  id: '0'.repeat(31) + '1',
  title: 'GitHub',
  username: 'dev@example.com',
  saved: { scheme: 'https', host: 'github.com', registrable: 'github.com', port: null },
  match: 'match',
  reason: null,
  copy: { username: true, password: true },
};

afterEach(() => vi.useRealTimers());

describe('HostClient', () => {
  it('요청에 1부터 커지는 id와 판 1을 붙이고, 같은 id의 응답으로 끝냅니다', async () => {
    const host = manual();
    const client = new HostClient(host.transport);
    const first = client.status();
    const second = client.search(7, 'https://github.com', 'git');
    expect(host.sent).toEqual([
      { v: 1, id: 1, req: { type: 'status' } },
      {
        v: 1,
        id: 2,
        req: { type: 'search', tabId: 7, origin: 'https://github.com', query: 'git' },
      },
    ]);
    host.message({ v: 1, id: 2, ok: { items: [ITEM], more: false } });
    host.message({ v: 1, id: 1, err: { code: 'locked' } });
    expect(await second).toEqual({ ok: { items: [ITEM], more: false } });
    expect(await first).toEqual({ err: { code: 'locked' } });
  });

  it('모양이 맞지 않는 응답은 internal입니다', async () => {
    const host = manual();
    const client = new HostClient(host.transport);
    const reply = client.site(7, 'https://github.com');
    // 모르는 필드(비밀값처럼 보이는 칸)가 붙은 항목은 받지 않습니다.
    host.message({
      v: 1,
      id: 1,
      ok: { site: null, items: [{ ...ITEM, password: 'test-secret-0001' }], more: false },
    });
    expect(await reply).toEqual({ err: { code: 'internal' } });
  });

  it('판이 다르거나 ok와 err가 함께 오거나 모르는 오류 코드는 버립니다', async () => {
    vi.useFakeTimers();
    const host = manual();
    const client = new HostClient(host.transport);
    const reply = client.status();
    host.message({ v: 2, id: 1, ok: { state: 'unlocked' } });
    host.message({ v: 1, id: 1, ok: { state: 'unlocked' }, err: { code: 'locked' } });
    host.message({ v: 1, id: 1, err: { code: 'teapot' } });
    host.message('not json object');
    vi.advanceTimersByTime(REPLY_TIMEOUT_MS);
    expect(await reply).toEqual({ err: { code: 'internal' } });
  });

  it('retryAfter는 rate_limited에만, 1 이상으로 옵니다', async () => {
    const host = manual();
    const client = new HostClient(host.transport);
    const reply = client.copy(7, null, ITEM.id, 'password');
    host.message({ v: 1, id: 1, err: { code: 'rate_limited', retryAfter: 0 } });
    host.message({ v: 1, id: 1, err: { code: 'rate_limited' } });
    host.message({ v: 1, id: 1, err: { code: 'locked', retryAfter: 5 } });
    host.message({ v: 1, id: 1, err: { code: 'rate_limited', retryAfter: 12 } });
    expect(await reply).toEqual({ err: { code: 'rate_limited', retryAfter: 12 } });
  });

  it('끊기면 기다리던 요청과 그 뒤 요청이 모두 끊김으로 끝납니다', async () => {
    const host = manual();
    const client = new HostClient(host.transport);
    const pending = client.status();
    host.disconnect('no_host');
    expect(await pending).toEqual({ lost: 'no_host' });
    expect(await client.openApp()).toEqual({ lost: 'no_host' });
  });
});

describe('readOk', () => {
  it('목록 상한(이 사이트 50, 검색 20)을 넘으면 받지 않습니다', () => {
    const items = (n: number) => Array.from({ length: n }, () => ITEM);
    expect(readOk('site', { site: null, items: items(50), more: true })).not.toBeNull();
    expect(readOk('site', { site: null, items: items(51), more: true })).toBeNull();
    expect(readOk('search', { items: items(20), more: true })).not.toBeNull();
    expect(readOk('search', { items: items(21), more: true })).toBeNull();
  });

  it('맞는 항목에 까닭이 있거나 맞지 않는 항목에 까닭이 없으면 받지 않습니다', () => {
    expect(readOk('search', { items: [{ ...ITEM, reason: 'site' }], more: false })).toBeNull();
    expect(readOk('search', { items: [{ ...ITEM, match: 'mismatch' }], more: false })).toBeNull();
  });

  it('복사 응답은 copied와 남은 초, 또는 confirm_in_app뿐입니다', () => {
    expect(readOk('copy', { result: 'copied', seconds: 30 })).toEqual({
      result: 'copied',
      seconds: 30,
    });
    expect(readOk('copy', { result: 'confirm_in_app' })).toEqual({ result: 'confirm_in_app' });
    expect(readOk('copy', { result: 'copied', seconds: 30, value: 'test-secret-0001' })).toBeNull();
    expect(readOk('copy', { result: 'copied' })).toBeNull();
    // 비우기 시간은 보안 설정 범위(10~300초)입니다.
    expect(readOk('copy', { result: 'copied', seconds: 9 })).toBeNull();
    expect(readOk('copy', { result: 'copied', seconds: 301 })).toBeNull();
  });
});
