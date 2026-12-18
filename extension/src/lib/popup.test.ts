// 팝업 흐름 시험입니다. 가짜 호스트(메시지 수준)와 가짜 탭으로 Popup 상태를 움직입니다.
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  CASES,
  fakeTabs,
  fakeTransport,
  type Received,
  type Scenario,
} from '../../tests/support/fakeHost';
import type { Item } from '../protocol.gen';
import { HostClient, lostTransport } from './host';
import { Popup, SEARCH_DELAY_MS } from './popup.svelte';

const clock = { now: () => 1_000_000 };

/** 화면 ID의 가짜 호스트 경우입니다. */
function scenario(name: string): Scenario {
  const chosen = CASES[name];
  if (chosen === undefined) throw new Error(`no case ${name}`);
  return chosen.scenario;
}

/** 목록의 i번째 항목입니다. */
function itemAt(popup: Popup, index: number): Item {
  const item = popup.items[index];
  if (item === undefined) throw new Error(`no item ${index}`);
  return item;
}

async function open(scenario: Scenario, origin: string | null, reread?: () => string | null) {
  const received: Received[] = [];
  const popup = new Popup(
    new HostClient(fakeTransport(scenario, received)),
    fakeTabs(origin, reread),
    clock,
  );
  await popup.start();
  return { popup, received };
}

/** 검색 지연(150ms)을 지나 보낸 검색의 응답까지 받습니다. */
async function settle(): Promise<void> {
  await vi.advanceTimersByTimeAsync(SEARCH_DELAY_MS);
}

afterEach(() => vi.useRealTimers());

describe('팝업을 열 때', () => {
  it('열려 있으면 이 사이트의 항목을 받고 첫 항목을 고릅니다', async () => {
    const { popup, received } = await open(scenario('ext-popup'), 'https://github.com');
    expect(popup.screen).toBe('list');
    expect(popup.items).toHaveLength(2);
    expect(popup.selected).toBe(0);
    expect(received).toEqual([
      { type: 'status' },
      { type: 'site', tabId: 7, origin: 'https://github.com' },
    ]);
    popup.stop();
  });

  it.each([
    ['ext-locked', 'locked'],
    ['ext-offline', 'offline'],
    ['ext-disabled', 'disabled'],
    ['ext-no-host', 'noHost'],
    ['ext-version', 'version'],
  ])('%s는 오브 화면 %s입니다', async (name, orb) => {
    const { popup } = await open(scenario(name), 'https://github.com');
    expect(popup.screen).toBe('orb');
    expect(popup.orb).toBe(orb);
    popup.stop();
  });
});

describe('시작이 실패할 때', () => {
  it('탭을 읽지 못하면 맞출 수 없는 페이지로 보고 계속합니다', async () => {
    const received: Received[] = [];
    const tabs = {
      current: () => Promise.reject(new Error('denied')),
      reread: () => Promise.resolve(null),
    };
    const popup = new Popup(
      new HostClient(fakeTransport(scenario('ext-unsupported'), received)),
      tabs,
      clock,
    );
    await popup.start();
    expect(popup.screen).toBe('list');
    expect(received).toEqual([{ type: 'status' }, { type: 'site', tabId: 0, origin: null }]);
    popup.stop();
  });

  it('시작 중 예외가 나면 앱이 꺼진 화면입니다', async () => {
    const tabs = {
      current: (): Promise<null> => {
        throw new Error('boom');
      },
      reread: () => Promise.resolve(null),
    };
    const popup = new Popup(new HostClient(fakeTransport(scenario('ext-popup'))), tabs, clock);
    await popup.start();
    expect(popup.screen).toBe('orb');
    expect(popup.orb).toBe('offline');
    popup.stop();
  });

  it('포트를 열지 못한 통로는 곧바로 앱을 찾을 수 없음입니다', async () => {
    const popup = new Popup(new HostClient(lostTransport('no_host')), fakeTabs(null), clock);
    await popup.start();
    expect(popup.screen).toBe('orb');
    expect(popup.orb).toBe('noHost');
    popup.stop();
  });
});

describe('복사', () => {
  it('누른 순간 출처가 바뀌었으면 보내지 않고 목록부터 다시 받습니다', async () => {
    let origin = 'https://github.com';
    const { popup, received } = await open(scenario('ext-popup'), origin, () => origin);
    origin = 'https://examp1e.com';
    await popup.copy(itemAt(popup, 0), 'password');
    expect(received.map((r) => r.type)).toEqual(['status', 'site', 'site']);
    expect(received[2]).toEqual({ type: 'site', tabId: 7, origin: 'https://examp1e.com' });
    expect(popup.status).toEqual({ kind: 'siteChanged' });
    popup.stop();
  });

  it('맞는 항목은 남은 초를, 앱 확인이 필요하면 그 버튼을 막고 안내합니다', async () => {
    const copied = await open(scenario('ext-popup'), 'https://github.com');
    await copied.popup.copy(itemAt(copied.popup, 0), 'password');
    expect(copied.popup.status).toEqual({ kind: 'copied', field: 'password', until: 1_027_000 });
    expect(copied.popup.secondsLeft(1_027_000)).toBe(27);
    copied.popup.stop();

    vi.useFakeTimers();
    const confirm = await open(scenario('ext-search'), 'https://examp1e.com');
    confirm.popup.setQuery('exam');
    await settle();
    const item = itemAt(confirm.popup, 0);
    await confirm.popup.copy(item, 'password');
    expect(confirm.popup.confirming).toBe(item.id);
    expect(confirm.popup.status).toEqual({ kind: 'confirmInApp' });
    // 확인을 기다리는 동안 같은 항목을 다시 눌러도 보내지 않습니다.
    await confirm.popup.copy(item, 'password');
    expect(confirm.received.filter((r) => r.type === 'copy')).toHaveLength(1);
    confirm.popup.stop();
  });

  it('요청이 너무 많으면 retryAfter 동안 복사를 막습니다', async () => {
    const { popup, received } = await open(
      { ...scenario('ext-popup'), copy: () => ({ code: 'rate_limited', retryAfter: 12 }) },
      'https://github.com',
    );
    await popup.copy(itemAt(popup, 0), 'username');
    expect(popup.blocked).toBe(true);
    expect(popup.status).toEqual({ kind: 'rateLimited', until: 1_012_000 });
    await popup.copy(itemAt(popup, 0), 'password');
    expect(received.filter((r) => r.type === 'copy')).toHaveLength(1);
    popup.stop();
  });

  it('항목이 없어졌으면 목록을 새로 받고 알립니다', async () => {
    const { popup, received } = await open(
      { ...scenario('ext-popup'), copy: () => ({ code: 'not_found' }) },
      'https://github.com',
    );
    await popup.copy(itemAt(popup, 0), 'password');
    expect(received.map((r) => r.type)).toEqual(['status', 'site', 'copy', 'site']);
    expect(popup.status).toEqual({ kind: 'notFound' });
    popup.stop();
  });

  it('복사 도중 잠기면 오브 화면으로 바꿉니다', async () => {
    const { popup } = await open(
      { ...scenario('ext-popup'), copy: () => ({ code: 'locked' }) },
      'https://github.com',
    );
    await popup.copy(itemAt(popup, 0), 'password');
    expect(popup.screen).toBe('orb');
    expect(popup.orb).toBe('locked');
    popup.stop();
  });

  it('Enter는 맞는 항목에서만 비밀번호를 복사합니다', async () => {
    vi.useFakeTimers();
    const { popup, received } = await open(scenario('ext-search'), 'https://examp1e.com');
    popup.setQuery('exam');
    await settle();
    await popup.enter();
    expect(received.filter((r) => r.type === 'copy')).toHaveLength(0);
    popup.stop();

    const matched = await open(scenario('ext-popup'), 'https://github.com');
    await matched.popup.enter();
    expect(matched.received.at(-1)).toEqual({
      type: 'copy',
      tabId: 7,
      origin: 'https://github.com',
      id: itemAt(matched.popup, 0).id,
      field: 'password',
    });
    matched.popup.stop();
  });
});

describe('검색', () => {
  it('입력을 멈춘 뒤 마지막 검색어만 보내고, 지우면 이 사이트의 항목으로 돌아갑니다', async () => {
    vi.useFakeTimers();
    const { popup, received } = await open(scenario('ext-search-empty'), 'https://github.com');
    popup.setQuery('x');
    popup.setQuery('xy');
    popup.setQuery('xyz');
    await settle();
    expect(received.filter((r) => r.type === 'search')).toEqual([
      { type: 'search', tabId: 7, origin: 'https://github.com', query: 'xyz' },
    ]);
    expect(popup.results).toEqual([]);
    popup.setQuery('');
    expect(popup.results).toBeNull();
    expect(popup.items).toHaveLength(2);
    popup.stop();
  });

  it('위아래로 고른 줄을 옮기고 끝에서 멈춥니다', async () => {
    const { popup } = await open(scenario('ext-popup'), 'https://github.com');
    popup.move(1);
    popup.move(1);
    expect(popup.selected).toBe(1);
    popup.move(-5);
    expect(popup.selected).toBe(0);
    popup.stop();
  });
});

describe('앱 열기', () => {
  it('오브 화면에서 열지 못하면 버튼 아래 한 줄을 보입니다', async () => {
    const { popup } = await open(
      { status: { state: 'locked' }, openApp: { code: 'app_launch_failed' } },
      'https://github.com',
    );
    await popup.openApp();
    expect(popup.launchFailed).toBe(true);
    popup.stop();
  });
});
