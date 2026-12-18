// 보이는 줄만 그리는 목록(ItemList)의 동작을 확인합니다. jsdom에는 레이아웃이 없어 보이는 높이를 모르므로
// 기본 높이(virtual.ts FALLBACK_VIEWPORT)로 그립니다. 실제 레이아웃(줄 높이 측정, 스크롤 위치, 전체 높이)은
// app/tests/visual/list-virtual.pw.ts가 봅니다.
import { messages } from '@passvault/ui';
import { render, screen, waitFor, within } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { flushSync } from 'svelte';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { FAKE_NOW, fakeVault } from '../../../tests/support/fakeVault';
import { installFakeResizeObserver } from '../../lib/fixtures/resizeObserver';
import ItemListHost from '../../lib/fixtures/ItemListHost.svelte';

const ITEMS = fakeVault('large-2000', 'ko').map((entry) => entry.item);

function setup(extra: { selectedId?: string; onselect?: (id: string) => void } = {}) {
  const scroller = document.createElement('div');
  document.body.append(scroller);
  const onselect = extra.onselect ?? vi.fn();
  const view = render(ItemListHost, {
    locale: 'ko',
    t: messages.ko,
    items: ITEMS,
    scroller,
    selectedId: extra.selectedId,
    query: '',
    clock: () => FAKE_NOW,
    onselect,
  });
  return { scroller, onselect, view, user: userEvent.setup() };
}

const rows = () => screen.getAllByRole('listitem');
const titleOf = (row: HTMLElement) => row.querySelector('.title')?.textContent?.trim();

describe('보이는 줄만 그리는 목록', () => {
  beforeEach(installFakeResizeObserver);

  it('2천 개 중 수십 줄만 그리고, 줄마다 전체 개수와 순서를 알립니다', () => {
    setup();
    expect(screen.getByRole('list')).toBeTruthy();
    expect(rows().length).toBeGreaterThan(10);
    expect(rows().length).toBeLessThan(40);
    const first = rows()[0] as HTMLElement;
    expect(titleOf(first)).toBe('item 00000');
    expect(first.getAttribute('aria-setsize')).toBe('2000');
    expect(first.getAttribute('aria-posinset')).toBe('1');
    expect(rows()[3]?.getAttribute('aria-posinset')).toBe('4');
  });

  it('탭 정지는 한 줄뿐입니다(고른 항목이 없으면 첫 줄, 있으면 그 줄)', () => {
    setup();
    const stops = () => screen.getAllByRole('button').filter((b) => b.tabIndex === 0);
    expect(stops()).toHaveLength(1);
    expect(titleOf(stops()[0]?.closest('[role=listitem]') as HTMLElement)).toBe('item 00000');
  });

  it('위·아래·Home·End 키가 초점을 옮기고 그 줄을 그립니다', async () => {
    const { user, scroller } = setup();
    const buttons = () => within(screen.getByRole('list')).getAllByRole('button');
    buttons()[0]?.focus();
    await user.keyboard('{ArrowDown}{ArrowDown}');
    expect(document.activeElement?.textContent).toContain('item 00002');
    await user.keyboard('{ArrowUp}');
    expect(document.activeElement?.textContent).toContain('item 00001');
    await user.keyboard('{ArrowUp}{ArrowUp}');
    expect(document.activeElement?.textContent).toContain('item 00000');

    await user.keyboard('{End}');
    await waitFor(() => expect(document.activeElement?.textContent).toContain('item 01999'));
    expect(scroller.scrollTop).toBeGreaterThan(0);
    expect(rows().length).toBeLessThan(60);
    const last = document.activeElement?.closest('[role=listitem]');
    expect(last?.getAttribute('aria-posinset')).toBe('2000');
    // 움직인 줄이 탭 정지가 됩니다.
    expect(screen.getAllByRole('button').filter((b) => b.tabIndex === 0)).toHaveLength(1);
    expect((document.activeElement as HTMLElement).tabIndex).toBe(0);

    await user.keyboard('{Home}');
    await waitFor(() => expect(document.activeElement?.textContent).toContain('item 00000'));
    expect(scroller.scrollTop).toBe(0);
    await user.keyboard('{PageDown}');
    await waitFor(() => expect(document.activeElement?.textContent).toContain('item 00017'));
  });

  it('키로 초점만 옮기고, Enter로 눌러야 항목을 엽니다', async () => {
    const { user, onselect } = setup();
    within(screen.getByRole('list')).getAllByRole('button')[0]?.focus();
    await user.keyboard('{ArrowDown}');
    expect(onselect).not.toHaveBeenCalled();
    await user.keyboard('{Enter}');
    expect(onselect).toHaveBeenCalledWith(ITEMS[1]?.id);
  });

  it('고른 항목이 멀리 있으면 그 줄이 보이게 스크롤합니다', async () => {
    const { scroller, view } = setup();
    expect(scroller.scrollTop).toBe(0);
    await view.rerender({ selectedId: ITEMS[1500]?.id });
    flushSync();
    await waitFor(() => expect(scroller.scrollTop).toBeGreaterThan(0));
    const current = screen.getByRole('button', { current: true });
    expect(current.textContent).toContain('item 01500');
    expect(rows().length).toBeLessThan(60);
  });
});
