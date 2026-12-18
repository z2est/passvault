// 앱 시작 흐름과 화면 크기 구간 상태를 확인합니다.
import { render, screen, waitFor } from '@testing-library/svelte';
import { flushSync } from 'svelte';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import App from './App.svelte';
import { installFakeResizeObserver, resize } from './lib/fixtures/resizeObserver';
import type { AppStatus, Backend, ExtensionEvents } from './lib/ipc';
import { createFakeBackend } from '../tests/support/fakeBackend';

function backendWith(
  result: Promise<AppStatus>,
): Backend & ExtensionEvents & { appStatus: ReturnType<typeof vi.fn> } {
  return { ...createFakeBackend({ appStatus: 'none' }), appStatus: vi.fn(() => result) };
}

const layout = () => document.querySelector('.launch');

describe('앱 시작', () => {
  beforeEach(installFakeResizeObserver);

  it('스플래시는 머리 표시와 오브만 두고 제목이 없습니다', () => {
    render(App, { backend: backendWith(new Promise(() => {})), locale: 'ko' });
    expect(screen.getByText('PassVault')).toBeTruthy();
    expect(document.querySelectorAll('img')).toHaveLength(1);
    expect(screen.queryByRole('heading')).toBeNull();
  });

  it.each([
    ['none', 'ko', '이 기기에 볼트가 없습니다'],
    ['locked', 'ko', '볼트가 잠겨 있습니다'],
    ['none', 'en', 'No vault on this device'],
    ['locked', 'en', 'Vault is locked'],
  ] as const)('볼트 %s, %s → %s', async (vault, locale, title) => {
    const backend = backendWith(Promise.resolve({ vault }));
    render(App, { backend, locale });
    expect(await screen.findByRole('heading', { name: title })).toBeTruthy();
    expect(backend.appStatus).toHaveBeenCalledTimes(1);
  });

  it('상태를 묻지 못하면 스플래시에 머뭅니다', async () => {
    const backend = backendWith(Promise.reject(new Error('vault_folder_failed')));
    render(App, { backend, locale: 'ko' });
    await waitFor(() => expect(backend.appStatus).toHaveBeenCalled());
    await Promise.resolve();
    expect(screen.queryByRole('heading')).toBeNull();
  });
});

describe('화면 크기 구간', () => {
  beforeEach(installFakeResizeObserver);

  it('구간이 바뀌어도 화면과 그 요소를 버리지 않습니다', async () => {
    const backend = backendWith(Promise.resolve({ vault: 'locked' }));
    render(App, { backend, locale: 'ko' });
    const heading = await screen.findByRole('heading', { name: '볼트가 잠겨 있습니다' });

    const seen: string[] = [];
    for (const [width, height] of [
      [390, 844],
      [673, 841],
      [1280, 900],
      [720, 480],
      [390, 500],
    ] as const) {
      resize(width, height);
      flushSync();
      seen.push(layout()?.className.match(/\b(side|center|narrow|bare)\b/)?.[1] ?? '');
      // 같은 요소가 그대로 있습니다(다시 만들지 않음).
      expect(screen.getByRole('heading')).toBe(heading);
    }
    expect(seen).toEqual(['narrow', 'center', 'side', 'side', 'bare']);
    expect(backend.appStatus).toHaveBeenCalledTimes(1);
  });

  it('낮은 창의 오브 지름은 창 높이와 같고, 좁은 낮은 창에는 오브가 없습니다', () => {
    render(App, { backend: backendWith(new Promise(() => {})), locale: 'ko' });
    resize(720, 480);
    flushSync();
    const orb = () => document.querySelector('.orb img');
    expect(orb()?.getAttribute('width')).toBe('480');
    resize(390, 500);
    flushSync();
    expect(orb()).toBeNull();
  });
});
