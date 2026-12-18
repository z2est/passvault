import { describe, expect, it } from 'vitest';
import { resolveTheme, startTheme, type SystemThemeQuery } from './theme';

function fakeSystem(matches: boolean) {
  const listeners = new Set<() => void>();
  const query = {
    matches,
    addEventListener: (_type: string, listener: () => void) => listeners.add(listener),
    removeEventListener: (_type: string, listener: () => void) => listeners.delete(listener),
  };
  return {
    query: query as unknown as SystemThemeQuery,
    listeners,
    change(next: boolean) {
      query.matches = next;
      for (const listener of listeners) listener();
    },
  };
}

describe('resolveTheme', () => {
  it('시스템 설정을 따릅니다', () => {
    expect(resolveTheme('system', true)).toBe('light');
    expect(resolveTheme('system', false)).toBe('dark');
  });

  it('고른 값이 시스템 설정보다 앞섭니다', () => {
    expect(resolveTheme('dark', true)).toBe('dark');
    expect(resolveTheme('light', false)).toBe('light');
  });
});

describe('startTheme', () => {
  it('시작할 때 data-theme를 적고 시스템 설정이 바뀌면 다시 적습니다', () => {
    const root = { dataset: {} as DOMStringMap };
    const system = fakeSystem(false);
    startTheme('system', root, system.query);
    expect(root.dataset['theme']).toBe('dark');
    system.change(true);
    expect(root.dataset['theme']).toBe('light');
  });

  it('고른 값이 있으면 시스템 설정이 바뀌어도 그대로이고, system으로 돌리면 다시 따릅니다', () => {
    const root = { dataset: {} as DOMStringMap };
    const system = fakeSystem(true);
    const theme = startTheme('dark', root, system.query);
    expect(root.dataset['theme']).toBe('dark');
    system.change(false);
    system.change(true);
    expect(root.dataset['theme']).toBe('dark');
    theme.setPreference('system');
    expect(root.dataset['theme']).toBe('light');
  });

  it('stop 뒤에는 듣지 않습니다', () => {
    const root = { dataset: {} as DOMStringMap };
    const system = fakeSystem(false);
    startTheme('system', root, system.query).stop();
    expect(system.listeners.size).toBe(0);
  });
});
