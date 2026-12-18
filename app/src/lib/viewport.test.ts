import { flushSync } from 'svelte';
import { beforeEach, describe, expect, it } from 'vitest';
import { installFakeResizeObserver, observerCount, resize } from './fixtures/resizeObserver';
import { isShort, tierOf, Viewport } from './viewport.svelte';

describe('구간 경계(design/tokens.json layout)', () => {
  it.each([
    [320, 'narrow'],
    [599.5, 'narrow'],
    [600, 'medium'],
    [959, 'medium'],
    [960, 'wide'],
    [2560, 'wide'],
  ] as const)('너비 %d → %s', (width, tier) => {
    expect(tierOf(width)).toBe(tier);
  });

  it('높이 540 미만이 낮은 창입니다', () => {
    expect(isShort(539)).toBe(true);
    expect(isShort(540)).toBe(false);
  });
});

describe('Viewport', () => {
  beforeEach(installFakeResizeObserver);

  it('처음에는 넓음이고 낮은 창이 아닙니다', () => {
    const viewport = new Viewport();
    expect(viewport.tier).toBe('wide');
    expect(viewport.short).toBe(false);
  });

  it('관찰한 요소의 크기로 구간을 바꾸고, 정리 함수로 멈춥니다', () => {
    const viewport = new Viewport();
    const stop = viewport.observe(document.createElement('div'));
    resize(720, 480);
    flushSync();
    expect([viewport.tier, viewport.short]).toEqual(['medium', true]);
    resize(390, 844);
    flushSync();
    expect([viewport.tier, viewport.short]).toEqual(['narrow', false]);
    stop();
    expect(observerCount()).toBe(0);
  });
});
