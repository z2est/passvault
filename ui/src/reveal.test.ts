import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { REVEAL_MS, RevealController } from './reveal.svelte';

// 창 대신 blur만 흉내 내는 대상입니다.
function fakeWindow() {
  const listeners = new Set<() => void>();
  return {
    addEventListener: (_type: 'blur', listener: () => void) => listeners.add(listener),
    removeEventListener: (_type: 'blur', listener: () => void) => listeners.delete(listener),
    blur: () => listeners.forEach((listener) => listener()),
    count: () => listeners.size,
  };
}

describe('드러낸 값 컨트롤러', () => {
  const hidden: string[] = [];
  beforeEach(() => {
    vi.useFakeTimers();
    hidden.length = 0;
  });
  afterEach(() => vi.useRealTimers());

  const make = () => {
    const win = fakeWindow();
    return { win, reveal: new RevealController((key) => hidden.push(key), win) };
  };

  it('한 번에 한 칸만 드러납니다', () => {
    const { reveal } = make();
    reveal.reveal('a');
    reveal.reveal('b');
    expect(reveal.isRevealed('a')).toBe(false);
    expect(reveal.isRevealed('b')).toBe(true);
    expect(hidden).toEqual(['a']);
  });

  it('30초가 지나면 다시 가립니다', () => {
    const { reveal } = make();
    reveal.reveal('a');
    vi.advanceTimersByTime(REVEAL_MS - 1);
    expect(reveal.isRevealed('a')).toBe(true);
    vi.advanceTimersByTime(1);
    expect(reveal.current).toBeNull();
    expect(hidden).toEqual(['a']);
  });

  it('다른 칸을 드러내면 30초를 새로 잽니다', () => {
    const { reveal } = make();
    reveal.reveal('a');
    vi.advanceTimersByTime(20_000);
    reveal.reveal('b');
    vi.advanceTimersByTime(20_000);
    expect(reveal.isRevealed('b')).toBe(true);
    vi.advanceTimersByTime(10_000);
    expect(reveal.current).toBeNull();
  });

  it('창이 포커스를 잃으면 다시 가립니다', () => {
    const { reveal, win } = make();
    reveal.reveal('a');
    win.blur();
    expect(reveal.current).toBeNull();
    expect(hidden).toEqual(['a']);
  });

  it('화면이 hide를 부르면 가립니다. 드러난 칸이 없으면 아무 일도 없습니다', () => {
    const { reveal } = make();
    reveal.hide();
    expect(hidden).toEqual([]);
    reveal.reveal('a');
    reveal.hide();
    expect(hidden).toEqual(['a']);
  });

  it('toggle은 같은 칸을 다시 누르면 가립니다', () => {
    const { reveal } = make();
    reveal.toggle('a');
    expect(reveal.isRevealed('a')).toBe(true);
    reveal.toggle('a');
    expect(reveal.isRevealed('a')).toBe(false);
  });

  it('destroy는 타이머와 blur 듣기를 거둡니다', () => {
    const { reveal, win } = make();
    reveal.reveal('a');
    reveal.destroy();
    expect(win.count()).toBe(0);
    expect(hidden).toEqual(['a']);
    vi.advanceTimersByTime(REVEAL_MS);
    expect(hidden).toEqual(['a']);
  });
});
