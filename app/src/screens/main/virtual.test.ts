import { describe, expect, it } from 'vitest';
import { buildOffsets, keyTarget, scrollToShow, visibleRange } from './virtual';

const even = (count: number, h = 60) => buildOffsets(count, () => h);

describe('목록 가상화 계산', () => {
  it('줄 높이를 더해 위 끝 위치를 만듭니다', () => {
    const offsets = buildOffsets(4, (i) => (i === 1 ? 80 : 60));
    expect([...offsets]).toEqual([0, 60, 140, 200, 260]);
    expect([...buildOffsets(0, () => 60)]).toEqual([0]);
  });

  it('보이는 영역과 앞뒤 여유만 범위에 듭니다', () => {
    const offsets = even(20_000);
    // 맨 위: 영역 900px + 아래 여유 480px.
    expect(visibleRange(offsets, 0, 900, 480)).toEqual({ start: 0, end: 23 });
    // 가운데: 위 여유 480px(여덟 줄)부터 영역 끝 + 여유까지.
    const middle = visibleRange(offsets, 60_000, 900, 480);
    expect(middle).toEqual({ start: 992, end: 1023 });
    // 끝까지 내려도 줄 수를 넘지 않습니다.
    const end = visibleRange(offsets, 20_000 * 60 - 900, 900, 480);
    expect(end.end).toBe(20_000);
    expect(end.end - end.start).toBeLessThan(40);
  });

  it('줄이 없거나 영역이 줄 밖이어도 올바른 범위를 돌려줍니다', () => {
    expect(visibleRange(even(0), 0, 900, 480)).toEqual({ start: 0, end: 0 });
    // 내용보다 아래로 스크롤된 값(거르기로 줄이 줄어든 직후)도 마지막 줄 하나는 남깁니다.
    expect(visibleRange(even(5), 10_000, 900, 0)).toEqual({ start: 4, end: 5 });
    // 영역 높이 0, 여유 0이어도 줄 하나를 그립니다.
    expect(visibleRange(even(5), 120, 0, 0)).toEqual({ start: 2, end: 3 });
  });

  it('줄 높이가 달라도 범위가 맞습니다', () => {
    // 0~2번 줄은 60, 3번 줄은 120, 이후 60: 위 끝 0, 60, 120, 180, 300, 360…
    const offsets = buildOffsets(10, (i) => (i === 3 ? 120 : 60));
    expect(visibleRange(offsets, 200, 100, 0)).toEqual({ start: 3, end: 4 }); // 200~300은 3번 줄(180~300)뿐
    expect(visibleRange(offsets, 200, 150, 0)).toEqual({ start: 3, end: 5 }); // 200~350은 3·4번 줄
  });

  it('줄이 다 보이게 필요한 스크롤을 돌려줍니다', () => {
    const offsets = even(100);
    // 목록 앞에 머리 200px이 있습니다. 5번 줄은 500~560.
    expect(scrollToShow(offsets, 5, 200, 0, 900)).toBeUndefined();
    expect(scrollToShow(offsets, 5, 200, 700, 300)).toBe(500); // 위로 잘림 → 줄 위 끝에 맞춤
    expect(scrollToShow(offsets, 50, 200, 0, 900)).toBe(200 + 3060 - 900); // 아래로 잘림 → 줄 아래 끝에 맞춤
    expect(scrollToShow(offsets, 0, 200, 150, 900)).toBeUndefined(); // 머리가 반쯤 가려진 채여도 줄은 다 보임
    expect(scrollToShow(offsets, 0, 200, 250, 900)).toBe(200); // 목록 맨 위 줄이 잘리면 줄 위 끝(머리 아래)에 맞춤
  });

  it('위·아래·Home·End·페이지 이동은 범위 안에서 멈춥니다', () => {
    expect(keyTarget('ArrowDown', 3, 10, 5)).toBe(4);
    expect(keyTarget('ArrowDown', 9, 10, 5)).toBe(9);
    expect(keyTarget('ArrowUp', 0, 10, 5)).toBe(0);
    expect(keyTarget('PageDown', 8, 10, 5)).toBe(9);
    expect(keyTarget('PageUp', 3, 10, 5)).toBe(0);
    expect(keyTarget('Home', 7, 10, 5)).toBe(0);
    expect(keyTarget('End', 2, 10, 5)).toBe(9);
    expect(keyTarget('a', 2, 10, 5)).toBeUndefined();
    expect(keyTarget('End', 0, 0, 5)).toBeUndefined();
  });
});
