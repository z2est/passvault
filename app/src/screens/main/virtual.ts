// 보이는 줄만 그리는 목록의 계산입니다(목록 가상화). DOM을 모르는 순수 함수라 따로 시험합니다.
// 줄 높이는 줄마다 다를 수 있습니다(제목이 두 줄이 되거나 글자가 커지면 ListRow가 늘어남).
// 그려 본 줄은 잰 높이를, 아직 그리지 않은 줄은 어림값(ROW_ESTIMATE)을 씁니다.

/** 어림 줄 높이입니다. ListRow(desk) 최소 높이 58px과 줄 사이 2px입니다. */
export const ROW_ESTIMATE = 60;
/** 보이는 영역 위아래로 더 그리는 높이(px)입니다. 빠르게 내려도 빈 곳이 보이지 않게 줄 여덟 개쯤입니다. */
export const OVERSCAN_PX = 480;
/** 영역 높이를 아직 모를 때(처음 그릴 때, 레이아웃이 없는 테스트) 쓰는 높이입니다. */
export const FALLBACK_VIEWPORT = 1080;

/** 줄 i의 위 끝 위치(px)입니다. offsets[count]는 전체 높이입니다. 길이는 count + 1입니다. */
export function buildOffsets(count: number, heightAt: (index: number) => number): Float64Array {
  const offsets = new Float64Array(count + 1);
  for (let i = 0; i < count; i += 1) offsets[i + 1] = (offsets[i] ?? 0) + heightAt(i);
  return offsets;
}

/** offsets[i] >= value인 가장 작은 i입니다(없으면 offsets.length). */
function lowerBound(offsets: Float64Array, value: number): number {
  let low = 0;
  let high = offsets.length;
  while (low < high) {
    const mid = (low + high) >>> 1;
    if ((offsets[mid] ?? 0) < value) low = mid + 1;
    else high = mid;
  }
  return low;
}

/**
 * 그릴 줄의 범위 [start, end)입니다. top은 목록 위 끝에서 보이는 영역 위 끝까지의 거리, height는 보이는 영역 높이입니다.
 * 영역 위아래로 overscan만큼 더 포함합니다. 줄이 없으면 빈 범위입니다.
 */
export function visibleRange(
  offsets: Float64Array,
  top: number,
  height: number,
  overscan: number,
): { start: number; end: number } {
  const count = offsets.length - 1;
  if (count <= 0) return { start: 0, end: 0 };
  // 아래 끝이 영역 위(− overscan)보다 아래인 첫 줄부터, 위 끝이 영역 아래(+ overscan)에 닿는 줄 앞까지입니다.
  const first = lowerBound(offsets, top - overscan + 1) - 1;
  const last = lowerBound(offsets, top + height + overscan);
  const start = Math.min(Math.max(first, 0), count - 1);
  const end = Math.min(Math.max(last, start + 1), count);
  return { start, end };
}

/**
 * 줄 index가 영역 안에 다 보이게 하려면 스크롤을 얼마로 둘지 돌려줍니다. 이미 다 보이면 undefined입니다.
 * listTop은 스크롤 내용 맨 위에서 목록 위 끝까지의 거리입니다(목록 앞의 머리·알림 높이).
 */
export function scrollToShow(
  offsets: Float64Array,
  index: number,
  listTop: number,
  scrollTop: number,
  viewport: number,
): number | undefined {
  const top = listTop + (offsets[index] ?? 0);
  const bottom = listTop + (offsets[index + 1] ?? 0);
  if (top < scrollTop) return Math.max(0, top);
  if (bottom > scrollTop + viewport) return Math.max(0, bottom - viewport);
  return undefined;
}

/** 키로 옮길 줄입니다. 해당하는 키가 아니면 undefined입니다. pageRows는 PageUp·PageDown이 건너뛰는 줄 수입니다. */
export function keyTarget(
  key: string,
  current: number,
  count: number,
  pageRows: number,
): number | undefined {
  if (count <= 0) return undefined;
  const last = count - 1;
  const clamp = (n: number) => Math.min(Math.max(n, 0), last);
  switch (key) {
    case 'ArrowDown':
      return clamp(current + 1);
    case 'ArrowUp':
      return clamp(current - 1);
    case 'PageDown':
      return clamp(current + pageRows);
    case 'PageUp':
      return clamp(current - pageRows);
    case 'Home':
      return 0;
    case 'End':
      return last;
    default:
      return undefined;
  }
}
