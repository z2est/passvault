// 화면 크기 구간 상태입니다.
// 앱 루트의 크기를 ResizeObserver로 재고, 구간 이름을 ui의 setTier로 컴포넌트에 넘깁니다.
// 컴포넌트는 너비 숫자를 비교하지 않고 getTier만 봅니다. 경계는 design/tokens.json의 layout 토큰입니다.
import type { Tier } from '@passvault/ui';
import { layout } from '../../../design/tokens.json';

/** layout 토큰의 px 값입니다. 토큰이 없거나 px가 아니면 앱을 시작하지 않습니다. */
function layoutPx(name: string): number {
  const value = layout.tokens.find((token) => token.name === name)?.value ?? '';
  if (!/^\d+px$/.test(value)) throw new Error(`design/tokens.json의 ${name}을 읽지 못했습니다`);
  return Number.parseInt(value, 10);
}

const BP_MEDIUM = layoutPx('bp-medium');
const BP_WIDE = layoutPx('bp-wide');
const BP_SHORT = layoutPx('bp-short');

/** 너비(CSS px)의 구간입니다. 좁음 ~599, 중간 600~959, 넓음 960~입니다. */
export function tierOf(width: number): Tier {
  if (width >= BP_WIDE) return 'wide';
  if (width >= BP_MEDIUM) return 'medium';
  return 'narrow';
}

/** 높이가 bp-short보다 낮은 "낮은 창"인지 봅니다. */
export function isShort(height: number): boolean {
  return height < BP_SHORT;
}

/** 앱 루트의 크기입니다. 처음 재기 전에는 넓음이고 낮은 창이 아닙니다(데스크톱 기본). */
export class Viewport {
  width = $state(BP_WIDE);
  height = $state(BP_SHORT);
  readonly tier = $derived(tierOf(this.width));
  readonly short = $derived(isShort(this.height));

  /** `element`의 크기를 재기 시작합니다. 돌려준 함수로 멈춥니다($effect의 정리 함수로 씁니다). */
  observe(element: Element): () => void {
    const observer = new ResizeObserver((entries) => {
      const rect = entries.at(-1)?.contentRect;
      if (rect === undefined) return;
      this.width = rect.width;
      this.height = rect.height;
    });
    observer.observe(element);
    return () => observer.disconnect();
  }
}
