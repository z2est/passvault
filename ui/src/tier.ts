// 화면 크기 구간(좁음·중간·넓음)을 컴포넌트에 알려 주는 통로입니다.
// 실제 너비 판정(ResizeObserver)은 앱 루트가 하고 setTier로 넘깁니다. 컴포넌트는 너비 숫자를 비교하지 않고
// 이 값만 봅니다. 구간 경계는 design/tokens.json의 layout 토큰(bp-medium, bp-wide)입니다.
import { getContext, hasContext, setContext } from 'svelte';

export type Tier = 'narrow' | 'medium' | 'wide';

/** 테스트가 컴포넌트에 구간을 넘길 때만 씁니다. 진입 파일에서 내보내지 않습니다. */
export const TIER_KEY = Symbol('passvault.tier');

/** 앱 루트가 한 번 부릅니다. 함수로 넘기므로 창 너비가 바뀌면 컴포넌트 모양도 바로 바뀝니다. */
export function setTier(tier: () => Tier): void {
  setContext(TIER_KEY, tier);
}

/** 컴포넌트 초기화 중에 부릅니다. setTier가 없으면 넓음입니다(데스크톱 기본). */
export function getTier(): () => Tier {
  return hasContext(TIER_KEY) ? getContext<() => Tier>(TIER_KEY) : () => 'wide';
}
