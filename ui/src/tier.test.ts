import { render, screen } from '@testing-library/svelte';
import { describe, expect, it } from 'vitest';
import TierProbe from './components/fixtures/TierProbe.svelte';
import { TIER_KEY, type Tier } from './tier';

const withTier = (tier: Tier) => new Map([[TIER_KEY, () => tier]]);

describe('화면 크기 구간 컨텍스트', () => {
  it('setTier가 없으면 넓음입니다', () => {
    render(TierProbe);
    expect(screen.getByTestId('tier').textContent).toBe('wide');
  });

  it.each(['narrow', 'medium', 'wide'] as const)('%s를 컴포넌트가 읽습니다', (tier) => {
    render(TierProbe, { context: withTier(tier) });
    expect(screen.getByTestId('tier').textContent).toBe(tier);
  });
});
