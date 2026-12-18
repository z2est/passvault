// 화면 크기 규칙을 공용 컴포넌트에 반영한 것을 확인합니다(글자 크기 200%).
// jsdom은 컴포넌트의 <style>을 적용하지 않으므로 클래스와 스타일 원문으로 확인하고, 실제 높이는 스크린샷으로 봅니다.
import { render, screen } from '@testing-library/svelte';
import { createRawSnippet } from 'svelte';
import { describe, expect, it } from 'vitest';
import { TIER_KEY, type Tier } from '../tier';
import Button from './Button.svelte';
import ButtonSource from './Button.svelte?raw';
import SearchField from './SearchField.svelte';
import SearchFieldSource from './SearchField.svelte?raw';
import SegmentedControlSource from './SegmentedControl.svelte?raw';
import SwitchSource from './Switch.svelte?raw';
import TextFieldSource from './TextField.svelte?raw';
import WordSuggestSource from './WordSuggest.svelte?raw';
import CheckRowSource from './CheckRow.svelte?raw';
import RadioRowSource from './RadioRow.svelte?raw';

const withTier = (tier: Tier) => new Map([[TIER_KEY, () => tier]]);
const text = (value: string) => createRawSnippet(() => ({ render: () => `<span>${value}</span>` }));
const style = (source: string) => /<style>([\s\S]*)<\/style>/.exec(source)?.[1] ?? '';

/** 선언 이름 앞에 `height:`가 오는 줄(min-height, line-height 제외)을 찾습니다. */
const fixedHeights = (source: string) =>
  style(source)
    .split('\n')
    .filter((line) => /^\s*(max-)?height:/.test(line) || /^\s*white-space:\s*nowrap/.test(line));

describe('공용 컴포넌트의 고정 높이와 nowrap', () => {
  // 글자를 담는 곳에는 고정 height와 nowrap이 없습니다. 남은 것은 글자를 담지 않는 장식과 아이콘 버튼입니다.
  it.each([
    ['Button', ButtonSource, ['height: var(--touch-min);']], // 44px 정사각형 아이콘 버튼
    ['TextField', TextFieldSource, ['height: var(--touch-min);', 'height: 4px;', 'height: auto;']], // eye 버튼, 강도 막대
    ['SearchField', SearchFieldSource, []],
    ['SegmentedControl', SegmentedControlSource, []],
    ['Switch', SwitchSource, ['height: 26px;', 'height: 20px;']], // 트랙과 손잡이
    ['CheckRow', CheckRowSource, []],
    ['RadioRow', RadioRowSource, []],
    ['WordSuggest', WordSuggestSource, []],
  ])('%s', (_name, source, allowed) => {
    const found = fixedHeights(source).map((line) => line.trim());
    expect(found.filter((line) => !allowed.includes(line))).toEqual([]);
  });
});

describe('긴 문구', () => {
  it('Button은 줄을 바꾸고 세로로 커질 수 있습니다', () => {
    render(Button, {
      type: 'button',
      variant: 'primary',
      children: text('Copy every variable as a .env file and keep the clipboard clear'),
    });
    expect(style(ButtonSource)).not.toMatch(/white-space:\s*nowrap/);
    expect(style(ButtonSource)).toMatch(/\.desk\s*{[^}]*min-height: var\(--control-desk\)/);
  });
});

describe('데스크톱 큰 버튼', () => {
  it('desk-lg 크기는 클래스가 붙고 중간 구간 규칙(.tall)이 높이를 따로 올리지 않습니다', () => {
    render(Button, {
      props: { type: 'button', variant: 'primary', size: 'desk-lg', children: text('열기') },
      context: withTier('medium'),
    });
    expect(screen.getByRole('button', { name: '열기' }).classList).toContain('desk-lg');
    // 높이가 이미 touch-min이라 올릴 대상이 아닙니다.
    expect(style(ButtonSource)).not.toMatch(/\.tall\.desk-lg/);
  });

  it('아이콘은 18px입니다', () => {
    const { container } = render(Button, {
      props: {
        type: 'button',
        variant: 'primary',
        size: 'desk-lg',
        icon: 'add',
        children: text('새 항목'),
      },
      context: withTier('wide'),
    });
    expect(container.querySelector('svg')?.getAttribute('width')).toBe('18');
  });
});

describe('중간 구간', () => {
  it('Button의 데스크톱 크기는 touch-min 이상으로 올라갑니다', () => {
    for (const size of ['desk', 'row'] as const) {
      render(Button, {
        props: { type: 'button', variant: 'quiet', size, children: text(size) },
        context: withTier('medium'),
      });
      expect(screen.getByRole('button', { name: size }).classList).toContain('tall');
    }
    expect(style(ButtonSource)).toMatch(
      /\.tall\.desk,\s*\.tall\.row\s*{\s*min-height: var\(--touch-min\)/,
    );
  });

  it('넓음에서는 올리지 않습니다', () => {
    render(Button, {
      props: { type: 'button', variant: 'quiet', size: 'desk', children: text('편집') },
      context: withTier('wide'),
    });
    expect(screen.getByRole('button', { name: '편집' }).classList).not.toContain('tall');
  });

  it('SearchField는 중간 구간에서 ⌘K를 빼고 44px로 올립니다', () => {
    const props = { label: '볼트 검색', placeholder: '검색', size: 'desk' as const };
    render(SearchField, { props, context: withTier('medium') });
    expect(screen.queryByText('⌘K')).toBeNull();
    expect(screen.getByRole('searchbox').getAttribute('aria-keyshortcuts')).toBe('Meta+K');
    expect(style(SearchFieldSource)).toMatch(/label\.medium\s*{\s*min-height: var\(--touch-min\)/);
  });
});
