import { render } from '@testing-library/svelte';
import type { ComponentProps } from 'svelte';
import { describe, expect, it } from 'vitest';
import Icon from './Icon.svelte';
import { iconNames, icons, parseIcon } from './icons';

const html = (props: ComponentProps<typeof Icon>) => render(Icon, { props }).container.innerHTML;

// 고정 색 값: 16진 색, 색 함수, 이름 있는 흔한 색. currentColor와 none만 허용합니다.
const FIXED_COLOR =
  /#[0-9a-f]{3,8}\b|\b(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch|color)\(|\b(?:black|white|gray|grey)\b/i;

describe('아이콘 목록', () => {
  // 파일 수가 다르거나 이름 없는 파일이 있으면 icons.ts를 불러올 때 실패합니다.
  it('design/icons/의 27종을 모두 읽습니다', () => {
    expect(Object.keys(icons).sort()).toEqual([...iconNames].sort());
    expect(iconNames).toHaveLength(27);
  });
});

describe('Icon', () => {
  it.each(iconNames)('%s는 currentColor로 그리고 고정 색이 없습니다', (name) => {
    const body = html({ name });
    expect(body).toContain('stroke="currentColor"');
    expect(body).toContain('fill="none"');
    expect(body).not.toMatch(FIXED_COLOR);
    expect(body).toMatch(/<(path|circle|rect)\b/);
  });

  it('label이 없으면 꾸밈으로 숨깁니다', () => {
    const body = html({ name: 'copy' });
    expect(body).toContain('aria-hidden="true"');
    expect(body).not.toContain('role="img"');
    expect(body).not.toContain('aria-label');
  });

  it('label이 있으면 이름 있는 그림입니다', () => {
    const body = html({ name: 'warning', label: '경고' });
    expect(body).toContain('role="img"');
    expect(body).toContain('aria-label="경고"');
    expect(body).not.toContain('aria-hidden');
  });

  it('size로 크기를 바꿉니다', () => {
    const body = html({ name: 'orb', size: 16 });
    expect(body).toContain('width="16"');
    expect(body).toContain('height="16"');
    expect(body).toContain('viewBox="0 0 20 20"');
  });
});

describe('parseIcon', () => {
  const svg = (inner: string) => `<svg viewBox="0 0 20 20">${inner}</svg>`;

  it('도형의 모양 속성만 받습니다', () => {
    expect(parseIcon('t', svg('<circle cx="1" cy="2" r="3"/>'))).toEqual([
      { tag: 'circle', attrs: { cx: '1', cy: '2', r: '3' } },
    ]);
  });

  it('도형의 색 속성, 다른 요소, 다른 격자를 거부합니다', () => {
    expect(() => parseIcon('t', svg('<path d="M0 0" stroke="#000"/>'))).toThrow('stroke');
    expect(() => parseIcon('t', svg('<g><path d="M0 0"/></g>'))).toThrow();
    expect(() => parseIcon('t', svg('<path d="M0 0" onload="x()"/>'))).toThrow('onload');
    expect(() => parseIcon('t', '<svg viewBox="0 0 24 24"><path d="M0 0"/></svg>')).toThrow();
  });
});
