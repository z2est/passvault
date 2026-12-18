// 바로잡은 모양을 고정합니다. jsdom은 컴포넌트의 <style>을 적용하지 않으므로 원문으로 확인합니다.
import { describe, expect, it } from 'vitest';
import tokensJson from '../../../design/tokens.json?raw';
import ButtonSource from './Button.svelte?raw';
import ConflictOptionsSource from './internal/ConflictOptions.svelte?raw';
import EmptyStateSource from './EmptyState.svelte?raw';
import ListRowSource from './ListRow.svelte?raw';
import NavItemSource from './NavItem.svelte?raw';
import RecoveryWordsSource from './RecoveryWords.svelte?raw';
import SecretRowSource from './SecretRow.svelte?raw';
import ToastSource from './Toast.svelte?raw';

const style = (source: string) => /<style>([\s\S]*)<\/style>/.exec(source)?.[1] ?? '';

/** `선택자 { 선언 }` 묶음에서 선택자가 정확히 같은 규칙의 선언 부분입니다. 주석은 지웁니다. */
function rule(source: string, selector: string): string {
  const css = style(source).replace(/\/\*[\s\S]*?\*\//g, '');
  const found = [...css.matchAll(/([^{}]+)\{([^{}]*)\}/g)].find(
    (m) => (m[1] ?? '').trim() === selector,
  );
  if (found === undefined) throw new Error(`규칙이 없습니다: ${selector}`);
  return found[2] ?? '';
}

const textStyles = (
  JSON.parse(tokensJson) as {
    type: { groups: { styles: { name: string; lineHeight: string }[] }[] };
  }
).type.groups.flatMap((g) => g.styles);

/** tokens.json 글자 스타일의 줄 높이입니다. */
function lineHeight(name: string): string {
  const style = textStyles.find((s) => s.name === name);
  if (style === undefined) throw new Error(`글자 스타일이 없습니다: ${name}`);
  return style.lineHeight;
}

describe('Toast', () => {
  it('데스크톱은 간격 space-3, 내용이 높이를 정합니다', () => {
    const desk = rule(ToastSource, '.toast.desk');
    expect(desk).toMatch(/gap: var\(--space-3\)/);
    expect(desk).toMatch(/min-height: 0/);
  });

  it('남은 시간은 첫 줄 높이에 두고 줄 높이는 caption·label 토큰입니다', () => {
    expect(rule(ToastSource, '.time')).toMatch(/align-self: flex-start/);
    expect(rule(ToastSource, '.time')).toMatch(/line-height: 18px/);
    expect(rule(ToastSource, '.desk .time')).toMatch(/line-height: 16px/);
    expect(lineHeight('label')).toBe('18px');
  });

  it('모바일은 한 줄일 때 46px이 되도록 위아래 space-3입니다', () => {
    expect(rule(ToastSource, '.toast')).toMatch(/padding: var\(--space-3\) 14px/);
    expect(rule(ToastSource, '.toast')).toMatch(/min-height: 46px/);
  });
});

describe('SecretRow', () => {
  it('기기별 값 줄도 50px이고, 줄이 구분선까지 포함한 행 높이를 채웁니다', () => {
    // 기기별 줄은 SecretRow와 DetailField가 함께 쓰는 ConflictOptions입니다.
    expect(rule(ConflictOptionsSource, '.option')).toMatch(/min-height: 50px/);
    expect(rule(SecretRowSource, '.secret')).toMatch(/min-height: var\(--row\)/);
    expect(rule(SecretRowSource, '.secret')).toMatch(/--row: 50px/);
    expect(rule(SecretRowSource, '.line')).toMatch(/flex: 1 0 auto/);
    expect(rule(SecretRowSource, '.compact')).toMatch(/--row: 56px/);
    expect(rule(SecretRowSource, '.conflicted > .line')).toMatch(
      /min-height: calc\(var\(--row\) - 1px\)/,
    );
  });
});

describe('RecoveryWords', () => {
  it('번호와 단어는 바탕선을 맞추고 번호 상자가 줄을 키우지 않습니다', () => {
    expect(rule(RecoveryWordsSource, 'li')).toMatch(/align-items: baseline/);
    expect(rule(RecoveryWordsSource, 'li')).toMatch(/min-height: 34px/);
    expect(rule(RecoveryWordsSource, '.n')).toMatch(/line-height: 32px/);
  });
});

describe('Button 데스크톱 큰 버튼', () => {
  it('높이 44px, 좌우 space-5, radius-md, 14px이고 아이콘 쪽만 14px입니다', () => {
    const big = rule(ButtonSource, '.desk-lg');
    expect(big).toMatch(/min-height: var\(--touch-min\)/);
    expect(big).toMatch(/padding: 9px var\(--space-5\)/);
    expect(big).toMatch(/border-radius: var\(--radius-md\)/);
    expect(big).toMatch(/font-size: 14px/);
    expect(rule(ButtonSource, '.desk-lg:has(> :global(svg))')).toMatch(
      /padding-inline: 14px var\(--space-5\)/,
    );
  });

  it('primary는 테두리가 없습니다', () => {
    expect(rule(ButtonSource, '.desk-lg.primary')).toMatch(/border-width: 0/);
  });

  it('EmptyState는 화면별 버튼 스타일 없이 이 크기를 씁니다', () => {
    expect(style(EmptyStateSource)).not.toMatch(/:global\(button/);
  });
});

describe('12px 글자는 caption 줄 높이(16px)입니다', () => {
  it('ListRow 시각·배지, NavItem 개수', () => {
    expect(lineHeight('caption')).toBe('16px');
    expect(rule(ListRowSource, '.time')).toMatch(/line-height: 16px/);
    expect(rule(ListRowSource, '.badge')).toMatch(/line-height: 16px/);
    expect(rule(NavItemSource, '.count')).toMatch(/line-height: 16px/);
  });
});
