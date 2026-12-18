// 모바일 입력 16px, ListRow·Toast·EmptyState 데스크톱 변형, Button pressed, 클래스 이름 충돌을 확인합니다.
// jsdom은 컴포넌트의 <style>을 적용하지 않으므로 스타일은 원문으로 확인하고, 실제 모양은 스크린샷으로 봅니다.
import { render, screen } from '@testing-library/svelte';
import type { ComponentProps } from 'svelte';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { LOCALE_KEY } from '../i18n/context';
import Button from './Button.svelte';
import EmptyState from './EmptyState.svelte';
import EmptyStateSource from './EmptyState.svelte?raw';
import ListRow from './ListRow.svelte';
import ListRowSource from './ListRow.svelte?raw';
import SearchFieldSource from './SearchField.svelte?raw';
import TextFieldSource from './TextField.svelte?raw';
import tokensCss from '../../../design/tokens.css?raw';
import tokensJson from '../../../design/tokens.json?raw';
import Toast from './Toast.svelte';
import ToastSource from './Toast.svelte?raw';

const context = () => new Map<symbol, unknown>([[LOCALE_KEY, () => 'ko']]);
const style = (source: string) => /<style>([\s\S]*)<\/style>/.exec(source)?.[1] ?? '';

/** `선택자 { 선언 }` 묶음으로 나눕니다. 주석은 지웁니다. */
function rules(source: string): { selector: string; body: string }[] {
  const css = style(source).replace(/\/\*[\s\S]*?\*\//g, '');
  return [...css.matchAll(/([^{}]+)\{([^{}]*)\}/g)].map((m) => ({
    selector: (m[1] ?? '').trim(),
    body: m[2] ?? '',
  }));
}

/** 선택자에 맞는 규칙들의 font-size(px)입니다. */
function fontSizes(source: string, match: (selector: string) => boolean): number[] {
  return rules(source)
    .filter((rule) => match(rule.selector))
    .flatMap((rule) => [...rule.body.matchAll(/(?<![-\w])font-size:\s*(\d+(?:\.\d+)?)px/g)])
    .map((m) => Number(m[1]));
}

describe('모바일 입력 16px', () => {
  // 데스크톱(.desk) 칸을 뺀 입력 칸의 글자는 모두 16px 이상입니다. 모노스페이스 칸도 같습니다.
  it.each([
    ['SearchField', SearchFieldSource],
    ['TextField', TextFieldSource],
  ])('%s의 input 글자는 desk가 아니면 16px 이상입니다', (_name, source) => {
    const sizes = fontSizes(source, (sel) => /\binput\b/.test(sel) && !sel.includes('.desk'));
    expect(sizes.length).toBeGreaterThan(0);
    expect(Math.min(...sizes)).toBeGreaterThanOrEqual(16);
  });

  it('TextField의 모노 칸은 글자 크기를 따로 정하지 않고 모바일 16px을 따릅니다', () => {
    expect(fontSizes(TextFieldSource, (sel) => sel.includes('.mono input'))).toEqual([]);
  });

  it('데스크톱 칸은 14px입니다', () => {
    expect(fontSizes(SearchFieldSource, (sel) => sel === '.desk input')).toEqual([14]);
    expect(fontSizes(TextFieldSource, (sel) => sel === '.desk input')).toEqual([14]);
  });
});

describe('ListRow 데스크톱', () => {
  const desk = { kind: 'login', title: 'GitHub', sub: 'dev@example.com', size: 'desk' } as const;

  it('줄 전체가 버튼이고 복사·충돌 해결 버튼이 없습니다', async () => {
    const onselect = vi.fn();
    const { container } = render(ListRow, {
      props: { ...desk, time: '어제', onselect },
      context: context(),
    });
    expect(screen.getAllByRole('button')).toHaveLength(1);
    expect(container.querySelector('button')?.textContent).toContain('GitHub');
    expect(container.querySelector('button')?.textContent).toContain('어제');
    await userEvent.click(screen.getByRole('button'));
    expect(onselect).toHaveBeenCalledOnce();
  });

  it('열려 있는 줄만 aria-current를 갖습니다', async () => {
    const { rerender } = render(ListRow, {
      props: { ...desk, onselect: () => {} },
      context: context(),
    });
    expect(screen.getByRole('button').getAttribute('aria-current')).toBeNull();
    await rerender({ ...desk, selected: true, onselect: () => {} });
    expect(screen.getByRole('button').getAttribute('aria-current')).toBe('true');
    expect(screen.getByRole('button').classList).toContain('selected');
  });

  it('충돌 배지는 시각 앞에 있고 "충돌 해결" 버튼은 없습니다', () => {
    const { container } = render(ListRow, {
      props: { ...desk, conflict: true, time: '3일 전', onselect: () => {} },
      context: context(),
    });
    const order = [...container.querySelectorAll('.badge, .time')].map((el) => el.textContent);
    expect(order).toEqual(['충돌', '3일 전']);
    expect(screen.queryByRole('button', { name: /충돌 해결/ })).toBeNull();
    // 복사 버튼이 없으므로 "해결하면 복사할 수 있습니다" 대신 보조 문구를 그대로 둡니다.
    expect(screen.getByText('dev@example.com')).toBeTruthy();
  });

  it('데스크톱에서는 copy와 resolve를 받을 수 없습니다(타입)', () => {
    type Props = ComponentProps<typeof ListRow>;
    const action = { label: '복사', onclick: () => {} };
    // @ts-expect-error desk 줄은 copy를 받지 않습니다.
    const withCopy: Props = { ...desk, onselect: () => {}, copy: action };
    // @ts-expect-error desk 줄은 resolve를 받지 않습니다.
    const withResolve: Props = { ...desk, onselect: () => {}, resolve: action };
    expect([withCopy, withResolve]).toHaveLength(2);
  });

  it('스타일: 58px 이상, 14px, radius-md, 열린 줄은 sel-line·raised·600, 줄 사이 2px', () => {
    const css = style(ListRowSource);
    expect(css).toMatch(/\.list-row\.desk\s*{[^}]*min-height: 58px/);
    expect(css).toMatch(/\.list-row\.desk\s*{[^}]*font-size: 14px/);
    expect(css).toMatch(/\.list-row\.desk\s*{[^}]*border-radius: var\(--radius-md\)/);
    expect(css).toMatch(/\.list-row\.selected[^{]*{[^}]*border-color: var\(--sel-line\)/);
    expect(css).toMatch(/\.selected \.title\s*{[^}]*font-weight: 600/);
    expect(css).toMatch(/:global\(\.list-row\.desk \+ \.list-row\.desk\)\s*{[^}]*margin-top: 2px/);
    expect(fontSizes(ListRowSource, (sel) => sel === '.time')).toEqual([12]);
  });

  it('데스크톱의 시각과 배지는 세로 가운데입니다', () => {
    const css = style(ListRowSource);
    expect(css).toMatch(/\.desk \.time,\s*\.desk \.badge\s*{[^}]*align-self: center/);
  });

  it('모바일 복사 버튼은 18px 아이콘입니다', () => {
    const { container } = render(ListRow, {
      props: {
        kind: 'login',
        title: 'GitHub',
        sub: 'dev@example.com',
        copy: { label: 'GitHub 비밀번호 복사', onclick: () => {} },
      },
      context: context(),
    });
    const icon = container.querySelector('button[aria-label="GitHub 비밀번호 복사"] svg');
    expect(icon?.getAttribute('width')).toBe('18');
  });
});

describe('Toast 데스크톱', () => {
  it('desk 클래스가 붙고 스타일은 13px·12px·10px 14px입니다', () => {
    const { container } = render(Toast, {
      props: { name: 'DATABASE_URL', seconds: 27, size: 'desk' },
      context: context(),
    });
    expect(container.querySelector('.toast')?.classList).toContain('desk');
    const css = style(ToastSource);
    expect(css).toMatch(/\.toast\.desk\s*{[^}]*padding: 10px 14px[^}]*font-size: 13px/);
    expect(fontSizes(ToastSource, (sel) => sel === '.desk .time')).toEqual([12]);
  });

  it('모바일은 14px에 남은 시간 13px이고 반경은 둘 다 radius-lg입니다', () => {
    const { container } = render(Toast, {
      props: { name: 'GitHub 비밀번호', seconds: 27 },
      context: context(),
    });
    expect(container.querySelector('.toast')?.classList).not.toContain('desk');
    expect(fontSizes(ToastSource, (sel) => sel === '.toast')).toEqual([14]);
    expect(fontSizes(ToastSource, (sel) => sel === '.time')).toEqual([13]);
    expect(style(ToastSource)).toMatch(/\.toast\s*{[^}]*border-radius: var\(--radius-lg\)/);
  });
});

describe('EmptyState 데스크톱', () => {
  const action = { label: '새 항목', icon: 'add', onclick: () => {} } as const;

  it('버튼이 둘이고 첫째가 새 항목입니다', async () => {
    const onimport = vi.fn();
    render(EmptyState, {
      props: {
        size: 'desk',
        title: '볼트가 비어 있습니다',
        action,
        secondaryAction: { label: '메모장에서 가져오기', onclick: onimport },
      },
      context: context(),
    });
    const buttons = screen.getAllByRole('button');
    expect(buttons.map((b) => b.textContent?.trim())).toEqual(['새 항목', '메모장에서 가져오기']);
    await userEvent.click(screen.getByRole('button', { name: '메모장에서 가져오기' }));
    expect(onimport).toHaveBeenCalledOnce();
  });

  it('오브는 160px입니다', () => {
    const { container } = render(EmptyState, {
      props: { size: 'desk', title: '볼트가 비어 있습니다', action },
      context: context(),
    });
    expect(container.querySelector('img')?.getAttribute('width')).toBe('160');
  });

  it('모바일은 오브 128px에 버튼 하나이고 둘째 버튼을 받을 수 없습니다', () => {
    const { container } = render(EmptyState, {
      props: { title: '볼트가 비어 있습니다', action },
      context: context(),
    });
    expect(container.querySelector('img')?.getAttribute('width')).toBe('128');
    expect(screen.getAllByRole('button')).toHaveLength(1);
    // @ts-expect-error touch 크기는 secondaryAction을 받지 않습니다.
    const bad: ComponentProps<typeof EmptyState> = { title: 't', secondaryAction: action };
    expect(bad).toBeTruthy();
  });

  it('스타일: 제목 22px, 두 버튼은 Button의 데스크톱 큰 버튼이고 52px 덮어쓰기가 없습니다', () => {
    const css = style(EmptyStateSource);
    expect(fontSizes(EmptyStateSource, (sel) => sel === '.desk h2')).toEqual([22]);
    expect(css).not.toMatch(/52px/);
  });

  it('데스크톱의 두 버튼은 desk-lg, 모바일의 버튼은 touch 크기입니다', () => {
    const { unmount } = render(EmptyState, {
      props: {
        size: 'desk',
        title: '볼트가 비어 있습니다',
        action,
        secondaryAction: { label: '메모장에서 가져오기', onclick: () => {} },
      },
      context: context(),
    });
    for (const button of screen.getAllByRole('button')) {
      expect(button.classList).toContain('desk-lg');
    }
    unmount();
    render(EmptyState, { props: { title: '볼트가 비어 있습니다', action }, context: context() });
    expect(screen.getByRole('button').classList).toContain('touch');
  });
});

describe('Button pressed', () => {
  it('pressed를 주면 aria-pressed로 나옵니다', async () => {
    const props = { type: 'button', icon: 'eye', label: '비밀번호 보기' } as const;
    const { rerender } = render(Button, { props: { ...props, pressed: false } });
    const button = screen.getByRole('button', { name: '비밀번호 보기' });
    expect(button.getAttribute('aria-pressed')).toBe('false');
    await rerender({ ...props, pressed: true });
    expect(button.getAttribute('aria-pressed')).toBe('true');
  });

  it('주지 않으면 aria-pressed가 없습니다', () => {
    render(Button, { props: { type: 'button', icon: 'copy', label: '복사' } });
    expect(screen.getByRole('button').hasAttribute('aria-pressed')).toBe(false);
  });
});

describe('컴포넌트 클래스가 tokens.css의 t- 클래스를 쓰지 않음', () => {
  // tokens.css의 글자 스타일 클래스는 전역이라, 컴포넌트가 같은 이름을 쓰면 글자 스타일이 섞여 들어옵니다.
  // 전역 클래스에 `t-` 접두어를 붙였으므로(.t-body, .t-label, .t-code…), 컴포넌트 안에서는 `t-`로
  // 시작하는 클래스 이름을 쓰지 않으면 겹치지 않습니다. 이름마다 겹침을 피하는 대신 접두어 하나로 막습니다.
  // tokens.json의 글자 스타일 이름이 tokens.css의 클래스 이름(t-<이름>)입니다(vitest는 CSS 파일의 내용을 비웁니다).
  const tokens = JSON.parse(tokensJson) as { type: { groups: { styles: { name: string }[] }[] } };
  const tokenClasses = tokens.type.groups.flatMap((group) =>
    group.styles.map((s) => `t-${s.name}`),
  );
  const sources = import.meta.glob(['./*.svelte', './internal/*.svelte', './fixtures/*.svelte'], {
    query: '?raw',
    import: 'default',
    eager: true,
  }) as Record<string, string>;

  /** 스타일의 선택자와 class 속성에 쓴 이름입니다. */
  function usedClasses(source: string): Set<string> {
    const used = new Set<string>();
    const css = style(source).replace(/\/\*[\s\S]*?\*\//g, '');
    for (const m of css.matchAll(/\.([A-Za-z_][\w-]*)/g)) used.add(m[1] ?? '');
    const markup = source.replace(/<style>[\s\S]*<\/style>/, '');
    for (const m of markup.matchAll(/class=(?:"([^"]*)"|\{((?:[^{}]|\{[^{}]*\})*)\})/g)) {
      for (const word of (m[1] ?? m[2] ?? '').matchAll(/[A-Za-z_][\w-]*/g)) used.add(word[0]);
    }
    return used;
  }

  it('tokens.css에서 글자 스타일 클래스를 읽었습니다', () => {
    for (const name of ['t-body', 't-label', 't-code', 't-caption']) {
      expect(tokenClasses).toContain(name);
    }
    // tokens.css에 실제로 그 클래스가 있고, 접두어 없는 옛 이름(.body, .label…)은 없습니다.
    expect(tokensCss.length).toBeGreaterThan(0);
    for (const name of tokenClasses) {
      expect(tokensCss, name).toContain(`.${name} {`);
      expect(tokensCss, name).not.toContain(`\n.${name.slice(2)} {`);
    }
  });

  it('컴포넌트가 읽은 컴포넌트 원문이 있습니다', () => {
    expect(Object.keys(sources).length).toBeGreaterThan(20);
  });

  it.each(Object.entries(sources))('%s', (_path, source) => {
    const clash = [...usedClasses(source)].filter((name) => name.startsWith('t-'));
    expect(clash).toEqual([]);
  });
});
