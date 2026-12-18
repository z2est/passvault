// 표시와 알림 컴포넌트 12종의 aria와 동작입니다.
import { fireEvent, render, screen, within } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { LOCALE_KEY } from '../i18n/context';
import type { Locale } from '../i18n/index';
import { REVEAL_MS } from '../reveal.svelte';
import { TIER_KEY, type Tier } from '../tier';
import AppIcon from './AppIcon.svelte';
import Banner from './Banner.svelte';
import DetailField from './DetailField.svelte';
import ConflictHost from './fixtures/ConflictHost.svelte';
import DialogHost from './fixtures/DialogHost.svelte';
import SecretHost from './fixtures/SecretHost.svelte';
import ListRow from './ListRow.svelte';
import NavItem from './NavItem.svelte';
import Notice from './Notice.svelte';
import Orb from './Orb.svelte';
import RecoveryWords from './RecoveryWords.svelte';
import Toast from './Toast.svelte';

const context = (lang: Locale = 'ko', tier: Tier = 'wide') =>
  new Map<symbol, unknown>([
    [LOCALE_KEY, () => lang],
    [TIER_KEY, () => tier],
  ]);

describe('Orb와 AppIcon', () => {
  it('40px 이상은 이미지이고 있는 파일만 srcset에 씁니다', () => {
    const { container } = render(Orb, { props: { size: 96 }, context: context() });
    const img = container.querySelector('img');
    expect(img?.getAttribute('srcset')).toMatch(/orb-320.*320w, .*orb-720.*720w$/);
    expect(img?.getAttribute('srcset')).not.toContain('1600');
    expect(img?.getAttribute('alt')).toBe('');
  });

  it('40px 미만은 이미지 없이 선 아이콘이고, 유일한 브랜드 표시일 때만 이름을 붙입니다', () => {
    const { container } = render(Orb, {
      props: { size: 20, wordmark: true },
      context: context(),
    });
    expect(container.querySelector('img')).toBeNull();
    expect(container.querySelector('svg')?.getAttribute('aria-hidden')).toBe('true');
    expect(screen.getByText('PassVault')).toBeTruthy();
  });

  it('brand일 때만 대체 문구가 붙습니다', () => {
    render(Orb, { props: { size: 240, brand: true }, context: context() });
    expect(screen.getByRole('img', { name: 'PassVault 오브' })).toBeTruthy();
  });

  it('앱 아이콘은 테마별 이름을 갖고 장식이면 숨깁니다', () => {
    render(AppIcon, { props: { theme: 'light' }, context: context('en') });
    expect(screen.getByRole('img', { name: 'PassVault app icon, light' })).toBeTruthy();
    const { container } = render(AppIcon, {
      props: { theme: 'dark', size: 48, decorative: true },
      context: context(),
    });
    expect(container.querySelector('img')?.getAttribute('alt')).toBe('');
  });
});

describe('ListRow', () => {
  it('복사 버튼의 이름은 무엇을 복사하는지입니다', async () => {
    const onclick = vi.fn();
    render(ListRow, {
      props: {
        kind: 'login',
        title: 'GitHub',
        sub: 'dev@example.com',
        copy: { label: 'GitHub 비밀번호 복사', onclick },
      },
      context: context(),
    });
    await userEvent.click(screen.getByRole('button', { name: 'GitHub 비밀번호 복사' }));
    expect(onclick).toHaveBeenCalledOnce();
  });

  it('충돌한 줄은 배지와 "충돌 해결"만 있고 복사 버튼이 없습니다', async () => {
    const resolve = vi.fn();
    render(ListRow, {
      props: {
        kind: 'env',
        title: 'api-server / production',
        sub: '변수 6개',
        conflict: true,
        resolve: { label: 'api-server / production 충돌 해결', onclick: resolve },
      },
      context: context(),
    });
    expect(screen.getByText('충돌')).toBeTruthy();
    expect(screen.getByText('충돌을 해결하면 복사할 수 있습니다')).toBeTruthy();
    expect(screen.queryByText('변수 6개')).toBeNull();
    expect(screen.queryByRole('button', { name: /복사$/ })).toBeNull();
    await userEvent.click(
      screen.getByRole('button', { name: 'api-server / production 충돌 해결' }),
    );
    expect(resolve).toHaveBeenCalledOnce();
  });

  it('검색어는 굵게 하고 밑줄을 긋는 mark로 감쌉니다(대소문자 무시)', () => {
    const { container } = render(ListRow, {
      props: { kind: 'login', title: 'GitHub', sub: 'dev@example.com', query: 'git' },
      context: context(),
    });
    const marks = [...container.querySelectorAll('mark')].map((mark) => mark.textContent);
    expect(marks).toEqual(['Git']);
  });

  it('desk 줄은 눌러 선택하고 시각을 보입니다', async () => {
    const onselect = vi.fn();
    render(ListRow, {
      props: { kind: 'file', title: 'a.json', sub: '2 KB', size: 'desk', time: '어제', onselect },
      context: context(),
    });
    expect(screen.getByText('어제')).toBeTruthy();
    await userEvent.click(screen.getByRole('button', { name: /a\.json/ }));
    expect(onselect).toHaveBeenCalledOnce();
  });
});

describe('SecretRow와 DetailField', () => {
  beforeEach(() => vi.useFakeTimers({ shouldAdvanceTime: true }));
  afterEach(() => vi.useRealTimers());

  const rows = (tier: Tier = 'wide', props: { recording?: boolean } = {}) =>
    render(SecretHost, { props, context: context('ko', tier) });
  const SECRET = 'postgres://user:hunter2-A@db.example.com/app';

  it('보기를 누른 줄 하나만 드러나고 다른 줄을 누르면 앞의 줄은 가립니다', async () => {
    rows();
    await fireEvent.click(screen.getByRole('button', { name: 'DATABASE_URL 값 보기' }));
    expect(screen.getByText(SECRET)).toBeTruthy();
    await fireEvent.click(screen.getByRole('button', { name: 'JWT_SECRET 값 보기' }));
    expect(screen.queryByText(SECRET)).toBeNull();
    expect(screen.getByText('jwt-secret-value-B')).toBeTruthy();
    // SecretRow와 DetailField가 같은 컨트롤러를 씁니다.
    await fireEvent.click(screen.getByRole('button', { name: '비밀번호 보기' }));
    expect(screen.queryByText('jwt-secret-value-B')).toBeNull();
    expect(screen.getByText('pa55-word-C')).toBeTruthy();
  });

  it('30초 뒤와 창이 포커스를 잃으면 다시 가립니다', async () => {
    rows();
    await fireEvent.click(screen.getByRole('button', { name: 'DATABASE_URL 값 보기' }));
    await vi.advanceTimersByTimeAsync(REVEAL_MS);
    expect(screen.queryByText(SECRET)).toBeNull();

    await fireEvent.click(screen.getByRole('button', { name: 'DATABASE_URL 값 보기' }));
    expect(screen.getByText(SECRET)).toBeTruthy();
    window.dispatchEvent(new Event('blur'));
    await vi.advanceTimersByTimeAsync(0);
    expect(screen.queryByText(SECRET)).toBeNull();
  });

  it('드러낸 줄은 눌러서 다시 가릴 수 있고 버튼 이름은 값이 아닌 이름입니다', async () => {
    rows();
    await fireEvent.click(screen.getByRole('button', { name: 'DATABASE_URL 값 보기' }));
    expect(screen.getByText(SECRET)).toBeTruthy();
    // 드러난 동안 버튼의 이름과 글자가 함께 "가리기"로 바뀝니다.
    const hide = screen.getByRole('button', { name: 'DATABASE_URL 값 가리기' });
    expect(hide.textContent?.trim()).toBe('가리기');
    await fireEvent.click(hide);
    expect(screen.queryByText(SECRET)).toBeNull();
    expect(screen.getByRole('button', { name: 'DATABASE_URL 값 보기' })).toBeTruthy();
  });

  it('녹화 중이면 보기가 비활성이고 값이 가려지며 복사는 동작합니다', async () => {
    const oncopy = vi.fn();
    const { rerender } = render(SecretHost, {
      props: { oncopy },
      context: context(),
    });
    await fireEvent.click(screen.getByRole('button', { name: 'DATABASE_URL 값 보기' }));
    expect(screen.getByText(SECRET)).toBeTruthy();

    await rerender({ oncopy, recording: true });
    await vi.advanceTimersByTimeAsync(0);
    expect(screen.queryByText(SECRET)).toBeNull();
    for (const name of ['DATABASE_URL 값 보기', '비밀번호 보기']) {
      const eye = screen.getByRole('button', { name });
      expect(eye.getAttribute('aria-disabled')).toBe('true');
      await fireEvent.click(eye);
    }
    expect(screen.queryByText(SECRET)).toBeNull();

    await fireEvent.click(screen.getByRole('button', { name: 'DATABASE_URL 값 복사' }));
    await fireEvent.click(screen.getByRole('button', { name: '비밀번호 복사' }));
    expect(oncopy.mock.calls).toEqual([['DATABASE_URL'], ['password']]);
  });

  it('구간에 따라 SecretRow 버튼 모양이 바뀝니다', () => {
    const wide = rows('wide');
    expect(screen.getByRole('button', { name: 'DATABASE_URL 값 보기' }).textContent?.trim()).toBe(
      '보기',
    );
    expect(screen.getByRole('button', { name: 'DATABASE_URL 값 복사' }).textContent?.trim()).toBe(
      '복사',
    );
    wide.unmount();

    for (const tier of ['medium', 'narrow'] as const) {
      const view = rows(tier);
      const eye = screen.getByRole('button', { name: 'DATABASE_URL 값 보기' });
      expect(eye.textContent?.trim()).toBe('');
      expect(eye.querySelector('svg')).toBeTruthy();
      expect(screen.getByRole('button', { name: 'DATABASE_URL 값 복사' }).textContent?.trim()).toBe(
        '',
      );
      view.unmount();
    }
  });

  it('DetailField는 공개 정보에 복사만, 태그에는 버튼이 없습니다', () => {
    rows();
    const user = screen.getByText('아이디').parentElement?.parentElement as HTMLElement;
    expect(
      within(user)
        .getAllByRole('button')
        .map((b) => b.getAttribute('aria-label')),
    ).toEqual(['아이디 복사']);
    const tags = screen.getByText('태그').parentElement?.parentElement as HTMLElement;
    expect(within(tags).queryAllByRole('button')).toHaveLength(0);
  });

  it('중간 구간의 DetailField 바탕 표시가 붙습니다', () => {
    const { container } = render(DetailField, {
      props: { id: 'u', label: '아이디', value: 'dev@example.com' },
      context: context('ko', 'medium'),
    });
    expect(container.querySelector('.detail-field.medium')).toBeTruthy();
  });

  it.each(['wide', 'medium', 'narrow'] as const)(
    '충돌한 SecretRow는 %s 구간에서도 보기와 복사 버튼이 없어 oncopy가 불릴 수 없습니다',
    async (tier) => {
      const oncopy = vi.fn();
      const onpick = vi.fn();
      render(ConflictHost, { props: { onpick, oncopy }, context: context('ko', tier) });
      expect(screen.queryByRole('button', { name: 'API_KEY 값 보기' })).toBeNull();
      expect(screen.queryByRole('button', { name: 'API_KEY 값 복사' })).toBeNull();
      // 남는 버튼은 기기별 "이 값 사용"뿐이고 눌러도 복사 이벤트는 없습니다.
      const buttons = screen.getAllByRole('button').map((b) => b.getAttribute('aria-label'));
      expect(buttons).toEqual(['dev의 MacBook Pro 값 사용', 'dev의 iPhone 값 사용']);
      await userEvent.click(screen.getByRole('button', { name: 'dev의 iPhone 값 사용' }));
      expect(onpick).toHaveBeenCalledWith('iphone');
      expect(oncopy).not.toHaveBeenCalled();
    },
  );

  it('충돌한 SecretRow는 기기별 줄과 "이 값 사용"을 보이고 고른 줄을 알립니다', async () => {
    const onpick = vi.fn();
    render(ConflictHost, { props: { onpick }, context: context() });
    expect(screen.getByText('값 2개 · 선택 필요')).toBeTruthy();
    expect(screen.getByText('sk_live_••••••••4f2a')).toBeTruthy();
    await userEvent.click(screen.getByRole('button', { name: 'dev의 iPhone 값 사용' }));
    expect(onpick).toHaveBeenCalledWith('iphone');
  });

  it('비밀값이 DOM 속성과 aria-label에 들어가지 않고 console에도 남지 않습니다', async () => {
    const spies = (['log', 'info', 'warn', 'error', 'debug'] as const).map((method) =>
      vi.spyOn(console, method),
    );
    const { container } = rows();
    await fireEvent.click(screen.getByRole('button', { name: 'DATABASE_URL 값 보기' }));
    await fireEvent.click(screen.getByRole('button', { name: '비밀번호 보기' }));
    expect(screen.getByText('pa55-word-C')).toBeTruthy();
    const leaks = [...container.querySelectorAll('*')].flatMap((element) =>
      [...element.attributes]
        .filter((attribute) => /hunter2|jwt-secret|pa55-word/.test(attribute.value))
        .map((attribute) => `${element.tagName}[${attribute.name}]`),
    );
    expect(leaks).toEqual([]);
    for (const spy of spies) expect(spy).not.toHaveBeenCalled();
    expect(Object.keys(localStorage)).toEqual([]);
    spies.forEach((spy) => spy.mockRestore());
  });

  it('컴포넌트가 클립보드 API를 부르지 않습니다', async () => {
    const writeText = vi.fn();
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    rows();
    await fireEvent.click(screen.getByRole('button', { name: 'DATABASE_URL 값 복사' }));
    expect(writeText).not.toHaveBeenCalled();
  });
});

describe('RecoveryWords', () => {
  const words = Array.from({ length: 24 }, (_, i) => `word${i + 1}`);

  it('24개를 번호 순서대로 보여 줍니다', () => {
    render(RecoveryWords, { props: { words }, context: context() });
    const list = screen.getByRole('list', { name: '복구 키 24단어' });
    const items = within(list).getAllByRole('listitem');
    expect(items).toHaveLength(24);
    expect(items.map((item) => item.textContent)).toEqual(words.map((w, i) => `${i + 1} ${w}`));
  });

  it('복사·저장·QR 동작이 없습니다', () => {
    render(RecoveryWords, { props: { words }, context: context() });
    expect(screen.queryAllByRole('button')).toHaveLength(0);
    expect(screen.queryAllByRole('link')).toHaveLength(0);
  });

  it('녹화 중이면 단어를 가립니다', () => {
    render(RecoveryWords, { props: { words, recording: true }, context: context() });
    expect(screen.queryByText('word1')).toBeNull();
  });

  it('단어가 DOM 속성에 들어가지 않습니다', () => {
    const { container } = render(RecoveryWords, { props: { words }, context: context() });
    const leaks = [...container.querySelectorAll('*')].filter((element) =>
      [...element.attributes].some((attribute) => /word\d/.test(attribute.value)),
    );
    expect(leaks).toHaveLength(0);
  });
});

describe('Banner, Notice, Toast', () => {
  it('Banner는 role=status이고 문장마다 줄을 바꿉니다', () => {
    render(Banner, {
      props: { role: 'status', what: 'API_KEY를 수정했습니다.', safe: '두 값 모두 보관 중입니다.' },
      context: context(),
    });
    const banner = screen.getByRole('status');
    expect(banner.textContent).toContain('API_KEY를 수정했습니다.\n두 값 모두 보관 중입니다.');
  });

  it('Notice는 role=note이고 닫기 버튼이 없습니다', () => {
    render(Notice, { props: { role: 'note', text: '안내입니다.' }, context: context() });
    expect(screen.getByRole('note')).toBeTruthy();
    expect(screen.queryAllByRole('button')).toHaveLength(0);
  });

  it('Notice의 보조 버튼은 하나이고 눌립니다', async () => {
    const onclick = vi.fn();
    render(Notice, {
      props: {
        role: 'note',
        text: '안내입니다.',
        action: { label: '항목 골라서 가져오기', onclick },
      },
      context: context(),
    });
    await userEvent.click(screen.getByRole('button', { name: '항목 골라서 가져오기' }));
    expect(onclick).toHaveBeenCalledOnce();
  });

  it('Toast는 무엇을 복사했는지와 남은 초를 문구에 넣고, 확장 요청은 앞에 적습니다', async () => {
    const { rerender } = render(Toast, {
      props: { name: 'GitHub 비밀번호', seconds: 27 },
      context: context(),
    });
    expect(screen.getByRole('status').textContent?.trim()).toBe('GitHub 비밀번호를 복사했습니다');
    expect(screen.getByText('27초 뒤 삭제')).toBeTruthy();
    await rerender({ name: 'GitHub 비밀번호', seconds: 26, source: 'extension' });
    expect(screen.getByText('26초 뒤 삭제')).toBeTruthy();
    expect(screen.getByRole('status').textContent?.trim()).toBe(
      '확장 요청으로 GitHub 비밀번호를 복사했습니다',
    );
  });

  it('Toast의 영어 문구', () => {
    render(Toast, { props: { name: 'GitHub password', seconds: 27 }, context: context('en') });
    expect(screen.getByText('GitHub password copied')).toBeTruthy();
    expect(screen.getByText('Clears in 27s')).toBeTruthy();
  });
});

describe('NavItem', () => {
  it('현재 항목은 aria-current이고 개수를 보입니다', () => {
    render(NavItem, { props: { name: '전체', count: 24, current: true }, context: context() });
    const item = screen.getByRole('button', { name: /전체/ });
    expect(item.getAttribute('aria-current')).toBe('page');
    expect(screen.getByText('24')).toBeTruthy();
  });

  it('중간 구간의 서랍 줄은 drawer(touch-min)입니다', () => {
    render(NavItem, { props: { name: '파일', count: 4 }, context: context('ko', 'medium') });
    expect(screen.getByRole('button', { name: /파일/ }).classList).toContain('drawer');
  });
});

describe('Dialog', () => {
  const open = async (kind: 'confirm' | 'delete' | 'risk' | 'input', props = {}) => {
    const user = userEvent.setup();
    render(DialogHost, { props: { kind, ...props }, context: context() });
    const opener = screen.getByRole('button', { name: '열기' });
    await user.click(opener);
    return { user, opener };
  };

  it('제목이 aria-labelledby로 이어지고 모달입니다', async () => {
    await open('confirm');
    const dialog = screen.getByRole('dialog', { name: 'GitHub 항목을 삭제하시겠습니까?' });
    expect(dialog.getAttribute('aria-modal')).toBe('true');
    expect(dialog.getAttribute('aria-labelledby')).toBe('dlg-title');
  });

  it('삭제 확인은 alertdialog이고 처음 초점은 취소이며 실행만 danger입니다', async () => {
    await open('delete');
    expect(screen.getByRole('alertdialog')).toBeTruthy();
    const left = screen.getByRole('button', { name: '왼쪽' });
    const right = screen.getByRole('button', { name: '오른쪽' });
    expect(document.activeElement).toBe(left);
    expect(left.className).toContain('secondary');
    expect(right.className).toContain('danger');
  });

  it('위험 대화상자는 처음 초점이 안전한 오른쪽 primary에 갑니다', async () => {
    const onrun = vi.fn();
    const oncancel = vi.fn();
    const { user } = await open('risk', { onrun, oncancel });
    const right = screen.getByRole('button', { name: '오른쪽' });
    expect(document.activeElement).toBe(right);
    expect(right.className).toContain('primary');
    await user.keyboard('{Enter}');
    expect(onrun).toHaveBeenCalledOnce();
    expect(oncancel).not.toHaveBeenCalled();
  });

  it('비밀번호를 받는 대화상자는 칸에 처음 초점이 갑니다', async () => {
    await open('input');
    expect(document.activeElement).toBe(screen.getByLabelText('새 비밀번호'));
  });

  it('Tab이 대화상자 밖으로 나가지 않습니다', async () => {
    const { user } = await open('confirm');
    const dialog = screen.getByRole('dialog');
    for (let i = 0; i < 6; i += 1) {
      await user.tab();
      expect(dialog.contains(document.activeElement)).toBe(true);
    }
    for (let i = 0; i < 6; i += 1) {
      await user.tab({ shift: true });
      expect(dialog.contains(document.activeElement)).toBe(true);
    }
  });

  it('Esc로 닫히고 초점이 연 버튼으로 돌아갑니다', async () => {
    const { user, opener } = await open('confirm');
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(document.activeElement).toBe(opener);
  });

  it('취소로 닫히고 초점이 연 버튼으로 돌아갑니다', async () => {
    const oncancel = vi.fn();
    const { user, opener } = await open('delete', { oncancel });
    await user.click(screen.getByRole('button', { name: '왼쪽' }));
    expect(oncancel).toHaveBeenCalledOnce();
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(document.activeElement).toBe(opener);
  });
});
