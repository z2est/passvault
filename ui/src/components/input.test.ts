// 입력과 조작 컴포넌트 8종의 aria와 동작입니다.
import { fireEvent, render, screen } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { createRawSnippet, type ComponentProps } from 'svelte';
import { describe, expect, it, vi } from 'vitest';
import Button from './Button.svelte';
import CheckRow from './CheckRow.svelte';
import RecoveryWordField from './fixtures/RecoveryWordField.svelte';
import type { Locale } from '../i18n/index';
import { locale } from './fixtures/withLocale';
import RadioRow from './RadioRow.svelte';
import SearchField from './SearchField.svelte';
import SegmentedControl from './SegmentedControl.svelte';
import Switch from './Switch.svelte';
import TextField from './TextField.svelte';

const field = (props: ComponentProps<typeof TextField>, lang?: Locale) =>
  render(TextField, { props, context: locale(lang) });

const text = (value: string) => createRawSnippet(() => ({ render: () => `<span>${value}</span>` }));

describe('Button', () => {
  it('글자 버튼은 type과 글자를 그대로 씁니다', () => {
    render(Button, { type: 'button', variant: 'primary', children: text('새 항목') });
    const button = screen.getByRole('button', { name: '새 항목' });
    expect(button.getAttribute('type')).toBe('button');
    expect(button.className).toContain('primary');
  });

  it('아이콘 버튼은 대상까지 적은 aria-label로 불리고 아이콘은 숨깁니다', () => {
    render(Button, { type: 'button', icon: 'copy', label: 'GitHub 비밀번호 복사' });
    const button = screen.getByRole('button', { name: 'GitHub 비밀번호 복사' });
    expect(button.querySelector('svg')?.getAttribute('aria-hidden')).toBe('true');
  });

  it('비활성은 aria-disabled로 알리고 초점은 받지만 누름은 막습니다', async () => {
    const onclick = vi.fn();
    render(Button, {
      type: 'submit',
      variant: 'primary',
      disabled: true,
      onclick,
      children: text('다음'),
    });
    const button = screen.getByRole('button', { name: '다음' });
    expect(button.getAttribute('aria-disabled')).toBe('true');
    expect(button.hasAttribute('disabled')).toBe(false);
    button.focus();
    expect(document.activeElement).toBe(button);
    const event = new MouseEvent('click', { bubbles: true, cancelable: true });
    button.dispatchEvent(event);
    expect(event.defaultPrevented).toBe(true);
    expect(onclick).not.toHaveBeenCalled();
  });
});

describe('TextField', () => {
  it('이름표가 칸을 가리키고 안내 문구가 설명으로 이어집니다', () => {
    field({ id: 'title', label: '제목', hint: '목록에 보이는 이름입니다.' });
    const input = screen.getByLabelText('제목');
    expect(input.getAttribute('type')).toBe('text');
    expect(input.getAttribute('aria-describedby')).toBe('title-message');
    expect(input.getAttribute('aria-invalid')).toBeNull();
  });

  it('오류는 aria-invalid와 오류 문구 설명으로 알리고 hint를 대신합니다', () => {
    field({
      id: 'w11',
      label: '11번째 단어',
      mono: true,
      hint: '안내',
      error: '목록에 없는 단어입니다. 철자를 확인하십시오.',
    });
    const input = screen.getByRole('textbox', {
      name: '11번째 단어',
      description: '목록에 없는 단어입니다. 철자를 확인하십시오.',
    });
    expect(input.getAttribute('aria-invalid')).toBe('true');
    expect(screen.queryByText('안내')).toBeNull();
  });

  it('확인됨은 "맞습니다"를 언어에 맞게 적습니다', () => {
    field({ id: 'w3', label: 'Word 3', confirmed: true }, 'en');
    expect(screen.getByText('Correct')).toBeTruthy();
  });

  it('confirmedText를 주면 확인됨 문구를 바꿉니다', () => {
    field({
      id: 'pw2',
      label: '한 번 더 입력',
      confirmed: true,
      confirmedText: '두 비밀번호가 같습니다',
    });
    expect(screen.getByText('두 비밀번호가 같습니다')).toBeTruthy();
    expect(screen.queryByText('맞습니다')).toBeNull();
  });

  it('비밀값 칸은 가린 채로 두고 eye 버튼으로 드러내고 다시 가립니다', async () => {
    field({
      id: 'pw',
      label: '비밀번호',
      kind: 'secret',
      revealLabel: '비밀번호 보기',
      value: 'example-password',
    });
    const input = screen.getByLabelText('비밀번호');
    const eye = screen.getByRole('button', { name: '비밀번호 보기' });
    expect(input.getAttribute('type')).toBe('password');
    expect(eye.getAttribute('aria-pressed')).toBe('false');
    await fireEvent.click(eye);
    expect(input.getAttribute('type')).toBe('text');
    expect(eye.getAttribute('aria-pressed')).toBe('true');
    await fireEvent.click(eye);
    expect(input.getAttribute('type')).toBe('password');
  });

  it.each([
    { id: 'f', label: '값', kind: 'secret', revealLabel: '값 보기' },
    { id: 'f', label: '값', kind: 'master', name: 'master' },
  ] as const)('$kind 칸은 자동 완성과 맞춤법 검사를 끕니다', (props) => {
    field(props);
    const input = screen.getByLabelText('값');
    expect(input.getAttribute('autocomplete')).toBe('off');
    expect(input.getAttribute('spellcheck')).toBe('false');
    expect(input.getAttribute('autocapitalize')).toBe('off');
    expect(input.getAttribute('autocorrect')).toBe('off');
  });

  it('마스터 비밀번호 칸에는 보기 버튼이 없고 항상 password입니다', () => {
    field({ id: 'mp', label: '마스터 비밀번호', kind: 'master', name: 'master' });
    expect(screen.getByLabelText('마스터 비밀번호').getAttribute('type')).toBe('password');
    expect(screen.queryByRole('button')).toBeNull();
  });

  it('action은 칸 오른쪽 같은 줄에 두고 오류 문구는 그 줄 아래에 둡니다', () => {
    const action = createRawSnippet(() => ({
      render: () => '<button type="button">열기</button>',
    }));
    field({
      id: 'lock',
      label: '마스터 비밀번호',
      kind: 'master',
      name: 'password',
      size: 'desk',
      error: '비밀번호가 맞지 않습니다. 다시 입력하십시오.',
      action,
    });
    const input = screen.getByLabelText('마스터 비밀번호');
    const row = input.closest('.row');
    expect(row?.querySelector('button')?.textContent).toBe('열기');
    expect(row?.nextElementSibling?.id).toBe('lock-message');
    expect(input.getAttribute('aria-describedby')).toBe('lock-message');
  });

  it('비밀번호 강도는 채운 막대 수와 이름으로 알립니다', () => {
    field({ id: 'np', label: '새 비밀번호', kind: 'master', name: 'p', strength: 3 });
    const meter = screen.getByRole('img', { name: '비밀번호 강도 4단계 중 3단계, 강함' });
    expect(meter.querySelectorAll('.on')).toHaveLength(3);
    expect(meter.textContent).toContain('강함');
  });
});

describe('SearchField', () => {
  it('aria-label과 자리 표시 문구를 받고, 데스크톱 크기만 ⌘K를 보여 줍니다', () => {
    const props = { label: '볼트 검색', placeholder: '제목, 아이디, 태그 검색' };
    const { rerender } = render(SearchField, props);
    const input = screen.getByRole('searchbox', { name: '볼트 검색' });
    expect(input.getAttribute('placeholder')).toBe('제목, 아이디, 태그 검색');
    expect(screen.queryByText('⌘K')).toBeNull();
    rerender({ ...props, size: 'desk' });
    expect(screen.getByText('⌘K')).toBeTruthy();
  });
});

describe('SegmentedControl', () => {
  const options = [
    { value: 'ko', label: '한국어', lang: 'ko' },
    { value: 'en', label: 'English', lang: 'en' },
  ] as const;

  it('묶음 이름, 칸마다 aria-pressed와 lang을 둡니다', async () => {
    const onchange = vi.fn();
    render(SegmentedControl, { label: '언어', options, value: 'ko', onchange });
    expect(screen.getByRole('group', { name: '언어' })).toBeTruthy();
    const english = screen.getByRole('button', { name: 'English' });
    expect(english.getAttribute('lang')).toBe('en');
    expect(english.getAttribute('aria-pressed')).toBe('false');
    await fireEvent.click(english);
    expect(english.getAttribute('aria-pressed')).toBe('true');
    expect(screen.getByRole('button', { name: '한국어' }).getAttribute('aria-pressed')).toBe(
      'false',
    );
    expect(onchange).toHaveBeenCalledWith('en');
  });
});

describe('Switch', () => {
  it('줄 전체가 role=switch이고 누르면 aria-checked가 바뀝니다', async () => {
    const onchange = vi.fn();
    render(Switch, { label: 'Face ID로 열기', checked: false, onchange });
    const row = screen.getByRole('switch', { name: 'Face ID로 열기' });
    expect(row.getAttribute('aria-checked')).toBe('false');
    await fireEvent.click(row);
    expect(row.getAttribute('aria-checked')).toBe('true');
    expect(onchange).toHaveBeenCalledWith(true);
  });
});

describe('CheckRow', () => {
  it('체크 상자의 이름은 "제목 가져오기"이고 상태 문구가 설명입니다', async () => {
    const onchange = vi.fn();
    render(CheckRow, {
      props: {
        kind: 'login',
        title: 'GitHub',
        state: '볼트의 값이 더 새롭습니다',
        checked: false,
        onchange,
      },
      context: locale(),
    });
    const box = screen.getByRole('checkbox', {
      name: 'GitHub 가져오기',
      description: '볼트의 값이 더 새롭습니다',
    });
    // 줄의 어디를 눌러도 선택됩니다.
    await fireEvent.click(screen.getByText('볼트의 값이 더 새롭습니다'));
    expect((box as HTMLInputElement).checked).toBe(true);
    expect(onchange).toHaveBeenCalledWith(true);
  });
});

describe('RadioRow', () => {
  const options = [
    { value: 'unused', title: '더 이상 쓰지 않는 기기입니다', description: '첫 문장.\n둘째 문장.' },
    { value: 'lost', title: '잃어버렸거나 도난당했습니다', description: '키를 교체합니다.' },
  ] as const;

  it('radiogroup 이름을 두고, 처음에는 아무것도 고르지 않을 수 있습니다', async () => {
    const onchange = vi.fn();
    render(RadioRow, { label: '제거하는 이유', options, onchange });
    const group = screen.getByRole('radiogroup', { name: '제거하는 이유' });
    const radios = screen.getAllByRole('radio') as HTMLInputElement[];
    expect(group.contains(radios[0] ?? null)).toBe(true);
    expect(radios.some((radio) => radio.checked)).toBe(false);
    expect(new Set(radios.map((radio) => radio.name)).size).toBe(1);
    // 보조 문장을 눌러도 그 줄이 골라집니다.
    await fireEvent.click(screen.getByText('키를 교체합니다.'));
    expect(radios[1]?.checked).toBe(true);
    expect(onchange).toHaveBeenCalledWith('lost');
  });

  it('보조 문장은 줄바꿈대로 그리는 공용 클래스를 쓰고 설명으로 읽힙니다', () => {
    render(RadioRow, { label: '이유', options, value: 'lost' });
    const radio = screen.getByRole('radio', { name: '더 이상 쓰지 않는 기기입니다' });
    const description = document.getElementById(radio.getAttribute('aria-describedby') ?? '');
    expect(description?.classList.contains('sentences')).toBe(true);
    expect(description?.textContent).toBe('첫 문장.\n둘째 문장.');
  });
});

describe('WordSuggest', () => {
  const input = () => screen.getByLabelText('복구 키') as HTMLInputElement;

  it('친 글자로 시작하는 단어를 보여 주고, 고르면 마지막 단어를 바꾸고 띄어쓰기를 붙입니다', async () => {
    render(RecoveryWordField, { value: 'able acc' });
    const group = screen.getByRole('group', { name: '"acc"로 시작하는 단어' });
    expect([...group.querySelectorAll('button')].map((b) => b.textContent)).toEqual([
      'access',
      'accident',
      'account',
      'accuse',
    ]);
    await fireEvent.click(screen.getByRole('button', { name: 'account' }));
    expect(input().value).toBe('able account ');
    // 초점은 입력 칸으로 돌아가고, 새 단어를 치기 전에는 후보를 보여 주지 않습니다.
    expect(document.activeElement).toBe(input());
    expect(screen.queryByRole('group')).toBeNull();
  });

  it('후보가 하나면 묶음 없이 바로 채웁니다', async () => {
    render(RecoveryWordField, {});
    await fireEvent.input(input(), { target: { value: 'z' } });
    expect(input().value).toBe('zoo ');
    expect(screen.queryByRole('group')).toBeNull();
  });

  it('지울 때는 다시 채우지 않습니다', async () => {
    render(RecoveryWordField, {});
    await fireEvent.input(input(), { target: { value: 'zoo ' } });
    await fireEvent.input(input(), { target: { value: 'zoo' } });
    expect(input().value).toBe('zoo');
  });

  it('영어 조합에서는 묶음 이름도 영어입니다', () => {
    render(RecoveryWordField, { locale: 'en', value: 'acc' });
    expect(screen.getByRole('group', { name: 'Words starting with "acc"' })).toBeTruthy();
  });
});

// 키보드는 user-event로 브라우저처럼 흉내 냅니다(Enter·Space로 누름, 라디오의 화살표 이동, Tab 이동).
describe('키보드와 Tab 순서', () => {
  it('Switch는 Tab으로 가서 Space와 Enter로 켜고 끕니다', async () => {
    const user = userEvent.setup();
    render(Switch, { label: 'Face ID로 열기', checked: false });
    const row = screen.getByRole('switch');
    await user.tab();
    expect(document.activeElement).toBe(row);
    await user.keyboard(' ');
    expect(row.getAttribute('aria-checked')).toBe('true');
    await user.keyboard('{Enter}');
    expect(row.getAttribute('aria-checked')).toBe('false');
  });

  it('CheckRow는 Tab으로 가서 Space로 고릅니다', async () => {
    const user = userEvent.setup();
    render(CheckRow, {
      props: { kind: 'env', title: 'legacy-api', state: '볼트에 없는 항목', checked: false },
      context: locale(),
    });
    const box = screen.getByRole('checkbox') as HTMLInputElement;
    await user.tab();
    expect(document.activeElement).toBe(box);
    await user.keyboard(' ');
    expect(box.checked).toBe(true);
    await user.keyboard(' ');
    expect(box.checked).toBe(false);
  });

  it('RadioRow는 Space로 고르고 화살표로 옮겨 고릅니다', async () => {
    const user = userEvent.setup();
    const onchange = vi.fn();
    render(RadioRow, {
      label: '제거하는 이유',
      options: [
        { value: 'unused', title: '쓰지 않음', description: '가' },
        { value: 'lost', title: '분실', description: '나' },
      ],
      onchange,
    });
    const [first, second] = screen.getAllByRole('radio') as HTMLInputElement[];
    await user.tab();
    expect(document.activeElement).toBe(first);
    await user.keyboard(' ');
    expect(first?.checked).toBe(true);
    await user.keyboard('{ArrowDown}');
    expect(document.activeElement).toBe(second);
    expect(second?.checked).toBe(true);
    await user.keyboard('{ArrowUp}');
    expect(first?.checked).toBe(true);
    expect(onchange.mock.calls.map(([value]) => value)).toEqual(['unused', 'lost', 'unused']);
  });

  it('SegmentedControl은 Tab으로 칸을 차례로 옮기고 Enter와 Space로 고릅니다', async () => {
    const user = userEvent.setup();
    const onchange = vi.fn();
    render(SegmentedControl, {
      label: '화면 모드',
      options: [
        { value: 'system', label: '시스템' },
        { value: 'light', label: '라이트' },
        { value: 'dark', label: '다크' },
      ],
      value: 'system',
      onchange,
    });
    const [system, light, dark] = screen.getAllByRole('button');
    await user.tab();
    expect(document.activeElement).toBe(system);
    await user.tab();
    expect(document.activeElement).toBe(light);
    await user.keyboard('{Enter}');
    expect(light?.getAttribute('aria-pressed')).toBe('true');
    await user.tab();
    expect(document.activeElement).toBe(dark);
    await user.keyboard(' ');
    expect(dark?.getAttribute('aria-pressed')).toBe('true');
    expect(light?.getAttribute('aria-pressed')).toBe('false');
    expect(onchange.mock.calls.map(([value]) => value)).toEqual(['light', 'dark']);
  });

  it('비밀값 칸은 입력 칸 다음에 eye 버튼으로 가고 Enter로 드러냅니다', async () => {
    const user = userEvent.setup();
    field({ id: 'pw', label: '비밀번호', kind: 'secret', revealLabel: '비밀번호 보기' });
    const input = screen.getByLabelText('비밀번호');
    await user.tab();
    expect(document.activeElement).toBe(input);
    await user.tab();
    expect(document.activeElement).toBe(screen.getByRole('button', { name: '비밀번호 보기' }));
    await user.keyboard('{Enter}');
    expect(input.getAttribute('type')).toBe('text');
  });

  it('마스터 비밀번호 칸에서 Tab을 누르면 칸 밖으로 나갑니다(보기 버튼이 없음)', async () => {
    const user = userEvent.setup();
    field({ id: 'mp', label: '마스터 비밀번호', kind: 'master', name: 'mp' });
    await user.tab();
    expect(document.activeElement).toBe(screen.getByLabelText('마스터 비밀번호'));
    await user.tab();
    expect(document.activeElement).toBe(document.body);
  });

  it('비활성 버튼도 Tab 순서에 남고 Enter로 눌리지 않습니다', async () => {
    const user = userEvent.setup();
    const onclick = vi.fn();
    render(Button, {
      type: 'button',
      variant: 'primary',
      disabled: true,
      onclick,
      children: text('다음'),
    });
    await user.tab();
    expect(document.activeElement).toBe(screen.getByRole('button', { name: '다음' }));
    await user.keyboard('{Enter}');
    await user.keyboard(' ');
    expect(onclick).not.toHaveBeenCalled();
  });

  it('WordSuggest는 칸에서 친 뒤 Tab으로 후보에 가고 Enter로 채우면 칸으로 돌아옵니다', async () => {
    const user = userEvent.setup();
    render(RecoveryWordField, {});
    const input = screen.getByLabelText('복구 키') as HTMLInputElement;
    await user.click(input);
    // "ab"로 시작하는 단어는 able 하나뿐이라 바로 채웁니다.
    await user.keyboard('ab');
    expect(input.value).toBe('able ');
    await user.keyboard('acc');
    await user.tab();
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'access' }));
    await user.tab();
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'accident' }));
    await user.keyboard('{Enter}');
    expect(input.value).toBe('able accident ');
    expect(document.activeElement).toBe(input);
    await user.keyboard('z');
    expect(input.value).toBe('able accident zoo ');
  });
});
