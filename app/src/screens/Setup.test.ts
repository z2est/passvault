// 시작 화면과 최초 설정 세 단계를 확인합니다.
// 비밀번호와 단어가 Svelte 상태·DOM에 남지 않는지도 봅니다.
import { render, screen, waitFor } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App.svelte';
import { installFakeResizeObserver } from '../lib/fixtures/resizeObserver';
import type { RecoveryWordsResult } from '../lib/ipc';
import {
  FAKE_VERIFY,
  FAKE_WORDS,
  createFakeBackend,
  type FakeBackendOptions,
} from '../../tests/support/fakeBackend';

const PASSWORD = 'test-secret-0001';

function setup(options: Partial<FakeBackendOptions> = {}) {
  const backend = createFakeBackend({ appStatus: 'none', ...options });
  const shown: RecoveryWordsResult[] = [];
  const recoveryWords = backend.setupRecoveryWords.bind(backend);
  backend.setupRecoveryWords = vi.fn(async () => {
    const result = await recoveryWords();
    shown.push(result);
    return result;
  });
  const user = userEvent.setup();
  render(App, { backend, locale: 'ko' });
  return { backend, shown, user };
}

const input = (label: string) => screen.getByLabelText(label) as HTMLInputElement;
const button = (name: string) => screen.getByRole('button', { name });
const disabled = (name: string) => button(name).getAttribute('aria-disabled') === 'true';

/**
 * 단어를 한 글자씩 칩니다. 후보가 하나만 남아 WordSuggest가 채우면(끝에 띄어쓰기) 멈춥니다. 사람도 채워진 것을
 * 보고 멈춥니다.
 */
async function typeWord(
  user: ReturnType<typeof userEvent.setup>,
  field: HTMLInputElement,
  word: string,
) {
  for (const letter of word) {
    if (field.value.endsWith(' ')) return;
    await user.type(field, letter);
  }
}

async function toPassword(user: ReturnType<typeof userEvent.setup>) {
  await user.click(await screen.findByRole('button', { name: '새 볼트 만들기' }));
  await screen.findByRole('heading', { name: '마스터 비밀번호를 만듭니다' });
}

async function toRecovery(user: ReturnType<typeof userEvent.setup>) {
  await toPassword(user);
  await user.type(input('마스터 비밀번호'), PASSWORD);
  await user.type(input('한 번 더 입력'), PASSWORD);
  await waitFor(() => expect(disabled('다음')).toBe(false));
  await user.click(button('다음'));
  await screen.findByRole('heading', { name: '복구 키를 적어 두십시오' });
  await waitFor(() => expect(screen.getAllByRole('listitem')).toHaveLength(24));
}

async function toVerify(user: ReturnType<typeof userEvent.setup>) {
  await toRecovery(user);
  await user.click(button('적어 두었습니다'));
  await screen.findByRole('heading', { name: '세 단어를 확인합니다' });
}

describe('시작 화면', () => {
  beforeEach(installFakeResizeObserver);

  it('새 볼트 만들기와 백업 파일에서 복원이 있습니다', async () => {
    setup();
    expect(await screen.findByRole('heading', { name: '이 기기에 볼트가 없습니다' })).toBeTruthy();
    expect(button('새 볼트 만들기')).toBeTruthy();
    expect(button('백업 파일에서 복원')).toBeTruthy();
  });

  it('옛 볼트의 흔적이 남은 폴더는 Notice로 알리고 새 볼트를 만들지 않습니다', async () => {
    const { user, backend } = setup({ appStatus: 'remnants' });
    await screen.findByRole('heading', { name: '이 기기에 볼트가 없습니다' });
    expect(screen.getByRole('note').textContent).toContain('이전 볼트의 스냅샷이나 첨부');
    expect(disabled('새 볼트 만들기')).toBe(true);
    await user.click(button('새 볼트 만들기'));
    expect(screen.queryByRole('heading', { name: '마스터 비밀번호를 만듭니다' })).toBeNull();
    expect(backend.calls.filter((c) => c !== 'note_activity')).toEqual(['app_status']);
  });

  it('잠긴 볼트에는 시작 방법이 없습니다', async () => {
    createFakeBackend({ appStatus: 'locked' });
    render(App, { backend: createFakeBackend({ appStatus: 'locked' }), locale: 'ko' });
    await screen.findByRole('heading', { name: '볼트가 잠겨 있습니다' });
    expect(screen.queryByRole('button', { name: '새 볼트 만들기' })).toBeNull();
  });
});

describe('1/3 마스터 비밀번호', () => {
  beforeEach(installFakeResizeObserver);

  it('칸은 type=password이고 보기 버튼이 없으며 값을 바인딩하지 않습니다', async () => {
    const { user } = setup();
    await toPassword(user);
    for (const label of ['마스터 비밀번호', '한 번 더 입력']) {
      expect(input(label).type).toBe('password');
      expect(input(label).getAttribute('autocomplete')).toBe('off');
    }
    expect(screen.queryByRole('button', { name: '비밀번호 보기' })).toBeNull();
    expect(screen.getByText('1 / 3')).toBeTruthy();
  });

  it('강도와 같음을 보이고, 둘 다 맞아야 다음을 누를 수 있습니다', async () => {
    const { user, backend } = setup();
    await toPassword(user);
    expect(disabled('다음')).toBe(true);
    await user.type(input('마스터 비밀번호'), 'short');
    await waitFor(() => expect(screen.getByRole('img', { name: /1단계, 약함/ })).toBeTruthy());
    await user.type(input('마스터 비밀번호'), '-enough');
    await waitFor(() => expect(screen.getByRole('img', { name: /3단계, 강함/ })).toBeTruthy());
    expect(disabled('다음')).toBe(true);
    await user.type(input('한 번 더 입력'), 'short-enoug');
    await user.tab();
    expect(screen.getByText('두 비밀번호가 다릅니다. 다시 입력하십시오.')).toBeTruthy();
    expect(input('한 번 더 입력').getAttribute('aria-invalid')).toBe('true');
    await user.type(input('한 번 더 입력'), 'h');
    expect(screen.queryByText('두 비밀번호가 다릅니다. 다시 입력하십시오.')).toBeNull();
    expect(screen.getByText('두 비밀번호가 같습니다')).toBeTruthy();
    expect(disabled('다음')).toBe(false);
    // 강도는 입력을 멈췄을 때만 묻습니다(글자마다 묻지 않음).
    const asked = backend.calls.filter((c) => c === 'setup_password_strength').length;
    expect(asked).toBeLessThan('short-enough'.length);
  });

  it('다음을 누르면 두 값을 넘기고 곧바로 칸을 비우며, 값이 DOM에 남지 않습니다', async () => {
    const { user, backend } = setup();
    const begin = vi.spyOn(backend, 'setupBegin');
    await toPassword(user);
    await user.type(input('마스터 비밀번호'), PASSWORD);
    await user.type(input('한 번 더 입력'), `${PASSWORD}{Enter}`);
    await waitFor(() => expect(begin).toHaveBeenCalledWith(PASSWORD, PASSWORD));
    await screen.findByRole('heading', { name: '복구 키를 적어 두십시오' });
    expect(document.body.innerHTML).not.toContain(PASSWORD);
    for (const field of document.querySelectorAll('input')) expect(field.value).not.toBe(PASSWORD);
  });

  it.each([
    [
      'password_unassigned',
      '마스터 비밀번호',
      '쓸 수 없는 글자가 있습니다. 다른 글자로 바꾸십시오.',
    ],
    ['password_mismatch', '한 번 더 입력', '두 비밀번호가 다릅니다. 다시 입력하십시오.'],
    ['setup_failed', '마스터 비밀번호', '볼트를 만들지 못했습니다. 다시 시도하십시오.'],
  ] as const)('setup_begin이 %s로 거부하면 %s 칸 아래에 알립니다', async (code, label, text) => {
    const { user } = setup({ setupBegin: code });
    await toPassword(user);
    await user.type(input('마스터 비밀번호'), PASSWORD);
    await user.type(input('한 번 더 입력'), PASSWORD);
    await waitFor(() => expect(disabled('다음')).toBe(false));
    await user.click(button('다음'));
    await screen.findByText(text);
    expect(input(label).getAttribute('aria-invalid')).toBe('true');
    expect(input('마스터 비밀번호').value).toBe('');
    expect(input('한 번 더 입력').value).toBe('');
  });

  it('강도 확인이 실패하면 막대를 숨기고 다음을 막으며 문구를 적지 않습니다', async () => {
    const { user, backend } = setup();
    backend.setupPasswordStrength = () => Promise.reject({ code: 'setup_failed' });
    await toPassword(user);
    await user.type(input('마스터 비밀번호'), PASSWORD);
    await user.type(input('한 번 더 입력'), PASSWORD);
    await new Promise((resolve) => setTimeout(resolve, 250));
    expect(screen.queryByRole('img', { name: /비밀번호 강도/ })).toBeNull();
    expect(input('마스터 비밀번호').getAttribute('aria-invalid')).toBeNull();
    expect(screen.queryByText('볼트를 만들지 못했습니다. 다시 시도하십시오.')).toBeNull();
    expect(disabled('다음')).toBe(true);
  });

  it('이전은 시작 화면으로 가며 설정을 버립니다', async () => {
    const { user, backend } = setup();
    await toPassword(user);
    await user.click(button('이전'));
    expect(await screen.findByRole('heading', { name: '이 기기에 볼트가 없습니다' })).toBeTruthy();
    expect(backend.calls.at(-1)).toBe('setup_cancel');
  });

  it('만드는 동안에는 이전을 누를 수 없고, 끝나면 다음 단계로 갑니다', async () => {
    let open = () => {};
    const beginGate = new Promise<void>((resolve) => (open = resolve));
    const { user, backend } = setup({ beginGate });
    await toPassword(user);
    await user.type(input('마스터 비밀번호'), PASSWORD);
    await user.type(input('한 번 더 입력'), PASSWORD);
    await waitFor(() => expect(disabled('다음')).toBe(false));
    await user.click(button('다음'));
    await waitFor(() => expect(disabled('이전')).toBe(true));
    await user.click(button('이전'));
    expect(screen.getByRole('heading', { name: '마스터 비밀번호를 만듭니다' })).toBeTruthy();
    expect(backend.calls).not.toContain('setup_cancel');
    open();
    await screen.findByRole('heading', { name: '복구 키를 적어 두십시오' });
  });
});

describe('2/3 복구 키', () => {
  beforeEach(installFakeResizeObserver);

  it('24단어를 한 번 받아 보이고, 화면을 떠나면 받은 배열을 비웁니다', async () => {
    const { user, shown, backend } = setup();
    await toRecovery(user);
    expect(shown).toHaveLength(1);
    const received = shown[0]?.words ?? [];
    expect(received).toEqual(FAKE_WORDS);
    expect(screen.getByRole('list', { name: '복구 키 24단어' })).toBeTruthy();
    expect(screen.getByRole('note').textContent).toContain('종이에 적어 보관하십시오');
    // 복사·저장 버튼이 없습니다.
    expect(screen.queryByRole('button', { name: /복사|저장/ })).toBeNull();
    await user.click(button('적어 두었습니다'));
    await screen.findByRole('heading', { name: '세 단어를 확인합니다' });
    expect(received).toHaveLength(0);
    expect(document.body.textContent).not.toContain(FAKE_WORDS[23]);
    expect(backend.calls.filter((c) => c === 'setup_recovery_words')).toHaveLength(1);
  });

  it('이전은 만들던 볼트를 버리고 1/3으로 가며 단어를 비웁니다', async () => {
    const { user, shown, backend } = setup();
    await toRecovery(user);
    await user.click(button('이전'));
    await screen.findByRole('heading', { name: '마스터 비밀번호를 만듭니다' });
    expect(backend.calls).toContain('setup_cancel');
    expect(shown[0]?.words).toHaveLength(0);
  });
});

describe('3/3 세 단어 확인', () => {
  beforeEach(installFakeResizeObserver);

  it('물은 번호의 칸이 있고, 맞음·틀림·목록에 없음을 칸 아래에 알립니다', async () => {
    const { user } = setup();
    await toVerify(user);
    const [a, b, c] = FAKE_VERIFY as [number, number, number];
    expect(screen.getByText('3 / 3')).toBeTruthy();
    expect(disabled('볼트 만들기')).toBe(true);

    await user.type(input(`${b}번째 단어`), 'zoo');
    await user.tab();
    await screen.findByText('적어 둔 단어와 다릅니다. 순서를 확인하십시오.');

    await user.clear(input(`${b}번째 단어`));
    await user.type(input(`${b}번째 단어`), 'qq');
    // 친 글자로 시작하는 단어가 없으면 치는 중에도 알립니다(WordSuggest 규칙).
    expect(screen.getByText('목록에 없는 단어입니다. 철자를 확인하십시오.')).toBeTruthy();

    for (const n of [a, b, c]) {
      await user.clear(input(`${n}번째 단어`));
      await typeWord(user, input(`${n}번째 단어`), FAKE_WORDS[n - 1] ?? '');
      // Tab은 후보 단추로 가므로(칸을 떠나지 않음) Enter로 확인합니다.
      await user.type(input(`${n}번째 단어`), '{Enter}');
    }
    await waitFor(() => expect(screen.getAllByText('맞습니다')).toHaveLength(3));
    expect(disabled('볼트 만들기')).toBe(false);
  });

  it('두 글자 이상이면 후보를 보이고, 고르면 채워 확인합니다', async () => {
    const { user } = setup();
    await toVerify(user);
    const b = FAKE_VERIFY[1] ?? 0;
    // "acc"로 시작하는 단어는 넷입니다(access, accident, account, accuse).
    await user.type(input(`${b}번째 단어`), 'acc');
    expect(screen.getByText('"acc"로 시작하는 단어')).toBeTruthy();
    await user.click(button('access'));
    await waitFor(() => expect(screen.getByText('맞습니다')).toBeTruthy());
    expect(input(`${b}번째 단어`).value).toBe('access ');
  });

  it('세 단어가 맞으면 볼트를 만들고 잠금 화면으로 갑니다', async () => {
    const { user, backend } = setup();
    await toVerify(user);
    for (const n of FAKE_VERIFY) {
      await typeWord(user, input(`${n}번째 단어`), FAKE_WORDS[n - 1] ?? '');
      await user.type(input(`${n}번째 단어`), '{Enter}');
    }
    await waitFor(() => expect(disabled('볼트 만들기')).toBe(false));
    await user.click(button('볼트 만들기'));
    expect(await screen.findByRole('heading', { name: '볼트가 잠겨 있습니다' })).toBeTruthy();
    expect(backend.calls.at(-1)).toBe('setup_finish');
  });

  it('저장에 실패하면 버튼 위 Notice로 알리고 다시 시도할 수 있습니다', async () => {
    const { user } = setup({ setupFinish: 'vault_folder_failed' });
    await toVerify(user);
    for (const n of FAKE_VERIFY) {
      await typeWord(user, input(`${n}번째 단어`), FAKE_WORDS[n - 1] ?? '');
      await user.type(input(`${n}번째 단어`), '{Enter}');
    }
    await waitFor(() => expect(disabled('볼트 만들기')).toBe(false));
    await user.click(button('볼트 만들기'));
    expect((await screen.findByRole('note')).textContent).toContain('볼트를 저장하지 못했습니다');
    expect(disabled('볼트 만들기')).toBe(false);
  });

  it('설정이 사라졌으면 1/3으로, 그 밖의 확인 실패는 Notice로 알립니다', async () => {
    const { user, backend } = setup();
    await toVerify(user);
    const n = FAKE_VERIFY[0] ?? 0;
    backend.setupCheckWord = () => Promise.reject({ code: 'setup_failed' });
    await user.type(input(`${n}번째 단어`), 'zoo{Enter}');
    expect((await screen.findByRole('note')).textContent).toContain('단어를 확인하지 못했습니다');
    backend.setupCheckWord = () => Promise.reject({ code: 'setup_state' });
    await user.type(input(`${n}번째 단어`), '{Enter}');
    await screen.findByRole('heading', { name: '마스터 비밀번호를 만듭니다' });
    expect(backend.calls.at(-1)).toBe('setup_cancel');
  });

  it('이전은 만들던 볼트를 버리고 1/3으로 갑니다', async () => {
    const { user, backend } = setup();
    await toVerify(user);
    await user.click(button('이전'));
    await screen.findByRole('heading', { name: '마스터 비밀번호를 만듭니다' });
    expect(backend.calls.at(-1)).toBe('setup_cancel');
  });
});
