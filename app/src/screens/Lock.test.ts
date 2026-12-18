// 잠금 화면, 잠금 해제, 무거운 KDF 확인, 앱 버전 안내, 복구 키로 열기, 잠금을 확인합니다.
// 비밀번호와 복구 단어가 칸·DOM에 남지 않는지도 봅니다.
import { render, screen, waitFor, within } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it } from 'vitest';
import App from '../App.svelte';
import { installFakeResizeObserver } from '../lib/fixtures/resizeObserver';
import {
  FAKE_PASSWORD,
  FAKE_WORDS,
  createFakeBackend,
  type FakeBackendOptions,
} from '../../tests/support/fakeBackend';

function setup(options: Partial<FakeBackendOptions> = {}, locale: 'ko' | 'en' = 'ko') {
  const backend = createFakeBackend({ appStatus: 'locked', ...options });
  const user = userEvent.setup();
  render(App, { backend, locale });
  return { backend, user };
}

const field = () => screen.getByLabelText('마스터 비밀번호') as HTMLInputElement;
const button = (name: string) => screen.getByRole('button', { name });
const disabled = (name: string) => button(name).getAttribute('aria-disabled') === 'true';
/** 잠금 화면 배치를 감싼 요소입니다. jsdom은 inert 속성을 반영하지 않아 Svelte가 넣은 속성 값을 읽습니다. */
const host = () => document.querySelector('.host') as HTMLElement;
type User = ReturnType<typeof userEvent.setup>;

/**
 * 글을 붙여넣습니다. 한 글자씩 치면 키마다 입력 이벤트와 다시 그리기가 돌아, 부하가 높을 때(load 50) 이 파일이 vitest 5초
 * 제한을 넘겼습니다(Backup.test.ts와 같은 까닭). 한 글자씩 치는 동작은 이 파일의 잠금
 * 해제와 단어 수 세기(뒤 6단어)가 봅니다.
 */
async function fill(user: User, field: HTMLElement, text: string) {
  await user.click(field);
  await user.paste(text);
}

async function unlockWith(user: ReturnType<typeof userEvent.setup>, password: string) {
  await screen.findByRole('heading', { name: '볼트가 잠겨 있습니다' });
  await user.type(field(), password);
  await user.click(button('열기'));
}

describe('잠금 화면', () => {
  beforeEach(installFakeResizeObserver);

  it('제목, 보기 없는 마스터 비밀번호 칸, 열기, 복구 키 링크만 둡니다', async () => {
    setup();
    await screen.findByRole('heading', { name: '볼트가 잠겨 있습니다' });
    expect(field().getAttribute('type')).toBe('password');
    expect(field().getAttribute('autocomplete')).toBe('off');
    expect(field().getAttribute('spellcheck')).toBe('false');
    expect(screen.queryByRole('button', { name: '비밀번호 보기' })).toBeNull();
    expect(button('열기')).toBeTruthy();
    expect(button('비밀번호를 잊으셨습니까? 복구 키 사용')).toBeTruthy();
  });

  it('English 문구도 맞습니다', async () => {
    setup({}, 'en');
    expect(await screen.findByRole('heading', { name: 'Vault is locked' })).toBeTruthy();
    expect(screen.getByLabelText('Master password')).toBeTruthy();
    expect(button('Unlock')).toBeTruthy();
    expect(button('Forgot password? Use recovery key')).toBeTruthy();
  });

  it('틀린 비밀번호는 칸 아래에 알리고, 보낸 값은 칸에 남지 않습니다', async () => {
    const { backend, user } = setup();
    await unlockWith(user, 'test-secret-0002');
    expect(await screen.findByText('비밀번호가 맞지 않습니다. 다시 입력하십시오.')).toBeTruthy();
    expect(field().value).toBe('');
    expect(field().getAttribute('aria-invalid')).toBe('true');
    expect(document.body.innerHTML).not.toContain('test-secret-0002');
    expect(backend.calls.filter((call) => call !== 'note_activity')).toEqual([
      'app_status',
      'unlock_password',
    ]);
  });

  it('Enter로도 엽니다. 맞으면 메인 화면으로 가고 지금 잠그기로 잠금 화면에 돌아옵니다', async () => {
    const { backend, user } = setup();
    await screen.findByRole('heading', { name: '볼트가 잠겨 있습니다' });
    await user.type(field(), `${FAKE_PASSWORD}{Enter}`);
    expect(await screen.findByRole('region', { name: '항목 목록' })).toBeTruthy();
    expect(document.body.innerHTML).not.toContain(FAKE_PASSWORD);
    await user.click(
      screen.getByRole('button', { name: /^지금 잠그기, \d+분 \d+초 뒤 자동 잠금$/ }),
    );
    expect(await screen.findByRole('heading', { name: '볼트가 잠겨 있습니다' })).toBeTruthy();
    expect(backend.calls).toContain('lock');
  });

  it('연속 두 번째 실패부터 앱 업데이트 안내와 링크를 더합니다', async () => {
    const { user } = setup();
    await unlockWith(user, 'test-secret-0002');
    await screen.findByText('비밀번호가 맞지 않습니다. 다시 입력하십시오.');
    const hint = '다른 기기에서 새 버전으로 비밀번호를 바꿨다면 앱을 업데이트하십시오.';
    expect(screen.queryByText(hint)).toBeNull();
    await user.type(field(), 'test-secret-0003');
    await user.click(button('열기'));
    expect(await screen.findByText(hint)).toBeTruthy();
    expect(button('업데이트 방법')).toBeTruthy();
  });

  it('훅이 받지 않는 길이는 보내지 않고 너무 길다고 알립니다', async () => {
    const { backend, user } = setup();
    await screen.findByRole('heading', { name: '볼트가 잠겨 있습니다' });
    field().value = 'x'.repeat(1025);
    await user.click(button('열기'));
    expect(await screen.findByText('비밀번호가 너무 깁니다. 더 짧게 정하십시오.')).toBeTruthy();
    expect(field().value).toBe('');
    expect(backend.calls).not.toContain('unlock_password');
    expect(disabled('열기')).toBe(false);
  });

  it('잠금 화면에서도 입력이 있으면 활동을 알립니다', async () => {
    const { backend, user } = setup();
    await screen.findByRole('heading', { name: '볼트가 잠겨 있습니다' });
    await user.keyboard('a');
    expect(backend.calls).toContain('note_activity');
  });

  it('빈 칸으로는 보내지 않습니다', async () => {
    const { backend, user } = setup();
    await screen.findByRole('heading', { name: '볼트가 잠겨 있습니다' });
    await user.click(button('열기'));
    expect(backend.calls.filter((call) => call !== 'note_activity')).toEqual(['app_status']);
  });

  it('열린 동안 입력이 있으면 30초에 한 번까지 note_activity를 부릅니다', async () => {
    const { backend, user } = setup();
    await unlockWith(user, FAKE_PASSWORD);
    await screen.findByRole('region', { name: '항목 목록' });
    await user.keyboard('a');
    await user.keyboard('b');
    await user.pointer({ keys: '[MouseLeft]', target: document.body });
    expect(backend.calls.filter((call) => call === 'note_activity')).toHaveLength(1);
  });

  it('보안 설정을 확인하지 못했으면 열린 화면에 알립니다', async () => {
    const { user } = setup({ unlock: 'settings_rejected' });
    await unlockWith(user, FAKE_PASSWORD);
    expect(
      await screen.findByText(/보안 설정을 확인하지 못해 기본값으로 되돌렸습니다./),
    ).toBeTruthy();
    expect(button('설정 열기')).toBeTruthy();
  });
});

describe('무거운 KDF 확인', () => {
  beforeEach(installFakeResizeObserver);

  it('비용 표와 마지막으로 연 설정을 보이고, 안전한 쪽(취소)이 처음 초점이며 뒤 화면은 inert입니다', async () => {
    const { backend, user } = setup({ unlock: 'confirm_kdf' });
    await unlockWith(user, FAKE_PASSWORD);
    const dialog = await screen.findByRole('alertdialog', { name: '이 볼트를 여시겠습니까?' });
    for (const [name, value] of [
      ['메모리', '1 GiB'],
      ['반복', '10회'],
      ['병렬', '8'],
      ['예상 시간', '약 25초'],
    ] as const) {
      expect(within(dialog).getByText(name).nextElementSibling?.textContent).toBe(value);
    }
    expect(
      within(dialog).getByText(
        '이 기기에서 마지막으로 연 설정은 메모리 256 MiB, 반복 3회, 병렬 4입니다.',
      ),
    ).toBeTruthy();
    expect(document.activeElement?.textContent?.trim()).toBe('취소');
    expect(host().inert).toBe(true);

    await user.click(within(dialog).getByRole('button', { name: '취소' }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
    expect(backend.calls).toContain('unlock_cancel');
    expect(host().inert).toBe(false);

    await unlockWith(user, FAKE_PASSWORD);
    const again = await screen.findByRole('alertdialog');
    await user.click(within(again).getByRole('button', { name: '계속' }));
    expect(await screen.findByRole('region', { name: '항목 목록' })).toBeTruthy();
    expect(backend.calls).toContain('unlock_confirm_kdf');
  });
});

describe('무거운 KDF 확인: 기준값이 없을 때', () => {
  beforeEach(installFakeResizeObserver);

  it('마지막으로 연 설정이 없으면 기본 설정과 비교했다고 적습니다', async () => {
    const { user } = setup({ unlock: 'confirm_kdf_default' });
    await unlockWith(user, FAKE_PASSWORD);
    const dialog = await screen.findByRole('alertdialog', { name: '이 볼트를 여시겠습니까?' });
    expect(
      within(dialog).getByText(
        (_, node) =>
          node?.textContent ===
          '이 볼트의 설정이 기본 설정보다 무겁습니다.\n다른 사람이 볼트 파일을 바꿨을 수 있으면 열지 마십시오.',
      ),
    ).toBeTruthy();
    expect(
      within(dialog).getByText('기본 설정은 메모리 256 MiB, 반복 3회, 병렬 4입니다.'),
    ).toBeTruthy();
    // 사실이 아닌 "마지막으로 연"이 어디에도 없습니다.
    expect(dialog.textContent).not.toContain('마지막으로 연');
  });

  it('기준값이 있으면 마지막으로 연 설정이라고 적습니다', async () => {
    const { user } = setup({ unlock: 'confirm_kdf' });
    await unlockWith(user, FAKE_PASSWORD);
    const dialog = await screen.findByRole('alertdialog');
    expect(dialog.textContent).toContain('이 기기에서 마지막으로 연 것보다 무겁습니다.');
    expect(dialog.textContent).not.toContain('기본 설정');
  });

  it('English도 두 문구로 나뉩니다', async () => {
    const { user } = setup({ unlock: 'confirm_kdf_default' }, 'en');
    await screen.findByRole('heading', { name: 'Vault is locked' });
    await user.type(screen.getByLabelText('Master password'), FAKE_PASSWORD);
    await user.click(button('Unlock'));
    const dialog = await screen.findByRole('alertdialog', { name: 'Open this vault?' });
    expect(
      within(dialog).getByText('This vault asks for more than the default settings.', {
        exact: false,
      }),
    ).toBeTruthy();
    expect(
      within(dialog).getByText(
        'The default settings are 256 MiB of memory, 3 passes, and 4 threads.',
      ),
    ).toBeTruthy();
  });
});

describe('앱 버전이 낮음', () => {
  beforeEach(installFakeResizeObserver);

  it('제목, 두 문장, 업데이트 방법만 둡니다', async () => {
    const { user } = setup({ unlock: 'app_too_old' });
    await unlockWith(user, FAKE_PASSWORD);
    expect(await screen.findByRole('heading', { name: '앱 업데이트가 필요합니다' })).toBeTruthy();
    expect(
      screen.getByText(
        (_, node) =>
          node?.textContent === '이 볼트는 PassVault 1.4 이상에서 열립니다.\n지금 앱은 1.2입니다.',
      ),
    ).toBeTruthy();
    expect(button('업데이트 방법')).toBeTruthy();
    expect(screen.queryByLabelText('마스터 비밀번호')).toBeNull();
  });
});

describe('복구 키로 열기', () => {
  beforeEach(installFakeResizeObserver);

  const recovery = () => screen.getByLabelText('복구 키') as HTMLTextAreaElement;

  async function toRecover(user: ReturnType<typeof userEvent.setup>) {
    await screen.findByRole('heading', { name: '볼트가 잠겨 있습니다' });
    await user.click(button('비밀번호를 잊으셨습니까? 복구 키 사용'));
    await screen.findByRole('heading', { name: '복구 키로 볼트를 엽니다' });
  }

  it('24단어가 되어야 다음을 누를 수 있고 단어 수를 셉니다', async () => {
    const { user } = setup();
    await toRecover(user);
    expect(screen.queryByText(/\d+ \/ \d+/)).toBeNull();
    expect(screen.getByText('복구 키로 열면 새 마스터 비밀번호를 만들어야 합니다.')).toBeTruthy();
    expect(recovery().getAttribute('spellcheck')).toBe('false');
    expect(recovery().getAttribute('autocomplete')).toBe('off');
    await fill(user, recovery(), FAKE_WORDS.slice(0, 18).join(' '));
    expect(screen.getByText('24단어 중 18단어')).toBeTruthy();
    expect(disabled('다음')).toBe(true);
    await user.type(recovery(), ` ${FAKE_WORDS.slice(18).join(' ')}`);
    expect(screen.getByText('24단어 중 24단어')).toBeTruthy();
    expect(disabled('다음')).toBe(false);
  });

  it('훅이 받지 않는 길이는 보내지 않고 복구 키가 아니라고 알립니다', async () => {
    const { backend, user } = setup();
    await toRecover(user);
    const long = Array.from({ length: 24 }, () => 'x'.repeat(43)).join(' ');
    recovery().value = long;
    recovery().dispatchEvent(new Event('input', { bubbles: true }));
    await user.click(button('다음'));
    expect(await screen.findByText('복구 키가 아닙니다. 단어와 순서를 확인하십시오.')).toBeTruthy();
    expect(recovery().value).toBe('');
    expect(backend.calls).not.toContain('recover_check');
  });

  it('다른 볼트의 키는 칸 아래에 알리고 보낸 단어를 비웁니다', async () => {
    const { user } = setup();
    await toRecover(user);
    await fill(user, recovery(), [...FAKE_WORDS].reverse().join(' '));
    await user.click(button('다음'));
    expect(
      await screen.findByText('이 볼트의 복구 키가 아닙니다. 적어 둔 단어를 확인하십시오.'),
    ).toBeTruthy();
    expect(recovery().value).toBe('');
    expect(recovery().getAttribute('aria-invalid')).toBe('true');
  });

  it('맞으면 새 비밀번호를 받아 열고, 이전은 잠금 화면으로 갑니다', async () => {
    const { backend, user } = setup();
    await toRecover(user);
    await user.click(button('이전'));
    await toRecover(user);
    await fill(user, recovery(), FAKE_WORDS.join(' '));
    await user.click(button('다음'));
    await screen.findByRole('heading', { name: '마스터 비밀번호를 만듭니다' });
    expect(screen.queryByText('1 / 3')).toBeNull();
    expect(document.body.innerHTML).not.toContain(FAKE_WORDS.join(' '));

    // 이전: Rust가 든 복구 키를 버리고 24단어로 돌아갑니다.
    await user.click(button('이전'));
    await screen.findByRole('heading', { name: '복구 키로 볼트를 엽니다' });
    expect(backend.calls).toContain('unlock_cancel');
    await fill(user, recovery(), FAKE_WORDS.join(' '));
    await user.click(button('다음'));
    await screen.findByRole('heading', { name: '마스터 비밀번호를 만듭니다' });

    const password = 'test-secret-0003';
    await fill(user, screen.getByLabelText('마스터 비밀번호'), password);
    await fill(user, screen.getByLabelText('한 번 더 입력'), password);
    await waitFor(() => expect(disabled('다음')).toBe(false));
    await user.click(button('다음'));
    expect(await screen.findByRole('region', { name: '항목 목록' })).toBeTruthy();
    expect(backend.calls).toContain('recover_reset');
    expect(document.body.innerHTML).not.toContain(password);
  });
});
