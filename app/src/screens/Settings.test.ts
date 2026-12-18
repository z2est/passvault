// 설정 화면을 확인합니다: 보안 설정 고르기와 약하게 바꿀 때의 재입력, 비밀번호 변경, "유출이 의심됩니다"와 복구 키
// 재발급(키 교체), 옛 키 4개, 설정 위 Notice, "설정 열기", 업데이트 방법 대화상자. 비밀번호가 상태·DOM에 남지 않는지도
// 봅니다.
import { render, screen, waitFor, within } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it } from 'vitest';
import App from '../App.svelte';
import { installFakeResizeObserver } from '../lib/fixtures/resizeObserver';
import { APP_VERSION } from '../lib/version';
import {
  FAKE_PASSWORD,
  FAKE_VERIFY,
  FAKE_WORDS,
  createFakeBackend,
  type FakeBackendOptions,
} from '../../tests/support/fakeBackend';
import { FAKE_NOW } from '../../tests/support/fakeVault';

const NEW_PASSWORD = 'test-secret-0002';

function setup(options: Partial<FakeBackendOptions> = {}) {
  const backend = createFakeBackend({ appStatus: 'unlocked', ...options });
  const user = userEvent.setup();
  render(App, { backend, locale: 'ko', clock: () => FAKE_NOW });
  return { backend, user };
}

type User = ReturnType<typeof userEvent.setup>;

const input = (label: string) => screen.getByLabelText(label) as HTMLInputElement;

/**
 * 글을 붙여넣습니다. 한 글자씩 치면 키마다 입력 이벤트와 다시 그리기가 돌아, 부하가 높을 때(load 50) 이 파일이 vitest 5초
 * 제한을 넘겼습니다(Backup.test.ts와 같은 까닭). 한 글자씩 치는 동작은 Lock.test.ts의 잠금 해제와 단어 수 세기가
 * 봅니다.
 */
async function fill(user: User, field: HTMLElement, text: string) {
  await user.click(field);
  await user.paste(text);
}
const button = (name: string | RegExp) => screen.getByRole('button', { name });
const disabled = (name: string | RegExp) => button(name).getAttribute('aria-disabled') === 'true';

async function openSettings(user: User) {
  const nav = await screen.findByRole('navigation', { name: '볼트 탐색' });
  await user.click(within(nav).getByRole('button', { name: '설정' }));
  await screen.findByRole('heading', { name: '설정' });
  await waitFor(() => expect(button(/자동 잠금/).textContent).toContain('10분'));
}

/** 세 단어 확인 화면에서 물은 단어를 모두 맞게 칩니다. */
async function confirmWords(user: User) {
  await screen.findByRole('heading', { name: '세 단어를 확인합니다' });
  for (const position of FAKE_VERIFY) {
    const field = input(`${position}번째 단어`);
    // 후보가 하나만 남아 WordSuggest가 채우면(끝에 띄어쓰기) 멈춥니다(Setup.test.ts와 같음).
    for (const letter of FAKE_WORDS[position - 1] ?? '') {
      if (field.value.endsWith(' ')) break;
      await user.type(field, letter);
    }
    await user.type(field, '{Enter}');
  }
  await waitFor(() => expect(disabled('복구 키 교체 완료')).toBe(false));
}

describe('설정', () => {
  beforeEach(installFakeResizeObserver);

  it('지금 값을 보이고 볼트로 돌아갑니다', async () => {
    const { backend, user } = setup();
    await openSettings(user);
    expect(button(/클립보드 자동 삭제/).textContent).toContain('30초');
    expect(backend.calls).toContain('settings_get');
    await user.click(button('볼트로 돌아가기'));
    await screen.findByRole('navigation', { name: '볼트 탐색' });
  });

  it('짧게 바꾸면 묻지 않고 적용해 설정으로 돌아갑니다', async () => {
    const { backend, user } = setup();
    await openSettings(user);
    await user.click(button(/자동 잠금/));
    const group = screen.getByRole('radiogroup', { name: '자동 잠금' });
    const current = within(group).getByRole('radio', { checked: true });
    expect(current.textContent).toContain('10분');
    expect(current.textContent).toContain('기본');
    await user.click(within(group).getByRole('radio', { name: '5분' }));
    await waitFor(() => expect(button(/자동 잠금/).textContent).toContain('5분'));
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(backend.calls.filter((c) => c === 'settings_set')).toHaveLength(1);
  });

  it('길게 바꾸면 비밀번호를 다시 받고, 틀리면 칸 아래에 알리고 칸을 비웁니다', async () => {
    const { user } = setup();
    await openSettings(user);
    await user.click(button(/클립보드 자동 삭제/));
    await user.click(screen.getByRole('radio', { name: '2분' }));
    const dialog = await screen.findByRole('dialog', {
      name: '클립보드 삭제 시간을 2분으로 늘리시겠습니까?',
    });
    const field = within(dialog).getByLabelText('마스터 비밀번호') as HTMLInputElement;
    expect(document.activeElement).toBe(field);
    await fill(user, field, 'wrong-password-0003');
    await user.click(within(dialog).getByRole('button', { name: '변경' }));
    await within(dialog).findByText('비밀번호가 맞지 않습니다. 다시 입력하십시오.');
    expect(field.value).toBe('');
    // 취소하면 목록에 머물고 값은 그대로입니다.
    await user.click(within(dialog).getByRole('button', { name: '취소' }));
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(screen.getByRole('radio', { checked: true }).textContent).toContain('30초');
    // 맞는 비밀번호면 적용하고 설정으로 돌아갑니다.
    await user.click(screen.getByRole('radio', { name: '2분' }));
    const again = await screen.findByRole('dialog');
    await fill(user, within(again).getByLabelText('마스터 비밀번호'), FAKE_PASSWORD);
    await user.click(within(again).getByRole('button', { name: '변경' }));
    await waitFor(() => expect(button(/클립보드 자동 삭제/).textContent).toContain('2분'));
    expect(document.body.innerHTML).not.toContain(FAKE_PASSWORD);
  });

  it('목록에 없는 지금 값은 크기 순서 자리에 한 줄로 보입니다', async () => {
    const { user } = setup({ settings: { autoLockSecs: 420 } });
    await openSettings(user).catch(() => undefined);
    await waitFor(() => expect(button(/자동 잠금/).textContent).toContain('7분'));
    await user.click(button(/자동 잠금/));
    const radios = screen
      .getAllByRole('radio')
      .map((r) => r.textContent?.replace(/\s+/g, ' ').trim());
    expect(radios.slice(0, 4)).toEqual(['1분', '5분', '7분', '10분 기본']);
    expect(screen.getByRole('radio', { checked: true }).textContent).toContain('7분');
  });

  it('저장하지 못하면 맨 위 Notice로 알리고 값은 그대로입니다', async () => {
    const { user } = setup({ settingsWrite: 'save_failed' });
    await openSettings(user);
    await user.click(button(/자동 잠금/));
    await user.click(screen.getByRole('radio', { name: '1분' }));
    await screen.findByText('설정을 저장하지 못했습니다. 다시 시도하십시오.');
    expect(screen.getByRole('radio', { checked: true }).textContent).toContain('10분');
  });

  it('비밀번호를 바꾸면 설정 위 Notice로 알리고 세 칸을 비웁니다', async () => {
    const { backend, user } = setup();
    await openSettings(user);
    await user.click(button('마스터 비밀번호 변경'));
    await screen.findByRole('heading', { name: '마스터 비밀번호를 바꿉니다' });
    expect(screen.getByText(/이미 내보낸 백업은 이전 비밀번호로 열립니다/)).toBeTruthy();
    await fill(user, input('지금 비밀번호'), 'wrong-password-0003');
    await fill(user, input('새 비밀번호'), NEW_PASSWORD);
    await fill(user, input('한 번 더 입력'), NEW_PASSWORD);
    await waitFor(() => expect(disabled('비밀번호 변경')).toBe(false));
    await user.click(button('비밀번호 변경'));
    await screen.findByText('비밀번호가 맞지 않습니다. 다시 입력하십시오.');
    for (const label of ['지금 비밀번호', '새 비밀번호', '한 번 더 입력']) {
      expect(input(label).value).toBe('');
    }
    expect(document.activeElement).toBe(input('지금 비밀번호'));

    await fill(user, input('지금 비밀번호'), FAKE_PASSWORD);
    await fill(user, input('새 비밀번호'), NEW_PASSWORD);
    await fill(user, input('한 번 더 입력'), NEW_PASSWORD);
    await waitFor(() => expect(disabled('비밀번호 변경')).toBe(false));
    await user.click(button('비밀번호 변경'));
    await screen.findByText(/마스터 비밀번호를 바꿨습니다/);
    expect(backend.calls).not.toContain('rotate_begin');
    expect(document.body.innerHTML).not.toContain(NEW_PASSWORD);
  });

  it('"유출이 의심됩니다"는 키 교체로 새 24단어와 세 단어 확인을 거칩니다', async () => {
    const { backend, user } = setup();
    await openSettings(user);
    await user.click(button('마스터 비밀번호 변경'));
    await user.click(await screen.findByRole('checkbox', { name: '유출이 의심됩니다' }));
    expect(screen.getByText(/볼트 키와 복구 키를 새로 만들고/)).toBeTruthy();
    await fill(user, input('지금 비밀번호'), FAKE_PASSWORD);
    await fill(user, input('새 비밀번호'), NEW_PASSWORD);
    await fill(user, input('한 번 더 입력'), NEW_PASSWORD);
    await waitFor(() => expect(disabled('변경과 키 교체')).toBe(false));
    await user.click(button('변경과 키 교체'));
    await screen.findByRole('heading', { name: '새 복구 키를 적어 두십시오' });
    await waitFor(() => expect(screen.getAllByRole('listitem')).toHaveLength(24));
    expect(screen.queryByText('1 / 3')).toBeNull();
    await user.click(button('적어 두었습니다'));
    await confirmWords(user);
    await user.click(button('복구 키 교체 완료'));
    await screen.findByText(/마스터 비밀번호와 복구 키를 바꿨습니다/);
    expect(backend.calls).toContain('rotate_finish');
    expect(backend.calls).not.toContain('password_change');
  });

  it('복구 키 재발급: 이전으로 나가면 키 교체를 버립니다. 끝나면 첨부 결과도 알립니다', async () => {
    const { backend, user } = setup({ rotateResult: { blobsLeft: true, blobsUnreadable: 0 } });
    await openSettings(user);
    await user.click(button('복구 키 재발급'));
    await screen.findByRole('heading', { name: '복구 키를 새로 만듭니다' });
    expect(disabled('새 복구 키 만들기')).toBe(true);
    await fill(user, input('마스터 비밀번호'), FAKE_PASSWORD);
    await user.click(button('새 복구 키 만들기'));
    await screen.findByRole('heading', { name: '새 복구 키를 적어 두십시오' });
    await user.click(button('이전'));
    await screen.findByRole('heading', { name: '복구 키를 새로 만듭니다' });
    expect(backend.calls).toContain('rotate_cancel');

    await fill(user, input('마스터 비밀번호'), FAKE_PASSWORD);
    await user.click(button('새 복구 키 만들기'));
    await screen.findByRole('heading', { name: '새 복구 키를 적어 두십시오' });
    await user.click(button('적어 두었습니다'));
    await confirmWords(user);
    await user.click(button('복구 키 교체 완료'));
    await screen.findByText(/복구 키를 교체했습니다/);
    expect(screen.getByText(/첨부 일부는 다음에 볼트를 열 때 새 키로 옮깁니다/)).toBeTruthy();
  });

  it('키 교체를 끝내지 못하면 확인 화면의 버튼 위에 새 복구 키를 버리지 말라고 알립니다', async () => {
    const { user } = setup({ settingsWrite: 'save_failed' });
    await openSettings(user);
    await user.click(button('복구 키 재발급'));
    await fill(user, await screen.findByLabelText('마스터 비밀번호'), FAKE_PASSWORD);
    await user.click(button('새 복구 키 만들기'));
    await user.click(await screen.findByRole('button', { name: '적어 두었습니다' }));
    await confirmWords(user);
    await user.click(button('복구 키 교체 완료'));
    await screen.findByText(
      '키 교체를 저장하지 못했습니다. 새 복구 키를 버리지 말고 다시 시도하십시오.',
    );
  });

  it('옛 키 4개면 재발급과 유출 의심 변경의 주요 버튼을 막고 알립니다', async () => {
    const { user } = setup({ settings: { rotateBlocked: 'sync' } });
    await openSettings(user);
    await user.click(button('복구 키 재발급'));
    await screen.findByText(/이전 키 4개가 남아 있어 키를 새로 만들 수 없습니다/);
    await fill(user, input('마스터 비밀번호'), FAKE_PASSWORD);
    expect(disabled('새 복구 키 만들기')).toBe(true);
    await user.click(button('이전'));
    await user.click(button('마스터 비밀번호 변경'));
    await user.click(await screen.findByRole('checkbox', { name: '유출이 의심됩니다' }));
    expect(screen.getByText(/이전 키 4개가 남아 있어/)).toBeTruthy();
    await fill(user, input('지금 비밀번호'), FAKE_PASSWORD);
    await fill(user, input('새 비밀번호'), NEW_PASSWORD);
    await fill(user, input('한 번 더 입력'), NEW_PASSWORD);
    expect(disabled('변경과 키 교체')).toBe(true);
  });

  it('혼자 쓰는 볼트가 첨부 때문에 막히면 동기화가 아니라 첨부 안내입니다', async () => {
    const { user } = setup({ settings: { rotateBlocked: 'attachments' } });
    await openSettings(user);
    await user.click(button('복구 키 재발급'));
    await screen.findByText(/열 수 없는 첨부가 있어 이전 키를 정리하지 못했습니다/);
    expect(screen.queryByText(/모든 기기를 동기화하면/)).toBeNull();
    await fill(user, input('마스터 비밀번호'), FAKE_PASSWORD);
    expect(disabled('새 복구 키 만들기')).toBe(true);
  });

  it('보안 설정을 되돌렸다는 알림의 "설정 열기"는 같은 문구를 설정 위에 둡니다', async () => {
    const { user } = setup({ appStatus: 'locked', unlock: 'settings_rejected' });
    await fill(user, await screen.findByLabelText('마스터 비밀번호'), FAKE_PASSWORD);
    await user.keyboard('{Enter}');
    await user.click(await screen.findByRole('button', { name: '설정 열기' }));
    await screen.findByRole('heading', { name: '설정' });
    expect(screen.getByText(/보안 설정을 확인하지 못해 기본값으로 되돌렸습니다/)).toBeTruthy();
    await user.click(button('볼트로 돌아가기'));
    await screen.findByRole('navigation', { name: '볼트 탐색' });
    expect(screen.queryByText(/보안 설정을 확인하지 못해/)).toBeNull();
  });
});

describe('업데이트 방법', () => {
  beforeEach(installFakeResizeObserver);

  it('앱 업데이트 안내의 링크는 앱 안 대화상자를 엽니다(요구 버전 포함)', async () => {
    const user = userEvent.setup();
    const backend = createFakeBackend({ appStatus: 'locked', unlock: 'app_too_old' });
    render(App, { backend, locale: 'ko' });
    await fill(user, await screen.findByLabelText('마스터 비밀번호'), FAKE_PASSWORD);
    await user.keyboard('{Enter}');
    await user.click(await screen.findByRole('button', { name: '업데이트 방법' }));
    const dialog = await screen.findByRole('dialog', { name: '앱을 업데이트하는 방법' });
    expect(within(dialog).getByText('지금 앱 버전')).toBeTruthy();
    expect(within(dialog).getByText('볼트가 요구하는 버전')).toBeTruthy();
    expect(within(dialog).getByText('1.4')).toBeTruthy();
    await user.click(within(dialog).getByRole('button', { name: '닫기' }));
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('잠금 해제를 거듭 틀렸을 때는 요구 버전 줄 없이 이 앱 버전만 보입니다', async () => {
    const user = userEvent.setup();
    const backend = createFakeBackend({ appStatus: 'locked' });
    render(App, { backend, locale: 'ko' });
    for (let n = 0; n < 2; n += 1) {
      await fill(user, await screen.findByLabelText('마스터 비밀번호'), 'wrong-password-0003');
      await user.keyboard('{Enter}');
      await screen.findByText('비밀번호가 맞지 않습니다. 다시 입력하십시오.');
    }
    await user.click(await screen.findByRole('button', { name: '업데이트 방법' }));
    const dialog = await screen.findByRole('dialog', { name: '앱을 업데이트하는 방법' });
    expect(within(dialog).getByText(APP_VERSION)).toBeTruthy();
    expect(within(dialog).queryByText('볼트가 요구하는 버전')).toBeNull();
  });
});
