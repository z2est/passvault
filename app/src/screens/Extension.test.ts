// 앱 쪽 브라우저 확장을 확인합니다: 설정 "브라우저 확장" 묶음(켤 때 본인 확인, 조건부 줄, 다시 등록 결과), 확장
// 복사 확인 대화상자(맞지 않는 항목·맞는 항목), 확장 복사 Toast.
import { render, screen, waitFor, within } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it } from 'vitest';
import App from '../App.svelte';
import { installFakeResizeObserver } from '../lib/fixtures/resizeObserver';
import {
  FAKE_PASSWORD,
  createFakeBackend,
  fakeConfirmView,
  type FakeBackendOptions,
} from '../../tests/support/fakeBackend';
import { FAKE_NOW } from '../../tests/support/fakeVault';

function setup(options: Partial<FakeBackendOptions> = {}) {
  const backend = createFakeBackend({ appStatus: 'unlocked', ...options });
  const user = userEvent.setup();
  render(App, { backend, locale: 'ko', clock: () => FAKE_NOW });
  return { backend, user };
}

type User = ReturnType<typeof userEvent.setup>;

const button = (name: string | RegExp) => screen.getByRole('button', { name });
const toggle = (name: string | RegExp) => screen.getByRole('switch', { name });

async function openSettings(user: User) {
  const nav = await screen.findByRole('navigation', { name: '볼트 탐색' });
  await user.click(within(nav).getByRole('button', { name: '설정' }));
  await screen.findByRole('heading', { name: '브라우저 확장' });
}

/** 볼트를 연 뒤 확장 이벤트를 듣기 시작할 때까지 기다립니다(놓친 요청을 한 번 물음). */
async function listening(backend: ReturnType<typeof createFakeBackend>) {
  await waitFor(() => expect(backend.calls).toContain('ext_confirm_get'));
}

describe('설정의 브라우저 확장 묶음', () => {
  beforeEach(installFakeResizeObserver);

  it('연결 켜기는 본인 확인을 거치고, 취소하면 꺼진 채이며, 끄기는 묻지 않습니다', async () => {
    const { backend, user } = setup();
    await openSettings(user);
    expect(toggle('브라우저 확장 연결').getAttribute('aria-checked')).toBe('false');
    await user.click(toggle('브라우저 확장 연결'));
    let dialog = await screen.findByRole('dialog', { name: '브라우저 확장 연결을 켜시겠습니까?' });
    await user.type(within(dialog).getByLabelText('마스터 비밀번호'), 'wrong-password-0003');
    await user.click(within(dialog).getByRole('button', { name: '변경' }));
    await within(dialog).findByText('비밀번호가 맞지 않습니다. 다시 입력하십시오.');
    await user.click(within(dialog).getByRole('button', { name: '취소' }));
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(toggle('브라우저 확장 연결').getAttribute('aria-checked')).toBe('false');

    await user.click(toggle('브라우저 확장 연결'));
    dialog = await screen.findByRole('dialog');
    await user.type(within(dialog).getByLabelText('마스터 비밀번호'), FAKE_PASSWORD);
    await user.click(within(dialog).getByRole('button', { name: '변경' }));
    await waitFor(() =>
      expect(toggle('브라우저 확장 연결').getAttribute('aria-checked')).toBe('true'),
    );
    expect(document.body.innerHTML).not.toContain(FAKE_PASSWORD);

    const before = backend.calls.filter((call) => call === 'settings_set').length;
    await user.click(toggle('브라우저 확장 연결'));
    await waitFor(() =>
      expect(toggle('브라우저 확장 연결').getAttribute('aria-checked')).toBe('false'),
    );
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(backend.calls.filter((call) => call === 'settings_set')).toHaveLength(before + 1);
  });

  it('확장 복사 확인은 켜기는 바로, 끄기는 본인 확인을 거칩니다. 보조 문구가 있습니다', async () => {
    const { user } = setup();
    await openSettings(user);
    const confirm = () => toggle(/확장에서 복사할 때 앱에서 확인/);
    expect(confirm().textContent).toContain('꺼도 주소가 맞지 않는 항목은 항상 확인합니다.');
    await user.click(confirm());
    await waitFor(() => expect(confirm().getAttribute('aria-checked')).toBe('true'));
    expect(screen.queryByRole('dialog')).toBeNull();
    await user.click(confirm());
    const dialog = await screen.findByRole('dialog', {
      name: '확장에서 복사할 때 앱에서 확인을 끄시겠습니까?',
    });
    await user.type(within(dialog).getByLabelText('마스터 비밀번호'), FAKE_PASSWORD);
    await user.click(within(dialog).getByRole('button', { name: '변경' }));
    await waitFor(() => expect(confirm().getAttribute('aria-checked')).toBe('false'));
  });

  it('알림 줄은 연결이 켜져 있고 알림을 보낼 수 없을 때만 보이고 "시스템 설정 열기"를 둡니다', async () => {
    const { backend, user } = setup({
      settings: { extensionConnection: true, extensionNotifications: false },
    });
    await openSettings(user);
    const line = await screen.findByText(/알림이 꺼져 있습니다\./);
    expect(line.textContent).toContain('앱 창이 뒤에 있으면 확장 복사를 앱에서 확인합니다.');
    await user.click(button('시스템 설정 열기'));
    expect(backend.calls).toContain('ext_open_notification_settings');
  });

  it('알림을 보낼 수 있거나 연결이 꺼져 있으면 알림 줄이 없습니다', async () => {
    for (const settings of [
      { extensionConnection: true, extensionNotifications: true },
      { extensionConnection: false, extensionNotifications: false },
    ]) {
      const { user } = setup({ settings });
      await openSettings(user);
      expect(screen.queryByText(/알림이 꺼져 있습니다\./)).toBeNull();
      document.body.innerHTML = '';
    }
  });

  it('등록이 바뀌었으면 맨 위 줄과 "다시 등록"이 있고, 시스템 폴더에 남으면 위 Notice와 "폴더 열기"입니다', async () => {
    const { backend, user } = setup({
      settings: { extensionRegistration: 'changed', extensionConnection: true },
      reregister: 'remains',
    });
    await openSettings(user);
    const rows = screen.getAllByRole('alert');
    expect(rows[0]?.textContent).toContain('다른 프로그램이 브라우저 연결 설정을 바꿨습니다.');
    await user.click(button('다시 등록'));
    await screen.findByText(
      /다시 등록했지만 시스템 폴더에 다른 브라우저 연결 설정이 남아 있습니다\./,
    );
    await user.click(button('폴더 열기'));
    expect(backend.calls).toContain('ext_reveal_system_manifest');
  });

  it('다시 등록하지 못하면 위 Notice로 알리고, 성공하면 등록 줄이 사라집니다', async () => {
    const failed = setup({
      settings: { extensionRegistration: 'changed' },
      reregister: 'failed',
    });
    await openSettings(failed.user);
    await failed.user.click(button('다시 등록'));
    await screen.findByText('다시 등록하지 못했습니다. 다시 시도하십시오.');
    document.body.innerHTML = '';

    const ok = setup({ settings: { extensionRegistration: 'changed' } });
    await openSettings(ok.user);
    await ok.user.click(button('다시 등록'));
    await waitFor(() =>
      expect(screen.queryByText('다른 프로그램이 브라우저 연결 설정을 바꿨습니다.')).toBeNull(),
    );
  });
});

describe('확장 복사 확인 대화상자', () => {
  beforeEach(installFakeResizeObserver);

  it('맞지 않는 항목: 제목·두 문장·표가 있고 "취소"가 처음 초점입니다. 취소하면 답하고 닫습니다', async () => {
    const { backend, user } = setup();
    await listening(backend);
    backend.emitExtConfirm(fakeConfirmView(false));
    const dialog = await screen.findByRole('alertdialog', {
      name: '다른 사이트에 비밀번호를 복사하시겠습니까?',
    });
    expect(dialog.textContent).toContain('브라우저 확장이 Example 비밀번호를 요청했습니다.');
    expect(dialog.textContent).toContain(
      '지금 브라우저의 주소가 이 항목에 저장된 주소와 다릅니다.',
    );
    const terms = within(dialog)
      .getAllByRole('term')
      .map((term) => term.textContent);
    expect(terms).toEqual(['항목', '저장된 주소', '브라우저 주소']);
    expect(dialog.querySelector('dl')?.textContent?.replace(/\s+/g, '')).toContain(
      '브라우저주소login.examp1e.com',
    );
    expect(document.activeElement).toBe(within(dialog).getByRole('button', { name: '취소' }));
    // 뒤 화면은 대화상자가 떠 있는 동안 inert입니다.
    expect(document.querySelector<HTMLElement>('.app')?.inert).toBe(true);
    await user.click(within(dialog).getByRole('button', { name: '취소' }));
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(backend.calls).toContain('ext_confirm_answer');
    expect(backend.clipboard).toBeUndefined();
  });

  it('맞는 항목: "다릅니다" 문장이 없고, "복사"는 넣은 뒤 확장 Toast를 띄웁니다', async () => {
    const { backend, user } = setup();
    await listening(backend);
    backend.emitExtConfirm(fakeConfirmView(true));
    const dialog = await screen.findByRole('alertdialog', {
      name: '확장 요청으로 비밀번호를 복사하시겠습니까?',
    });
    expect(dialog.textContent).not.toContain('다릅니다');
    await user.click(within(dialog).getByRole('button', { name: '복사' }));
    await screen.findByText('확장 요청으로 GitHub 비밀번호를 복사했습니다');
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(backend.clipboard).toBe('test-secret-0001');
  });

  it('알릴 수 없어 돌린 아이디 복사는 "아이디" 문구입니다(맞는 항목, 맞지 않는 항목)', async () => {
    const { backend } = setup();
    await listening(backend);
    backend.emitExtConfirm({ ...fakeConfirmView(true), field: 'username' });
    let dialog = await screen.findByRole('alertdialog', {
      name: '확장 요청으로 아이디를 복사하시겠습니까?',
    });
    expect(dialog.textContent).toContain('브라우저 확장이 GitHub 아이디를 요청했습니다.');
    backend.emitExtConfirm({ ...fakeConfirmView(false), request: 2, field: 'username' });
    dialog = await screen.findByRole('alertdialog', {
      name: '다른 사이트에 아이디를 복사하시겠습니까?',
    });
    expect(dialog.textContent).toContain('브라우저 확장이 Example 아이디를 요청했습니다.');
  });

  it('다른 대화상자가 열려 있으면 겹치지 않고, 그것이 닫힌 뒤에 띄웁니다', async () => {
    const { backend, user } = setup();
    await openSettings(user);
    await listening(backend);
    await user.click(toggle('브라우저 확장 연결'));
    const own = await screen.findByRole('dialog', { name: '브라우저 확장 연결을 켜시겠습니까?' });
    backend.emitExtConfirm(fakeConfirmView(false));
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(screen.queryByRole('alertdialog')).toBeNull();
    await user.click(within(own).getByRole('button', { name: '취소' }));
    await screen.findByRole('alertdialog', { name: '다른 사이트에 비밀번호를 복사하시겠습니까?' });
  });

  it('미뤘다 띄울 때는 다시 묻고, 그사이 Rust가 버렸으면 띄우지 않으며 남아 있으면 띄웁니다', async () => {
    const { backend, user } = setup();
    await openSettings(user);
    await listening(backend);
    await user.click(toggle('브라우저 확장 연결'));
    let own = await screen.findByRole('dialog', { name: '브라우저 확장 연결을 켜시겠습니까?' });
    backend.emitExtConfirm(fakeConfirmView(false));
    backend.expireExtConfirm();
    const gets = () => backend.calls.filter((name) => name === 'ext_confirm_get').length;
    let asked = gets();
    // 잠깐이라도 떴다 닫히지 않는지 봅니다.
    let shown = false;
    const watch = new MutationObserver(() => {
      shown ||= document.querySelector('[role="alertdialog"]') !== null;
    });
    watch.observe(document.body, { childList: true, subtree: true });
    await user.click(within(own).getByRole('button', { name: '취소' }));
    await waitFor(() => expect(gets()).toBe(asked + 1));
    await new Promise((resolve) => setTimeout(resolve, 20));
    watch.disconnect();
    expect(shown).toBe(false);

    await user.click(toggle('브라우저 확장 연결'));
    own = await screen.findByRole('dialog', { name: '브라우저 확장 연결을 켜시겠습니까?' });
    backend.emitExtConfirm({ ...fakeConfirmView(true), request: 2 });
    asked = gets();
    await user.click(within(own).getByRole('button', { name: '취소' }));
    await screen.findByRole('alertdialog', { name: '확장 요청으로 비밀번호를 복사하시겠습니까?' });
    expect(gets()).toBe(asked + 1);
  });

  it('볼트를 열 때 이미 기다리던 요청은 곧바로 띄웁니다(이벤트를 놓친 경우)', async () => {
    setup({ extConfirm: fakeConfirmView(false) });
    await screen.findByRole('alertdialog', { name: '다른 사이트에 비밀번호를 복사하시겠습니까?' });
  });
});

describe('확장 복사 Toast', () => {
  beforeEach(installFakeResizeObserver);

  it('메인 화면은 복사 Toast 자리에, 설정은 화면 아래에 확장 문장으로 띄웁니다', async () => {
    const { backend, user } = setup();
    await listening(backend);
    backend.emitExtCopied({ title: 'GitHub', field: 'username' });
    await screen.findByText('확장 요청으로 GitHub 아이디를 복사했습니다');
    await openSettings(user);
    backend.emitExtCopied({ title: 'GitHub', field: 'password' });
    await screen.findByText('확장 요청으로 GitHub 비밀번호를 복사했습니다');
  });

  it('메인 화면에 복사 Toast 자리가 없으면(편집 중, 검색 결과 없음) 화면 아래에 띄웁니다', async () => {
    const { backend, user } = setup();
    await listening(backend);
    await user.click(await screen.findByRole('button', { name: '편집' }));
    backend.emitExtCopied({ title: 'GitHub', field: 'password' });
    await screen.findByText('확장 요청으로 GitHub 비밀번호를 복사했습니다');
    await user.click(screen.getByRole('button', { name: '취소' }));

    await user.type(screen.getByRole('searchbox', { name: '볼트 검색' }), 'zzz');
    await screen.findByText(/찾은 항목이 없습니다|없습니다/);
    backend.emitExtCopied({ title: 'Example', field: 'username' });
    await screen.findByText('확장 요청으로 Example 아이디를 복사했습니다');
  });

  it('메인 화면에서 다시 복사하면 앞의 확장 복사 Toast는 설정에서도, 돌아와서도 다시 뜨지 않습니다', async () => {
    const { backend, user } = setup();
    await listening(backend);
    backend.emitExtCopied({ title: 'Example', field: 'username' });
    await screen.findByText('확장 요청으로 Example 아이디를 복사했습니다');
    const list = screen.getByRole('region', { name: '항목 목록' });
    await user.click(within(list).getByText('GitHub'));
    await screen.findByRole('heading', { name: 'GitHub' });
    await user.click(screen.getByRole('button', { name: '비밀번호 복사' }));
    await screen.findByText('비밀번호를 복사했습니다');
    expect(screen.queryByText(/확장 요청으로/)).toBeNull();
    await openSettings(user);
    expect(screen.queryByText(/확장 요청으로/)).toBeNull();
    await user.click(screen.getByRole('button', { name: '볼트로 돌아가기' }));
    await screen.findByRole('region', { name: '항목 목록' });
    expect(screen.queryByText(/확장 요청으로/)).toBeNull();
  });
});
