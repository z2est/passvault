// 항목 추가·편집·삭제·충돌 해결의 동작을 확인합니다.
// - 편집을 열 때 기존 비밀값을 받지 않고(vault_reveal 없음), 그대로 둔 비밀 칸은 null(바꾸지 않음)로 보냅니다.
// - eye로 한 칸만 불러오고, 가릴 때 고치지 않았으면 버립니다.
// - 저장이 실패하면 칸을 그대로 두고 알립니다. 성공하면 목록과 상세를 다시 받습니다.
// - 삭제는 확인 대화상자(처음 초점 취소, 실행만 danger)를 거칩니다. 뒤 화면은 inert입니다.
// - 충돌한 칸의 "이 값 사용"이 vault_resolve를 부릅니다(비밀 칸, 공개 칸).
// - 첨부 내보내기가 동기화 폴더면 저장 경고(처음 초점 "다른 폴더 선택")를 띄웁니다.
import { render, screen, waitFor, within } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App.svelte';
import { installFakeResizeObserver } from '../lib/fixtures/resizeObserver';
import { createFakeBackend, type FakeBackendOptions } from '../../tests/support/fakeBackend';
import { FAKE_NOW } from '../../tests/support/fakeVault';

function setup(options: Partial<FakeBackendOptions> = {}) {
  const backend = createFakeBackend({ appStatus: 'unlocked', ...options });
  const user = userEvent.setup();
  render(App, { backend, locale: 'ko', clock: () => FAKE_NOW });
  return { backend, user };
}

type User = ReturnType<typeof userEvent.setup>;

const list = () => screen.getByRole('region', { name: '항목 목록' });

/**
 * 글을 붙여넣습니다. 한 글자씩 치면 키마다 입력 이벤트와 다시 그리기가 돌아, 부하가 높을 때(load 50) 이 파일이 vitest 5초
 * 제한을 넘겼습니다(Backup.test.ts와 같은 까닭). 한 글자씩 치는 동작은 Lock.test.ts의 잠금 해제와 단어 수 세기가
 * 봅니다.
 */
async function fill(user: User, field: HTMLElement, text: string) {
  await user.click(field);
  await user.paste(text);
}
const frame = () => document.querySelector('.frame') as HTMLElement;

async function openGitHub(user: ReturnType<typeof userEvent.setup>) {
  await screen.findByRole('heading', { name: 'api-server / production' });
  await user.click(within(list()).getByText('GitHub'));
  await screen.findByRole('heading', { name: 'GitHub' });
  await user.click(screen.getByRole('button', { name: '편집' }));
  await screen.findByRole('heading', { name: '항목 편집' });
}

describe('편집', () => {
  beforeEach(installFakeResizeObserver);
  afterEach(() => vi.restoreAllMocks());

  it('편집을 열 때 비밀값을 받지 않고, 바꾼 칸만 보냅니다', async () => {
    const { backend, user } = setup();
    await openGitHub(user);
    expect(backend.calls).not.toContain('vault_reveal');
    expect(document.body.innerHTML).not.toContain('test-secret-0001');
    const password = screen.getByLabelText('비밀번호') as HTMLInputElement;
    expect(password.type).toBe('password');
    expect(password.value).toBe('');
    expect(password.getAttribute('spellcheck')).toBe('false');
    expect(password.getAttribute('autocomplete')).toBe('off');
    expect(password.placeholder).toMatch(/^•+$/);

    const username = screen.getByLabelText('아이디') as HTMLInputElement;
    expect(username.value).toBe('dev@example.com');
    await user.clear(username);
    await user.type(username, 'ops@example.com');
    await user.click(screen.getByRole('button', { name: '저장' }));
    await screen.findByRole('heading', { name: 'GitHub' });
    expect(backend.lastEdit).toMatchObject({
      kind: 'login',
      title: null,
      tags: null,
      username: 'ops@example.com',
      url: null,
      password: null,
      notes: null,
      vars: null,
      envPaste: null,
      file: false,
    });
    expect(within(list()).getByText('ops@example.com')).toBeTruthy();
  });

  it('eye는 그 칸 하나만 불러오고, 고치지 않은 채 가리면 버립니다. 고친 값은 보냅니다', async () => {
    const { backend, user } = setup();
    await openGitHub(user);
    const password = screen.getByLabelText('비밀번호') as HTMLInputElement;
    await user.click(screen.getByRole('button', { name: '비밀번호 보기' }));
    await waitFor(() => expect(password.value).toBe('test-secret-0001'));
    expect(password.type).toBe('text');
    expect(backend.calls.filter((c) => c === 'vault_reveal')).toHaveLength(1);
    await user.click(screen.getByRole('button', { name: '비밀번호 가리기' }));
    expect(password.value).toBe('');
    expect(password.type).toBe('password');

    await user.type(password, 'test-secret-0009');
    await user.click(screen.getByRole('button', { name: '저장' }));
    await screen.findByRole('heading', { name: 'GitHub' });
    expect(backend.lastEdit?.password).toBe('test-secret-0009');
    expect(backend.lastEdit?.username).toBeNull();
  });

  it('기존 값이 있는 칸에 쳤다가 모두 지우면 바꾸지 않음(null)이고, 불러온 값을 비울 때만 지웁니다', async () => {
    const { backend, user } = setup();
    await openGitHub(user);
    const password = screen.getByLabelText('비밀번호') as HTMLInputElement;
    const notes = screen.getByLabelText('메모') as HTMLTextAreaElement;
    // 쳤다가 모두 지움: 다시 점 자리 표시이고 null을 보냅니다.
    await user.type(password, 'x');
    await user.clear(password);
    expect(password.placeholder).toMatch(/^•+$/);
    await user.type(notes, 'y');
    await user.clear(notes);
    expect(notes.placeholder).toMatch(/^•+$/);
    await user.click(screen.getByRole('button', { name: '저장' }));
    await screen.findByRole('heading', { name: 'GitHub' });
    expect(backend.lastEdit?.password).toBeNull();
    expect(backend.lastEdit?.notes).toBeNull();

    // 불러온 값을 모두 지움: 빈 문자열(칸 지우기)을 보냅니다.
    await user.click(screen.getByRole('button', { name: '편집' }));
    await screen.findByRole('heading', { name: '항목 편집' });
    const loaded = screen.getByLabelText('비밀번호') as HTMLInputElement;
    await user.click(screen.getByRole('button', { name: '비밀번호 보기' }));
    await waitFor(() => expect(loaded.value).toBe('test-secret-0001'));
    await user.clear(loaded);
    const memo = screen.getByLabelText('메모') as HTMLTextAreaElement;
    await user.click(screen.getByRole('button', { name: '메모 보기' }));
    await waitFor(() => expect(memo.value).toBe('test-note-0001'));
    await user.clear(memo);
    await user.click(screen.getByRole('button', { name: '저장' }));
    await screen.findByRole('heading', { name: 'GitHub' });
    expect(backend.lastEdit?.password).toBe('');
    expect(backend.lastEdit?.notes).toBe('');
  });

  it('환경변수 값도 쳤다가 지우면 바꾸지 않음이고, 불러온 값을 비우면 빈 값입니다', async () => {
    const { backend, user } = setup();
    await screen.findByRole('heading', { name: 'api-server / production' });
    await user.click(within(list()).getByText('web / staging'));
    await screen.findByRole('heading', { name: 'web / staging' });
    await user.click(screen.getByRole('button', { name: '편집' }));
    await screen.findByRole('heading', { name: '항목 편집' });
    const value = screen.getByLabelText('COOKIE_DOMAIN 값') as HTMLInputElement;
    await user.type(value, 'z');
    await user.clear(value);
    await user.click(screen.getByRole('button', { name: '저장' }));
    await screen.findByRole('heading', { name: 'web / staging' });
    expect(backend.lastEdit?.vars).toBeNull();

    await user.click(screen.getByRole('button', { name: '편집' }));
    await screen.findByRole('heading', { name: '항목 편집' });
    const again = screen.getByLabelText('COOKIE_DOMAIN 값') as HTMLInputElement;
    await user.click(screen.getByRole('button', { name: 'COOKIE_DOMAIN 값 보기' }));
    await waitFor(() => expect(again.value).not.toBe(''));
    await user.clear(again);
    await user.click(screen.getByRole('button', { name: '저장' }));
    await screen.findByRole('heading', { name: 'web / staging' });
    expect(backend.lastEdit?.vars?.find((v) => v.name === 'COOKIE_DOMAIN')).toEqual({
      name: 'COOKIE_DOMAIN',
      from: 'COOKIE_DOMAIN',
      value: '',
    });
  });

  it('저장이 실패하면 칸을 그대로 두고 알립니다', async () => {
    const { user } = setup({ write: 'vault_changed' });
    await openGitHub(user);
    const password = screen.getByLabelText('비밀번호') as HTMLInputElement;
    await user.type(password, 'test-secret-0009');
    await user.click(screen.getByRole('button', { name: '저장' }));
    expect(
      await screen.findByText(
        '볼트 파일이 앱 밖에서 바뀌어 저장하지 않았습니다. 고친 내용은 그대로 있습니다.',
      ),
    ).toBeTruthy();
    expect(screen.getByRole('heading', { name: '항목 편집' })).toBeTruthy();
    expect(password.value).toBe('test-secret-0009');
  });

  it('새 항목: 종류를 고르고 저장하면 목록에 생기고 그 항목을 엽니다', async () => {
    const { backend, user } = setup();
    await screen.findByRole('heading', { name: 'api-server / production' });
    await user.click(screen.getByRole('button', { name: '새 항목' }));
    await screen.findByRole('heading', { name: '새 항목' });
    expect(screen.queryByRole('button', { name: '항목 삭제' })).toBeNull();
    const save = screen.getByRole('button', { name: '저장' });
    expect(save.getAttribute('aria-disabled')).toBe('true');
    await user.click(screen.getByRole('button', { name: '메모' }));
    expect(screen.getByRole('button', { name: '메모' }).getAttribute('aria-pressed')).toBe('true');
    await fill(user, screen.getByLabelText('제목'), 'Test note');
    await fill(user, screen.getByLabelText('태그'), 'work, , home, work');
    await fill(user, screen.getByLabelText('본문'), 'test-note-0009');
    await user.click(save);
    await screen.findByRole('heading', { name: 'Test note' });
    expect(backend.lastEdit).toMatchObject({
      id: null,
      kind: 'note',
      title: 'Test note',
      tags: ['work', 'home'],
      notes: 'test-note-0009',
    });
  });

  it('환경변수: 이름 바꾸기·지우기·추가와 붙여넣기를 보내고, 틀린 이름은 저장을 막습니다', async () => {
    const { backend, user } = setup();
    await screen.findByRole('heading', { name: 'api-server / production' });
    await user.click(within(list()).getByText('web / staging'));
    await screen.findByRole('heading', { name: 'web / staging' });
    await user.click(screen.getByRole('button', { name: '편집' }));
    await screen.findByRole('heading', { name: '항목 편집' });
    expect(backend.calls).not.toContain('vault_reveal');
    const first = screen.getByRole('textbox', { name: '1번째 변수 이름' }) as HTMLInputElement;
    expect(first.value).toBe('COOKIE_DOMAIN');
    await user.clear(first);
    await user.type(first, '1BAD');
    expect(await screen.findByText(/변수 이름은 영문자/)).toBeTruthy();
    expect(screen.getByRole('button', { name: '저장' }).getAttribute('aria-disabled')).toBe('true');
    await user.clear(first);
    await user.type(first, 'COOKIE_HOST');
    await user.click(screen.getByRole('button', { name: 'DATABASE_URL 삭제' }));
    await user.click(screen.getByRole('button', { name: '변수 추가' }));
    const added = screen
      .getAllByRole('textbox', { name: /번째 변수 이름/ })
      .at(-1) as HTMLInputElement;
    await user.type(added, 'NEW_KEY');
    await fill(user, screen.getByLabelText('NEW_KEY 값'), 'test-secret-0042');
    await fill(user, screen.getByLabelText('.env 붙여넣기'), 'EXTRA=1');
    await user.click(screen.getByRole('button', { name: '저장' }));
    await screen.findByRole('heading', { name: 'web / staging' });
    const vars = backend.lastEdit?.vars ?? [];
    expect(vars.find((v) => v.name === 'COOKIE_HOST')).toEqual({
      name: 'COOKIE_HOST',
      from: 'COOKIE_DOMAIN',
      value: null,
    });
    expect(vars.some((v) => v.from === 'DATABASE_URL')).toBe(false);
    expect(vars.find((v) => v.name === 'NEW_KEY')).toEqual({
      name: 'NEW_KEY',
      from: null,
      value: 'test-secret-0042',
    });
    expect(backend.lastEdit?.envPaste).toBe('EXTRA=1');
  });

  it('삭제는 확인 대화상자를 거치고, 열린 동안 뒤 화면은 inert입니다', async () => {
    const { backend, user } = setup();
    await openGitHub(user);
    await user.click(screen.getByRole('button', { name: '항목 삭제' }));
    const dialog = await screen.findByRole('alertdialog', {
      name: 'GitHub 항목을 삭제하시겠습니까?',
    });
    expect(frame().inert).toBe(true);
    expect(document.activeElement?.textContent?.trim()).toBe('취소');
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(backend.calls).not.toContain('vault_delete_entry');
    await user.click(screen.getByRole('button', { name: '항목 삭제' }));
    await screen.findByRole('alertdialog');
    void dialog;
    await user.click(screen.getByRole('button', { name: '삭제' }));
    await waitFor(() => expect(within(list()).queryByText('GitHub')).toBeNull());
    expect(backend.calls).toContain('vault_delete_entry');
    expect(screen.queryByRole('heading', { name: '항목 편집' })).toBeNull();
  });

  it('충돌한 비밀 칸의 "이 값 사용"은 고른 값의 도트로 vault_resolve를 부릅니다', async () => {
    const { backend, user } = setup();
    await screen.findByRole('heading', { name: 'api-server / production' });
    const use = screen.getAllByRole('button', { name: /값 사용$/ });
    expect(use).toHaveLength(2);
    await user.click(use[1] as HTMLElement);
    await waitFor(() => expect(backend.calls).toContain('vault_resolve'));
    await waitFor(() =>
      expect(screen.queryAllByRole('button', { name: /값 사용$/ })).toHaveLength(0),
    );
  });

  it('첨부를 동기화 폴더에 내보내면 저장 경고를 띄우고 "다른 폴더 선택"이 처음 초점입니다', async () => {
    const { backend, user } = setup({ exportFolder: 'icloud' });
    await screen.findByRole('heading', { name: 'api-server / production' });
    await user.click(within(list()).getByText('gcp-service-account.json'));
    await user.click(await screen.findByRole('button', { name: '편집' }));
    await user.click(await screen.findByRole('button', { name: '파일로 저장' }));
    const dialog = await screen.findByRole('alertdialog', {
      name: 'iCloud와 동기화되는 폴더에 저장하시겠습니까?',
    });
    expect(within(dialog).getByText('iCloud Drive › 문서')).toBeTruthy();
    expect(document.activeElement?.textContent?.trim()).toBe('다른 폴더 선택');
    await user.click(within(dialog).getByRole('button', { name: '여기에 저장' }));
    await waitFor(() => expect(backend.exported).toEqual(['gcp-service-account.json']));
    expect(screen.queryByRole('alertdialog')).toBeNull();
  });

  it('파일 바꾸기는 Rust의 대화상자 결과(이름, 크기)만 받고 저장할 때 file을 보냅니다', async () => {
    const { backend, user } = setup({ pick: { name: 'new.json', size: '5000' } });
    await screen.findByRole('heading', { name: 'api-server / production' });
    await user.click(within(list()).getByText('gcp-service-account.json'));
    await user.click(await screen.findByRole('button', { name: '편집' }));
    await user.click(await screen.findByRole('button', { name: '다른 파일로 바꾸기' }));
    expect(await screen.findByText('new.json')).toBeTruthy();
    expect(screen.getByText('4.9 KB')).toBeTruthy();
    await user.click(screen.getByRole('button', { name: '저장' }));
    await waitFor(() => expect(backend.lastEdit?.file).toBe(true));
  });
});
