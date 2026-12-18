// 메모장 가져오기를 확인합니다: 여는 곳(빈 볼트, 설정), 붙여넣기 → 미리보기(인식하지 못한 줄은 고르지 않음), 고른 줄만
// 저장(번호·제목만 보냄), 오류(칸 아래 문장, 주요 버튼 비활성), 저장 실패 Notice, 흔적 정리 안내의 줄 조건, 파일 열기,
// 나가거나 잠그면 칸과 줄을 비움.
import { render, screen, waitFor, within } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App.svelte';
import { installFakeResizeObserver } from '../lib/fixtures/resizeObserver';
import { createFakeBackend, type FakeBackendOptions } from '../../tests/support/fakeBackend';
import { FAKE_IMPORT_TEXT } from '../../tests/support/fakeImport';
import { FAKE_NOW } from '../../tests/support/fakeVault';

function setup(options: Partial<FakeBackendOptions> = {}, windows = false) {
  const backend = createFakeBackend({ appStatus: 'unlocked', ...options });
  const user = userEvent.setup();
  vi.spyOn(navigator, 'userAgent', 'get').mockReturnValue(
    windows ? 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' : 'Mozilla/5.0 (Macintosh)',
  );
  const view = render(App, { backend, locale: 'ko', clock: () => FAKE_NOW });
  return { backend, user, view };
}

type User = ReturnType<typeof userEvent.setup>;

const button = (name: string | RegExp) => screen.getByRole('button', { name });
const disabled = (name: string | RegExp) => button(name).getAttribute('aria-disabled') === 'true';
const source = () => screen.getByLabelText('붙여넣은 내용') as HTMLTextAreaElement;
const checkbox = (name: string) => screen.getByRole('checkbox', { name }) as HTMLInputElement;

async function openFromSettings(user: User) {
  const nav = await screen.findByRole('navigation', { name: '볼트 탐색' });
  await user.click(within(nav).getByRole('button', { name: '설정' }));
  await user.click(await screen.findByRole('button', { name: '메모장에서 가져오기' }));
  await screen.findByRole('heading', { name: '메모장에서 가져오기' });
}

async function paste(user: User, text: string) {
  await user.click(source());
  await user.paste(text);
}

describe('메모장 가져오기', () => {
  beforeEach(installFakeResizeObserver);
  afterEach(() => vi.restoreAllMocks());

  it('빈 볼트의 "메모장에서 가져오기"로 열고, 붙여넣기 전에는 주요 버튼이 비활성입니다', async () => {
    const { user } = setup({ vault: 'empty' });
    await user.click(await screen.findByRole('button', { name: '메모장에서 가져오기' }));
    await screen.findByRole('heading', { name: '메모장에서 가져오기' });
    expect(screen.getByRole('heading', { name: '인식한 항목 0개' })).toBeTruthy();
    expect(screen.getByText('붙여넣은 내용에서 인식한 항목이 여기에 나옵니다.')).toBeTruthy();
    expect(disabled('항목 0개 가져오기')).toBe(true);
    await user.click(button('볼트로 돌아가기'));
    await screen.findByRole('heading', { name: '볼트가 비어 있습니다' });
  });

  it('붙여 넣으면 나눈 줄을 보이고, 인식하지 못한 줄은 고르지 않은 채 둡니다', async () => {
    const { backend, user } = setup();
    await openFromSettings(user);
    await paste(user, FAKE_IMPORT_TEXT);
    await screen.findByRole('heading', { name: '인식한 항목 4개' });
    expect(checkbox('GitHub 가져오기').checked).toBe(true);
    expect(checkbox('환경변수 묶음 1 가져오기').checked).toBe(true);
    expect(checkbox('"회의 3시" 줄을 메모로 가져오기').checked).toBe(false);
    expect(screen.getByText('변수 3개')).toBeTruthy();
    expect(screen.getByText('인식하지 못한 줄')).toBeTruthy();
    await waitFor(() => expect(disabled('항목 4개 가져오기')).toBe(false));
    // 값은 목록에 보이지 않습니다.
    expect(document.body.textContent).not.toContain('sk_test_example');
    expect(backend.calls.filter((c) => c === 'import_preview')).toHaveLength(1);
  });

  it('고른 줄의 번호와 제목만 보내 저장하고, 칸을 비운 뒤 흔적 정리 안내를 띄웁니다', async () => {
    const { backend, user } = setup();
    await openFromSettings(user);
    await paste(user, FAKE_IMPORT_TEXT);
    await screen.findByRole('heading', { name: '인식한 항목 4개' });
    await user.click(checkbox('Vercel 가져오기'));
    await user.click(checkbox('"회의 3시" 줄을 메모로 가져오기'));
    await waitFor(() => expect(disabled('항목 4개 가져오기')).toBe(false));
    const saving = backend.importSave.bind(backend);
    let sent: Parameters<typeof backend.importSave> | undefined;
    backend.importSave = (...args) => {
      sent = args;
      return saving(...args);
    };
    await user.click(button('항목 4개 가져오기'));
    const dialog = await screen.findByRole('dialog', { name: '원본에 남은 평문을 정리하십시오' });
    expect(sent?.[0]).toBe(FAKE_IMPORT_TEXT);
    expect(sent?.[1]).toEqual([
      { index: 0, title: 'GitHub' },
      { index: 2, title: '환경변수 묶음 1' },
      { index: 3, title: '공유기 관리자' },
      { index: 4, title: '회의 3시' },
    ]);
    expect(sent?.[2]).toBe(5);
    expect(source().value).toBe('');
    // 흔적 정리 줄: 원본 파일(항상), 키(환경변수를 가져옴, 이름 순), 비밀번호(로그인 2개). Windows가 아니면 메모장 탭은 없습니다.
    const steps = within(dialog).getAllByRole('checkbox');
    expect(
      steps.map((step) => step.closest('label')?.textContent?.replace(/\s+/g, ' ').trim()),
    ).toEqual([
      '원본 메모 파일을 지우고 휴지통을 비웁니다',
      '평문으로 두었던 키 3개를 재발급합니다 API_KEY, DATABASE_URL, REDIS_URL',
      '평문으로 두었던 비밀번호 2개를 바꿉니다',
    ]);
    expect(within(dialog).getByText(/항목 4개를 볼트로 옮겼습니다/)).toBeTruthy();
    await user.click(within(dialog).getByRole('button', { name: '완료' }));
    await screen.findByRole('navigation', { name: '볼트 탐색' });
    expect(screen.getAllByText('회의 3시').length).toBeGreaterThan(0);
  });

  it('Windows에서는 메모장 탭 줄이 있고, 환경변수·로그인이 없으면 그 줄이 없습니다', async () => {
    const { user } = setup({}, true);
    await openFromSettings(user);
    await paste(user, '회의 3시');
    const row = await screen.findByRole('checkbox', { name: '"회의 3시" 줄을 메모로 가져오기' });
    await user.click(row);
    await waitFor(() => expect(disabled('항목 1개 가져오기')).toBe(false));
    await user.click(button('항목 1개 가져오기'));
    const dialog = await screen.findByRole('dialog');
    const steps = within(dialog).getAllByRole('checkbox');
    expect(
      steps.map((step) => step.closest('label')?.textContent?.replace(/\s+/g, ' ').trim()),
    ).toEqual([
      '원본 메모 파일을 지우고 휴지통을 비웁니다',
      '메모장에 열려 있는 탭을 닫습니다 Windows 메모장은 저장하지 않은 탭도 디스크에 남깁니다.',
    ]);
    await user.click(within(dialog).getByRole('button', { name: '나중에 하기' }));
    await screen.findByRole('navigation', { name: '볼트 탐색' });
  });

  it.each([
    [
      'import_too_large',
      'x'.repeat(524_289),
      '붙여넣은 내용이 너무 큽니다. 512 KB 이하로 나누어 붙여넣으십시오.',
    ],
    [
      'import_control',
      'a\u0007b',
      '붙여넣은 내용에 쓸 수 없는 제어 문자가 있습니다. 지우고 다시 붙여넣으십시오.',
    ],
  ])('오류(%s)는 칸 아래 문장이고 줄과 주요 버튼을 비웁니다', async (_code, text, message) => {
    const { user } = setup();
    await openFromSettings(user);
    source().value = text;
    source().dispatchEvent(new Event('input', { bubbles: true }));
    await screen.findByText(message);
    expect(source().getAttribute('aria-invalid')).toBe('true');
    expect(screen.getByRole('heading', { name: '인식한 항목 0개' })).toBeTruthy();
    expect(disabled('항목 0개 가져오기')).toBe(true);
    // 고치면 다시 나눕니다.
    source().value = FAKE_IMPORT_TEXT;
    source().dispatchEvent(new Event('input', { bubbles: true }));
    await screen.findByRole('heading', { name: '인식한 항목 4개' });
    expect(source().getAttribute('aria-invalid')).toBeNull();
  });

  it('저장 실패는 목록 위 Notice이고 붙여 넣은 글은 그대로입니다', async () => {
    const { user } = setup({ write: 'save_failed' });
    await openFromSettings(user);
    await paste(user, FAKE_IMPORT_TEXT);
    await waitFor(() => expect(disabled('항목 4개 가져오기')).toBe(false));
    await user.click(button('항목 4개 가져오기'));
    await screen.findByText('볼트를 저장하지 못했습니다. 다시 시도하십시오.');
    expect(source().value).toBe(FAKE_IMPORT_TEXT);
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('"파일 열기"는 글을 칸에 넣지 않고 이름과 줄만 보이며, 저장은 글 없이 보냅니다', async () => {
    const { user, backend } = setup();
    await openFromSettings(user);
    await user.click(button('파일 열기'));
    await screen.findByRole('heading', { name: '인식한 항목 4개' });
    expect(source().value).toBe('');
    expect(screen.getByText(/notes.txt 파일을 열었습니다/)).toBeTruthy();
    expect(document.body.textContent).not.toContain('example-pass-1');
    const saving = backend.importSave.bind(backend);
    let sentText: string | null | undefined;
    backend.importSave = (text, picks, total) => {
      sentText = text;
      return saving(text, picks, total);
    };
    await waitFor(() => expect(disabled('항목 4개 가져오기')).toBe(false));
    await user.click(button('항목 4개 가져오기'));
    await screen.findByRole('dialog');
    expect(sentText).toBeNull();
    expect(backend.calls).not.toContain('import_preview');
  });

  it('파일을 연 뒤 칸에 붙여 넣으면 연 파일을 버리고 칸의 글을 가져옵니다', async () => {
    const { user, backend } = setup();
    await openFromSettings(user);
    await user.click(button('파일 열기'));
    await screen.findByText(/notes.txt 파일을 열었습니다/);
    await paste(user, '회의 3시');
    await screen.findByRole('heading', { name: '인식한 항목 0개' });
    expect(backend.calls).toContain('import_close_file');
    expect(screen.queryByText(/notes.txt 파일을 열었습니다/)).toBeNull();
  });

  it('주석은 가져오지 않는다고 적고, 비밀값처럼 보이는 첫 줄은 번호 제목입니다', async () => {
    const { user } = setup();
    await openFromSettings(user);
    await paste(user, 'A=1 # 운영\nB=2\n\nAKIAEXAMPLEEXAMPLE0001');
    await screen.findByText('변수 2개, 주석 1줄은 가져오지 않습니다');
    expect(checkbox('메모 1 가져오기').checked).toBe(false);
    expect(document.body.textContent).not.toContain('메모 1AKIA');
  });

  it('파일이 너무 크면 칸 아래 오류입니다', async () => {
    const { user } = setup({ importFile: 'import_too_large' });
    await openFromSettings(user);
    await user.click(button('파일 열기'));
    await screen.findByText('붙여넣은 내용이 너무 큽니다. 512 KB 이하로 나누어 붙여넣으십시오.');
  });

  it('볼트로 돌아가면 칸과 줄을 비우고, 다시 열면 빈 상태입니다', async () => {
    const { user } = setup();
    await openFromSettings(user);
    await paste(user, FAKE_IMPORT_TEXT);
    await screen.findByRole('heading', { name: '인식한 항목 4개' });
    const field = source();
    await user.click(button('볼트로 돌아가기'));
    await screen.findByRole('navigation', { name: '볼트 탐색' });
    expect(field.value).toBe('');
    expect(document.body.textContent).not.toContain('dev@example.com / example-pass-1');
    await openFromSettings(user);
    expect(source().value).toBe('');
    expect(screen.getByRole('heading', { name: '인식한 항목 0개' })).toBeTruthy();
  });

  it('잠근 뒤의 미리보기·저장은 vault_locked입니다(Rust는 import.rs 테스트)', async () => {
    const { backend } = setup();
    await backend.lock();
    await expect(backend.importPreview(FAKE_IMPORT_TEXT)).rejects.toEqual({ code: 'vault_locked' });
    await expect(
      backend.importSave(FAKE_IMPORT_TEXT, [{ index: 0, title: 'a' }], 5),
    ).rejects.toEqual({ code: 'vault_locked' });
    await expect(backend.importOpenFile()).rejects.toEqual({ code: 'vault_locked' });
  });
});
