// 백업 내보내기, 복원(시작 화면), 가져오기(설정)를 확인합니다. 단계는 가짜 백엔드가
// 정하고(fakeBackend.ts), 화면이 받은 단계를 그리는지, 오류가 시작한 화면의 Notice로 가는지, 비밀번호가 칸·DOM에
// 남지 않는지 봅니다.
import { render, screen, waitFor, within } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App.svelte';
import { installFakeResizeObserver } from '../lib/fixtures/resizeObserver';
import {
  FAKE_PASSWORD,
  FAKE_WORDS,
  createFakeBackend,
  type FakeBackendOptions,
} from '../../tests/support/fakeBackend';
import { FAKE_NOW } from '../../tests/support/fakeVault';

type User = ReturnType<typeof userEvent.setup>;

function setup(options: Partial<FakeBackendOptions> = {}, locale: 'ko' | 'en' = 'ko') {
  const backend = createFakeBackend({ appStatus: 'unlocked', locale, ...options });
  const user = userEvent.setup();
  render(App, { backend, locale, clock: () => FAKE_NOW });
  return { backend, user };
}

/**
 * 복구 키 24단어를 붙여넣습니다. 한 글자씩 치면(단어 둘 × 150자 남짓) 키마다 입력 이벤트와 다시 그리기가 돌아, 부하가
 * 높을 때 이 파일이 5초 제한을 넘겼습니다. 한 글자씩 치는 동작은 Lock.test.ts가 봅니다.
 */
async function pasteWords(user: User, field: HTMLElement, words: string) {
  await user.click(field);
  await user.paste(words);
}

const button = (name: string | RegExp) => screen.getByRole('button', { name });
const disabled = (name: string | RegExp) => button(name).getAttribute('aria-disabled') === 'true';

async function openSettings(user: User) {
  const nav = await screen.findByRole('navigation', { name: '볼트 탐색' });
  await user.click(within(nav).getByRole('button', { name: '설정' }));
  await screen.findByRole('heading', { name: '설정' });
  await waitFor(() => expect(button(/자동 잠금/).textContent).toContain('10분'));
}

/** 설정의 "백업에서 가져오기"를 눌러 첫 대화상자를 기다립니다. */
async function startImport(
  user: User,
  name: string | RegExp,
  role: 'dialog' | 'alertdialog' = 'dialog',
) {
  await openSettings(user);
  await user.click(button('백업에서 가져오기'));
  return screen.findByRole(role, { name });
}

/** 같은 볼트 백업의 고르기(desktop-restore-mode)에서 하나를 골라 "계속"을 누릅니다. */
async function chooseMode(user: User, name: '합치기' | '골라서 가져오기') {
  const dialog = await screen.findByRole('dialog', { name: '백업을 어떻게 가져오시겠습니까?' });
  await user.click(within(dialog).getByRole('radio', { name }));
  await user.click(within(dialog).getByRole('button', { name: '계속' }));
}

/** 설정의 "백업에서 가져오기"에서 합치기를 골라 그다음 대화상자를 기다립니다. */
async function startMerge(
  user: User,
  name: string | RegExp,
  role: 'dialog' | 'alertdialog' = 'dialog',
) {
  await openSettings(user);
  await user.click(button('백업에서 가져오기'));
  await chooseMode(user, '합치기');
  return screen.findByRole(role, { name });
}

/** 설정의 Notice(맨 위 role=note)입니다. */
/** 공백을 다듬은 글입니다(Notice 안의 줄바꿈 문자는 그대로 둡니다). */
const text = (element: Element | null) => element?.textContent?.trim();

const notice = () => document.querySelector('.notice [role="note"]');

describe('설정의 데이터 묶음', () => {
  beforeEach(installFakeResizeObserver);

  it('백업 내보내기와 백업에서 가져오기 두 줄이 보안 아래에 있습니다', async () => {
    const { user } = setup();
    await openSettings(user);
    const headings = screen.getAllByRole('heading', { level: 2 }).map((h) => h.textContent);
    expect(headings).toEqual(['보안', '데이터', '브라우저 확장']);
    expect(button('백업 내보내기')).toBeTruthy();
    expect(button('백업에서 가져오기')).toBeTruthy();
    // 같은 묶음의 "메모장에서 가져오기"는 백업 두 줄 아래입니다.
    expect(button('메모장에서 가져오기')).toBeTruthy();
  });
});

/**
 * 내보내기는 저장 대화상자가 닫힐 때까지 250ms마다 진행을 묻습니다(Export.svelte, Working.svelte). 실제 시간을 기다리지
 * 않게 setInterval만 가짜로 두고 `nextPoll`로 한 번씩 넘깁니다. user-event와 findBy*는 setTimeout과
 * MutationObserver로 그대로 돕니다.
 */
function fakePolls() {
  vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
}

async function nextPoll() {
  await vi.advanceTimersByTimeAsync(250);
}

describe('백업 내보내기', () => {
  beforeEach(installFakeResizeObserver);
  afterEach(() => vi.useRealTimers());

  it('저장하면 파일 이름, 항목 수, 크기, 저장한 곳과 암호화 안내를 보입니다', async () => {
    const { backend, user } = setup();
    await openSettings(user);
    await user.click(button('백업 내보내기'));
    const dialog = await screen.findByRole('dialog', { name: '백업을 저장했습니다' });
    expect(within(dialog).getByText('passvault-2026-12-09.passvault-backup')).toBeTruthy();
    expect(within(dialog).getByText('항목 24개, 1.8 MB, USB 드라이브')).toBeTruthy();
    expect(within(dialog).getByRole('note').textContent).toContain(
      '이 파일은 지금의 비밀번호와 복구 키로만 열립니다.',
    );
    expect(within(dialog).queryByText(/백업에 넣지 못한 첨부/)).toBeNull();
    // 처음 초점은 "완료"입니다. "폴더에서 보기"는 대화상자를 닫지 않습니다.
    expect(document.activeElement).toBe(within(dialog).getByRole('button', { name: '완료' }));
    await user.click(within(dialog).getByRole('button', { name: '폴더에서 보기' }));
    expect(backend.calls).toContain('backup_reveal');
    expect(screen.getByRole('dialog', { name: '백업을 저장했습니다' })).toBeTruthy();
    await user.click(within(dialog).getByRole('button', { name: '완료' }));
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(notice()).toBeNull();
  });

  it('넣지 못한 첨부가 있으면 목록과 안내를 더합니다', async () => {
    const { user } = setup({ backupExport: 'partial' });
    await openSettings(user);
    await user.click(button('백업 내보내기'));
    const dialog = await screen.findByRole('dialog', { name: '백업을 저장했습니다' });
    expect(within(dialog).getByText('백업에 넣지 못한 첨부 2개', { selector: 'h3' })).toBeTruthy();
    expect(within(dialog).getByText('contract.pdf')).toBeTruthy();
    expect(within(dialog).getByText('영수증')).toBeTruthy();
    expect(
      within(dialog).getByText('열 수 없는 첨부는 이 백업으로 복원할 수 없습니다.'),
    ).toBeTruthy();
  });

  it('저장 대화상자를 닫으면 아무것도 보이지 않습니다', async () => {
    const { backend, user } = setup({ backupExport: 'cancel' });
    await openSettings(user);
    await user.click(button('백업 내보내기'));
    await waitFor(() => expect(backend.calls).toContain('backup_export'));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(notice()).toBeNull();
  });

  it('만드는 동안은 닫을 수 없고 버튼이 없으며 Esc를 받지 않고, 센 첨부를 알립니다', async () => {
    fakePolls();
    const { user } = setup({ backupExport: 'hold', backupProgress: { done: 4, total: 12 } });
    await openSettings(user);
    await user.click(button('백업 내보내기'));
    await nextPoll();
    const dialog = await screen.findByRole('dialog', { name: '백업을 만드는 중입니다' });
    expect(dialog.getAttribute('aria-busy')).toBe('true');
    expect(within(dialog).queryAllByRole('button')).toHaveLength(0);
    expect(within(dialog).getByText('첨부가 많으면 시간이 걸립니다.')).toBeTruthy();
    expect((await within(dialog).findByRole('status')).textContent).toBe(
      '첨부 12개 중 4개를 확인했습니다',
    );
    await user.keyboard('{Escape}');
    expect(screen.getByRole('dialog', { name: '백업을 만드는 중입니다' })).toBeTruthy();
  });

  it('저장 대화상자가 열린 동안(진행이 null)은 만드는 중 대화상자를 띄우지 않습니다', async () => {
    fakePolls();
    const { backend, user } = setup({ backupExport: 'hold', backupProgress: null });
    await openSettings(user);
    await user.click(button('백업 내보내기'));
    await nextPoll();
    await nextPoll();
    expect(backend.calls.filter((c) => c === 'backup_progress')).toHaveLength(2);
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('센 첨부가 없으면 진행 줄을 두지 않습니다', async () => {
    fakePolls();
    const { backend, user } = setup({ backupExport: 'hold' });
    await openSettings(user);
    await user.click(button('백업 내보내기'));
    await nextPoll();
    await screen.findByRole('dialog', { name: '백업을 만드는 중입니다' });
    await nextPoll();
    // 내보내기의 첫 물음, 일하는 대화상자가 열 때 한 번, 그 뒤 한 번입니다.
    expect(backend.calls.filter((c) => c === 'backup_progress')).toHaveLength(3);
    expect(screen.queryByRole('status')).toBeNull();
  });

  it('English 진행 문장은 "4 of 12 attachments checked"입니다', async () => {
    fakePolls();
    const { user } = setup({ backupExport: 'hold', backupProgress: { done: 4, total: 12 } }, 'en');
    const nav = await screen.findByRole('navigation', { name: 'Vault navigation' });
    await user.click(within(nav).getByRole('button', { name: 'Settings' }));
    await user.click(await screen.findByRole('button', { name: 'Export backup' }));
    await nextPoll();
    expect((await screen.findByRole('status')).textContent).toBe('4 of 12 attachments checked');
    expect(screen.getByRole('dialog', { name: 'Making the backup' })).toBeTruthy();
  });

  it.each([
    ['icloud', 'iCloud와 동기화되는 폴더에 백업하시겠습니까?', '사본이 iCloud에 남습니다.'],
    ['downloads', '다운로드 폴더에 백업하시겠습니까?', '사본이 다운로드 폴더에 남습니다.'],
  ] as const)('%s 폴더면 쓰기 전에 묻고 안전한 쪽에 초점을 둡니다', async (folder, title, body) => {
    const { backend, user } = setup({ backupExport: folder });
    await openSettings(user);
    await user.click(button('백업 내보내기'));
    const dialog = await screen.findByRole('alertdialog', { name: title });
    expect(dialog.textContent).toContain(body);
    expect(dialog.textContent).toContain(
      '볼트 밖에 저장한 사본은 PassVault가 지우거나 잠글 수 없습니다.',
    );
    expect(document.activeElement).toBe(
      within(dialog).getByRole('button', { name: '다른 폴더 선택' }),
    );
    // 아직 쓰지 않았습니다. "여기에 저장"이 쓰고 결과를 보입니다.
    expect(backend.calls).not.toContain('backup_export_confirm');
    await user.click(within(dialog).getByRole('button', { name: '여기에 저장' }));
    await screen.findByRole('dialog', { name: '백업을 저장했습니다' });
    expect(backend.calls).toContain('backup_export_confirm');
  });

  it('경고에서 Esc나 "다른 폴더 선택"은 버리고, 뒤는 저장 대화상자를 다시 엽니다', async () => {
    const { backend, user } = setup({ backupExport: 'icloud' });
    await openSettings(user);
    await user.click(button('백업 내보내기'));
    await screen.findByRole('alertdialog');
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
    expect(backend.calls.filter((c) => c === 'backup_export')).toHaveLength(1);
    await user.click(button('백업 내보내기'));
    const dialog = await screen.findByRole('alertdialog');
    await user.click(within(dialog).getByRole('button', { name: '다른 폴더 선택' }));
    await waitFor(() => expect(backend.calls.filter((c) => c === 'backup_export')).toHaveLength(3));
  });

  it.each([
    ['vault_changed', '백업하는 동안 볼트 파일이 바뀌었습니다.', '다시 시도'],
    ['file_failed', '백업을 저장하지 못했습니다.', '다시 시도'],
    ['backup_in_vault_folder', '볼트 폴더 안에는 저장할 수 없습니다.', '다른 폴더 선택'],
    ['backup_too_large', '백업이 너무 큽니다.', undefined],
  ] as const)('%s는 설정 맨 위 Notice로 알립니다', async (code, text, action) => {
    const { backend, user } = setup({ backupExport: code });
    await openSettings(user);
    await user.click(button('백업 내보내기'));
    await waitFor(() => expect(notice()?.textContent).toContain(text));
    expect(screen.queryByRole('dialog')).toBeNull();
    const buttons = within(notice() as HTMLElement).queryAllByRole('button');
    expect(buttons.map((b) => b.textContent?.trim())).toEqual(action === undefined ? [] : [action]);
    if (action !== undefined) {
      await user.click(buttons[0] as HTMLElement);
      await waitFor(() =>
        expect(backend.calls.filter((c) => c === 'backup_export')).toHaveLength(2),
      );
    }
  });

  it('설정의 다른 줄을 누르면 앞의 Notice를 지웁니다', async () => {
    const { user } = setup({ backupExport: 'backup_too_large' });
    await openSettings(user);
    await user.click(button('백업 내보내기'));
    await waitFor(() => expect(notice()).not.toBeNull());
    await user.click(button(/자동 잠금/));
    await user.click(button('설정으로 돌아가기'));
    expect(notice()).toBeNull();
  });
});

describe('백업에서 가져오기(합치기)', () => {
  beforeEach(installFakeResizeObserver);

  it('같은 볼트의 백업은 비밀번호 없이 확인하고 요약을 보인 뒤 합칩니다', async () => {
    const { backend, user } = setup();
    const dialog = await startMerge(user, /항목 5개가 바뀝니다/);
    expect(backend.calls).toEqual(expect.arrayContaining(['restore_open', 'restore_verify']));
    expect(backend.calls).not.toContain('restore_password');
    // 삭제·수정·추가 개수와 항목 이름, 합치기 전 상태를 저장했다는 안내입니다.
    expect(within(dialog).getByText('백업에서 온 변경입니다.', { exact: false })).toBeTruthy();
    const rows = within(dialog)
      .getAllByRole('term')
      .map((term) => [term.textContent, term.nextElementSibling?.textContent]);
    expect(rows).toEqual([
      ['삭제', '1개'],
      ['수정', '2개'],
      ['추가', '2개'],
    ]);
    expect(within(dialog).getByRole('list', { name: '바뀌는 항목' }).textContent).toContain(
      'GitHub',
    );
    expect(text(within(dialog).getByRole('note'))).toBe(
      '합치기 전 상태를 이 기기에 저장해 두었습니다.',
    );
    await user.click(within(dialog).getByRole('button', { name: '합치기' }));
    const done = await screen.findByRole('dialog', { name: '항목 5개를 합쳤습니다' });
    expect(backend.calls).toContain('restore_finish');
    await user.click(within(done).getByRole('button', { name: '완료' }));
    expect(screen.queryByRole('dialog')).toBeNull();
    // 설정에 머뭅니다.
    expect(screen.getByRole('heading', { name: '설정' })).toBeTruthy();
  });

  it('취소하면 Rust의 복원 상태를 버리고 설정으로 돌아갑니다', async () => {
    const { backend, user } = setup();
    const dialog = await startMerge(user, /항목 5개가 바뀝니다/);
    await user.click(within(dialog).getByRole('button', { name: '취소' }));
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(backend.calls).toContain('restore_cancel');
    expect(backend.calls).not.toContain('restore_finish');
  });

  it('쓰는 동안은 닫을 수 없는 일하는 대화상자를 보입니다', async () => {
    const { user } = setup({ restore: { hold: 'finish' } });
    const dialog = await startMerge(user, /항목 5개가 바뀝니다/);
    await user.click(within(dialog).getByRole('button', { name: '합치기' }));
    const working = await screen.findByRole('dialog', { name: '백업에서 가져오는 중입니다' });
    expect(working.getAttribute('aria-busy')).toBe('true');
    expect(within(working).queryAllByRole('button')).toHaveLength(0);
  });

  it('열 수 없는 첨부가 있으면 안전한 쪽(취소)이 오른쪽 primary이고 처음 초점입니다', async () => {
    const { backend, user } = setup({ restore: { blobs: true } });
    const dialog = await startMerge(user, '첨부 2개를 열 수 없습니다', 'alertdialog');
    expect(dialog.getAttribute('role')).toBe('alertdialog');
    expect(dialog.textContent).toContain('계속하면 이 첨부는 가져오지 않습니다.');
    expect(dialog.textContent).not.toContain('복원하지');
    expect(within(dialog).getByText('contract.pdf')).toBeTruthy();
    expect(within(dialog).getByText('receipt.png')).toBeTruthy();
    expect(
      within(dialog).getByText('어느 항목도 쓰지 않는 첨부 1개도 가져오지 않습니다.'),
    ).toBeTruthy();
    const buttons = within(dialog).getAllByRole('button');
    expect(buttons.map((b) => b.textContent?.trim())).toEqual(['계속', '취소']);
    expect(document.activeElement).toBe(buttons[1]);
    await user.click(buttons[0] as HTMLElement);
    await screen.findByRole('dialog', { name: /항목 5개가 바뀝니다/ });
    expect(backend.calls).toContain('restore_continue');
  });

  it('무거운 설정은 비밀번호를 받기 전에 묻고 "열지 않음"이 primary이고 처음 초점입니다', async () => {
    const { backend, user } = setup({ restore: { heavy: true, password: true } });
    const dialog = await startImport(user, '이 백업을 여시겠습니까?', 'alertdialog');
    expect(dialog.textContent).toContain('이 백업은 여는 데 메모리 1 GiB를 씁니다.');
    expect(dialog.textContent).toContain('다른 사람에게 받은 파일이면 열지 마십시오.');
    expect(within(dialog).getByText('passvault-2026-11-02.passvault-backup')).toBeTruthy();
    expect(within(dialog).getByText('보통 백업은 256 MiB를 씁니다')).toBeTruthy();
    expect(document.activeElement).toBe(within(dialog).getByRole('button', { name: '열지 않음' }));
    expect(backend.calls).not.toContain('restore_verify');
    await user.click(within(dialog).getByRole('button', { name: '열기' }));
    await screen.findByRole('dialog', { name: '백업의 마스터 비밀번호를 입력하십시오' });
    expect(backend.calls).toContain('restore_confirm_kdf');
  });

  it('"열지 않음"은 복원을 버립니다', async () => {
    const { backend, user } = setup({ restore: { heavy: true, password: true } });
    const dialog = await startImport(user, '이 백업을 여시겠습니까?', 'alertdialog');
    await user.click(within(dialog).getByRole('button', { name: '열지 않음' }));
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(backend.calls).toContain('restore_cancel');
  });

  it('다른 볼트의 백업은 비밀번호를 받고, 틀리면 칸 아래에 알리고 칸을 비웁니다', async () => {
    const { backend, user } = setup({ restore: { password: true } });
    const dialog = await startImport(user, '백업의 마스터 비밀번호를 입력하십시오');
    expect(within(dialog).getByText('2026년 9월 14일에 만든 백업')).toBeTruthy();
    const field = within(dialog).getByLabelText('마스터 비밀번호') as HTMLInputElement;
    expect(field.getAttribute('type')).toBe('password');
    expect(document.activeElement).toBe(field);
    await user.type(field, 'wrong-password-0003');
    await user.click(within(dialog).getByRole('button', { name: '열기' }));
    await within(dialog).findByText('비밀번호가 맞지 않습니다. 다시 입력하십시오.');
    expect(field.value).toBe('');
    expect(document.activeElement).toBe(field);
    await user.type(field, FAKE_PASSWORD);
    await user.keyboard('{Enter}');
    // 다른 볼트는 합치지 않고 고르기 목록으로 갑니다(고르기 대화상자 없음).
    await screen.findByRole('heading', { name: '백업에서 가져오기' });
    expect(backend.calls).not.toContain('restore_mode');
    expect(backend.calls.filter((c) => c === 'restore_password')).toHaveLength(2);
    expect(document.body.innerHTML).not.toContain(FAKE_PASSWORD);
  });

  it('복구 키로 열면 복구 키 화면을 거쳐 이어집니다(새 비밀번호는 받지 않음)', async () => {
    const { backend, user } = setup({ restore: { password: true } });
    const dialog = await startImport(user, '백업의 마스터 비밀번호를 입력하십시오');
    await user.click(within(dialog).getByRole('button', { name: '복구 키로 열기' }));
    await screen.findByRole('heading', { name: '복구 키로 백업을 엽니다' });
    // 가져오기는 새 비밀번호를 받지 않으므로 그 안내(Notice)를 두지 않습니다.
    expect(screen.queryByRole('note')).toBeNull();
    const words = screen.getByLabelText('복구 키') as HTMLTextAreaElement;
    await pasteWords(user, words, 'abandon '.repeat(24).trim());
    await user.click(button('다음'));
    await within(
      screen.getByRole('textbox', { name: '복구 키' }).parentElement as HTMLElement,
    ).findByText('이 백업의 복구 키가 아닙니다. 적어 둔 단어를 확인하십시오.');
    expect(words.value).toBe('');
    // 맞는 24단어는 고르기 목록으로 이어집니다.
    await pasteWords(user, words, FAKE_WORDS.join(' '));
    await user.click(button('다음'));
    await screen.findByRole('heading', { name: '백업에서 가져오기' });
    expect(backend.calls).not.toContain('restore_new_password');
  });

  it('복구 키 화면의 "이전"은 비밀번호 대화상자로 돌아갑니다', async () => {
    const { user } = setup({ restore: { password: true } });
    const dialog = await startImport(user, '백업의 마스터 비밀번호를 입력하십시오');
    await user.click(within(dialog).getByRole('button', { name: '복구 키로 열기' }));
    await screen.findByRole('heading', { name: '복구 키로 백업을 엽니다' });
    await user.click(button('이전'));
    await screen.findByRole('dialog', { name: '백업의 마스터 비밀번호를 입력하십시오' });
  });

  it('파일 열기 대화상자를 닫으면 아무것도 보이지 않습니다', async () => {
    const { backend, user } = setup({ restore: { cancel: true } });
    await openSettings(user);
    await user.click(button('백업에서 가져오기'));
    await waitFor(() => expect(backend.calls).toContain('restore_open'));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(notice()).toBeNull();
  });

  it('순서가 어긋나면(restore_state) 아무것도 보이지 않고 버립니다', async () => {
    const { backend, user } = setup({ restore: { error: 'restore_state' } });
    await openSettings(user);
    await user.click(button('백업에서 가져오기'));
    await waitFor(() => expect(backend.calls).toContain('restore_open'));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(notice()).toBeNull();
  });

  it.each([
    ['backup_invalid', '이 파일은 PassVault 백업이 아니거나 손상되었습니다.', []],
    ['file_failed', '이 파일은 PassVault 백업이 아니거나 손상되었습니다.', []],
    ['backup_app_too_old', '이 백업을 열려면 앱 업데이트가 필요합니다.', ['업데이트 방법']],
    ['backup_kdf_out_of_range', '이 백업의 암호화 설정이 허용 범위를 넘어 열지 않았습니다.', []],
    ['backup_changed', '백업 파일이 읽는 도중 바뀌었습니다.', ['다시 시도']],
    [
      'backup_key_unknown',
      '이 볼트의 키가 다른 기기에서 바뀌었을 수 있습니다.\n이 백업은 그 백업을 만든 기기에서 가져오십시오.',
      [],
    ],
  ] as const)('%s는 설정 맨 위 Notice로 알립니다', async (code, text, actions) => {
    const { backend, user } = setup({ restore: { error: code, errorAt: 'verify' } });
    await openSettings(user);
    await user.click(button('백업에서 가져오기'));
    await chooseMode(user, '합치기');
    await waitFor(() => expect(notice()?.textContent).toContain(text));
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(
      within(notice() as HTMLElement)
        .queryAllByRole('button')
        .map((b) => b.textContent?.trim()),
    ).toEqual(actions);
    // 기기 동기화는 4단계부터라 안내 줄과 버튼이 없습니다.
    expect(notice()?.textContent).not.toMatch(/기기 동기화/);
    expect(backend.calls).toContain('restore_cancel');
  });

  it('"다시 시도"는 파일 열기부터 다시 합니다', async () => {
    const { backend, user } = setup({ restore: { error: 'backup_changed', errorAt: 'verify' } });
    await openSettings(user);
    await user.click(button('백업에서 가져오기'));
    await chooseMode(user, '합치기');
    await waitFor(() => expect(notice()).not.toBeNull());
    await user.click(within(notice() as HTMLElement).getByRole('button', { name: '다시 시도' }));
    await waitFor(() => expect(backend.calls.filter((c) => c === 'restore_open')).toHaveLength(2));
  });

  it('앱이 낮으면 "업데이트 방법"이 볼트 버전 줄 없는 안내를 엽니다', async () => {
    const { user } = setup({ restore: { error: 'backup_app_too_old', errorAt: 'open' } });
    await openSettings(user);
    await user.click(button('백업에서 가져오기'));
    await waitFor(() => expect(notice()).not.toBeNull());
    await user.click(
      within(notice() as HTMLElement).getByRole('button', { name: '업데이트 방법' }),
    );
    const dialog = await screen.findByRole('dialog', { name: '앱을 업데이트하는 방법' });
    expect(within(dialog).getByText('지금 앱 버전')).toBeTruthy();
    expect(within(dialog).queryByText('볼트가 요구하는 버전')).toBeNull();
  });

  it('쓰는 도중 실패하면 설정의 저장 실패 문구로 알립니다', async () => {
    const { user } = setup({ restore: { error: 'save_failed', errorAt: 'finish' } });
    const dialog = await startMerge(user, /항목 5개가 바뀝니다/);
    await user.click(within(dialog).getByRole('button', { name: '합치기' }));
    await waitFor(() =>
      expect(text(notice())).toBe('볼트를 저장하지 못했습니다. 다시 시도하십시오.'),
    );
    expect(screen.queryByRole('dialog')).toBeNull();
  });
});

describe('골라서 가져오기', () => {
  beforeEach(installFakeResizeObserver);

  /** 고르기 목록의 체크 상자들(이름과 고른 여부)입니다. */
  const checks = () =>
    screen
      .getAllByRole('checkbox')
      .map((box) => [box.getAttribute('aria-label'), (box as HTMLInputElement).checked]);

  it('같은 볼트의 백업은 처음에 아무것도 고르지 않고 "계속"이 비활성입니다(desktop-restore-mode)', async () => {
    const { backend, user } = setup();
    await openSettings(user);
    await user.click(button('백업에서 가져오기'));
    const dialog = await screen.findByRole('dialog', { name: '백업을 어떻게 가져오시겠습니까?' });
    expect(dialog.textContent).toContain('이 백업은 지금 볼트와 같은 볼트에서 만든 것입니다.');
    expect(within(dialog).getByText('passvault-2026-09-14.passvault-backup')).toBeTruthy();
    expect(within(dialog).getByText('2026년 9월 14일에 만든 백업')).toBeTruthy();
    const radios = within(dialog).getAllByRole('radio') as HTMLInputElement[];
    expect(radios.map((r) => r.checked)).toEqual([false, false]);
    expect(document.activeElement).toBe(radios[0]);
    expect(within(dialog).getByRole('radiogroup').getAttribute('aria-label')).toBe(
      '백업을 어떻게 가져오시겠습니까?',
    );
    const next = within(dialog).getByRole('button', { name: '계속' });
    expect(next.getAttribute('aria-disabled') === 'true' || next.hasAttribute('disabled')).toBe(
      true,
    );
    expect(backend.calls).not.toContain('restore_password');
    await user.click(within(dialog).getByRole('button', { name: '취소' }));
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(backend.calls).toContain('restore_cancel');
    expect(backend.calls).not.toContain('restore_mode');
  });

  it('골라서 가져오기를 고르면 목록에서 볼트에 없는 항목만 고른 채 시작하고, 고른 것만 가져옵니다', async () => {
    const { backend, user } = setup({ restore: { blobs: false } });
    await openSettings(user);
    await user.click(button('백업에서 가져오기'));
    await chooseMode(user, '골라서 가져오기');
    await screen.findByRole('heading', { name: '백업에서 가져오기' });
    expect(backend.calls).toEqual(
      expect.arrayContaining(['restore_open', 'restore_mode', 'restore_verify']),
    );
    expect(button('설정으로 돌아가기')).toBeTruthy();
    expect(button('항목 3개 가져오기')).toBeTruthy();
    expect(screen.getByText('passvault-2026-09-14.passvault-backup')).toBeTruthy();
    expect(screen.getByText('항목 5개')).toBeTruthy();
    // 사용자가 고른 경우는 까닭 Notice가 없습니다.
    expect(screen.queryByRole('note')).toBeNull();
    expect(checks()).toEqual([
      ['Cloudflare 가져오기', true],
      ['legacy-api / production 가져오기', true],
      ['ssl-cert-2025.pem 가져오기', true],
      ['GitHub 가져오기', false],
      ['공유기 관리자 가져오기', false],
    ]);
    expect(screen.getAllByText('볼트에 없는 항목')).toHaveLength(3);
    expect(screen.getByText('볼트의 값이 더 새롭습니다')).toBeTruthy();
    expect(screen.getByText('볼트에서 지운 항목')).toBeTruthy();
    await user.click(screen.getByRole('checkbox', { name: 'GitHub 가져오기' }));
    await user.click(screen.getByRole('checkbox', { name: 'Cloudflare 가져오기' }));
    await user.click(button('항목 3개 가져오기'));
    const done = await screen.findByRole('dialog', { name: '항목 3개를 가져왔습니다' });
    expect(backend.calls).toContain('restore_import');
    expect(done.textContent).not.toContain('열 수 없어');
    await user.click(within(done).getByRole('button', { name: '완료' }));
    expect(screen.getByRole('heading', { name: '설정' })).toBeTruthy();
  });

  it('하나도 고르지 않으면 가져오기 버튼이 비활성이고, 돌아가기는 복원을 버립니다', async () => {
    const { backend, user } = setup();
    await openSettings(user);
    await user.click(button('백업에서 가져오기'));
    await chooseMode(user, '골라서 가져오기');
    await screen.findByRole('heading', { name: '백업에서 가져오기' });
    for (const name of ['Cloudflare', 'legacy-api / production', 'ssl-cert-2025.pem']) {
      await user.click(screen.getByRole('checkbox', { name: `${name} 가져오기` }));
    }
    expect(
      disabled('항목 0개 가져오기') || button('항목 0개 가져오기').hasAttribute('disabled'),
    ).toBe(true);
    await user.click(button('설정으로 돌아가기'));
    expect(screen.queryByRole('heading', { name: '백업에서 가져오기' })).toBeNull();
    expect(backend.calls).toContain('restore_cancel');
    expect(backend.calls).not.toContain('restore_import');
  });

  it('합치기를 골랐는데 기준선 이전 사본이면 까닭 Notice와 함께 목록으로 갑니다', async () => {
    const { user } = setup({ restore: { merge: 'before_baseline' } });
    await openSettings(user);
    await user.click(button('백업에서 가져오기'));
    await chooseMode(user, '합치기');
    await screen.findByRole('heading', { name: '백업에서 가져오기' });
    expect(text(screen.getByRole('note'))).toBe(
      '이 백업은 삭제 기록을 정리하기 전의 오래된 사본입니다.\n그대로 합치면 지운 항목이 되살아날 수 있어서, 가져올 항목을 직접 고릅니다.',
    );
  });

  it.each([
    ['backup_cannot_merge', '이 백업은 합칠 수 없습니다.\n골라서 가져오기를 이용하십시오.'],
    [
      'backup_nothing_new',
      '백업에서 새로 더할 내용이 없습니다.\n지운 항목이나 바꾸기 전 값은 골라서 가져오기로 되찾을 수 있습니다.',
    ],
  ] as const)(
    '%s는 Notice의 "골라서 가져오기"로 같은 백업의 목록을 엽니다',
    async (merge, message) => {
      const { backend, user } = setup({ restore: { merge } });
      await openSettings(user);
      await user.click(button('백업에서 가져오기'));
      await chooseMode(user, '합치기');
      await waitFor(() => expect(notice()?.textContent).toContain(message));
      // Rust가 복원을 남겨 두므로 버리지 않습니다.
      expect(backend.calls).not.toContain('restore_cancel');
      await user.click(
        within(notice() as HTMLElement).getByRole('button', { name: '골라서 가져오기' }),
      );
      await screen.findByRole('heading', { name: '백업에서 가져오기' });
      expect(backend.calls).toContain('restore_pick');
      expect(backend.calls.filter((c) => c === 'restore_open')).toHaveLength(1);
    },
  );

  it('"골라서 가져오기" Notice를 두고 설정을 떠나면 남겨 둔 복원을 버립니다', async () => {
    const { backend, user } = setup({ restore: { merge: 'backup_cannot_merge' } });
    await openSettings(user);
    await user.click(button('백업에서 가져오기'));
    await chooseMode(user, '합치기');
    await waitFor(() => expect(notice()).not.toBeNull());
    await user.click(button('볼트로 돌아가기'));
    await waitFor(() => expect(backend.calls).toContain('restore_cancel'));
  });

  it('다른 볼트의 백업은 비밀번호 뒤 까닭 Notice와 함께 목록이고, 열 수 없는 첨부는 결과에 알립니다', async () => {
    const { user } = setup({ restore: { password: true, blobs: true } });
    const dialog = await startImport(user, '백업의 마스터 비밀번호를 입력하십시오');
    await user.type(within(dialog).getByLabelText('마스터 비밀번호'), FAKE_PASSWORD);
    await user.keyboard('{Enter}');
    const blobs = await screen.findByRole('alertdialog', { name: '첨부 2개를 열 수 없습니다' });
    await user.click(within(blobs).getByRole('button', { name: '계속' }));
    await screen.findByRole('heading', { name: '백업에서 가져오기' });
    expect(text(screen.getByRole('note'))).toBe(
      '이 백업은 다른 볼트에서 만든 것입니다.\n합칠 수 없어서, 가져올 항목을 직접 고릅니다.',
    );
    await user.click(button('항목 3개 가져오기'));
    const done = await screen.findByRole('dialog', { name: '항목 3개를 가져왔습니다' });
    expect(done.textContent).toContain('첨부 1개는 열 수 없어 가져오지 못했습니다.');
    expect(within(done).getByText('receipt.png')).toBeTruthy();
  });

  it('English 목록과 결과 문구', async () => {
    const { user } = setup({ locale: 'en' }, 'en');
    const nav = await screen.findByRole('navigation', { name: 'Vault navigation' });
    await user.click(within(nav).getByRole('button', { name: 'Settings' }));
    await user.click(await screen.findByRole('button', { name: 'Import from backup' }));
    const dialog = await screen.findByRole('dialog', {
      name: 'How do you want to import this backup?',
    });
    await user.click(within(dialog).getByRole('radio', { name: 'Pick items to import' }));
    await user.click(within(dialog).getByRole('button', { name: 'Continue' }));
    await screen.findByRole('heading', { name: 'Import from backup' });
    expect(screen.getByRole('button', { name: 'Back to settings' })).toBeTruthy();
    expect(screen.getAllByText('Not in your vault')).toHaveLength(3);
    expect(screen.getByText('Your vault has a newer value')).toBeTruthy();
    expect(screen.getByText('Deleted from your vault')).toBeTruthy();
    expect(screen.getByText('5 items')).toBeTruthy();
    await user.click(screen.getByRole('button', { name: 'Import 3 items' }));
    await screen.findByRole('dialog', { name: '3 items imported' });
  });
});

describe('백업 파일에서 복원(시작 화면)', () => {
  beforeEach(installFakeResizeObserver);

  const startRestore = async (user: User) =>
    user.click(await screen.findByRole('button', { name: '백업 파일에서 복원' }));

  it('비밀번호 → 확인 → 통째 복원 확인 → 결과 뒤 복원한 볼트의 메인 화면으로 갑니다', async () => {
    const { backend, user } = setup({ appStatus: 'none' });
    await startRestore(user);
    const password = await screen.findByRole('dialog', {
      name: '백업의 마스터 비밀번호를 입력하십시오',
    });
    const field = within(password).getByLabelText('마스터 비밀번호') as HTMLInputElement;
    await user.type(field, FAKE_PASSWORD);
    await user.click(within(password).getByRole('button', { name: '열기' }));
    expect(field.value).toBe('');
    const whole = await screen.findByRole('dialog', {
      name: '이 백업으로 볼트를 복원하시겠습니까?',
    });
    expect(within(whole).getByText('2026년 9월 14일에 만든 백업')).toBeTruthy();
    const rows = within(whole)
      .getAllByRole('term')
      .map((term) => [term.textContent, term.nextElementSibling?.textContent]);
    expect(rows).toEqual([
      ['항목', '24개'],
      ['첨부', '3개'],
    ]);
    expect(text(within(whole).getByRole('note'))).toBe(
      '이 기기는 새 기기로 시작합니다.\n다른 기기와는 다시 연결하십시오.',
    );
    await user.click(within(whole).getByRole('button', { name: '복원' }));
    const done = await screen.findByRole('dialog', { name: '볼트를 복원했습니다' });
    // 닫기 전에는 메인 화면으로 가지 않습니다.
    expect(screen.queryByRole('navigation', { name: '볼트 탐색' })).toBeNull();
    await user.click(within(done).getByRole('button', { name: '완료' }));
    await screen.findByRole('navigation', { name: '볼트 탐색' });
    expect(backend.calls).toEqual(
      expect.arrayContaining([
        'restore_open',
        'restore_password',
        'restore_verify',
        'restore_finish',
      ]),
    );
    expect(document.body.innerHTML).not.toContain(FAKE_PASSWORD);
  });

  it('복구 키로 열면 새 마스터 비밀번호를 받습니다', async () => {
    const { backend, user } = setup({ appStatus: 'none' });
    await startRestore(user);
    const password = await screen.findByRole('dialog');
    await user.click(within(password).getByRole('button', { name: '복구 키로 열기' }));
    await screen.findByRole('heading', { name: '복구 키로 백업을 엽니다' });
    // 통째 복원은 새 비밀번호를 만든다는 안내를 둡니다.
    expect(text(screen.getByRole('note'))).toBe(
      '복구 키로 열면 새 마스터 비밀번호를 만들어야 합니다.',
    );
    await pasteWords(user, screen.getByLabelText('복구 키'), FAKE_WORDS.join(' '));
    await user.click(button('다음'));
    await screen.findByRole('heading', { name: '마스터 비밀번호를 만듭니다' });
    await user.type(screen.getByLabelText('마스터 비밀번호'), 'test-secret-0002');
    await user.type(screen.getByLabelText('한 번 더 입력'), 'test-secret-0002');
    await waitFor(() => expect(disabled('다음')).toBe(false));
    await user.click(button('다음'));
    await screen.findByRole('dialog', { name: '이 백업으로 볼트를 복원하시겠습니까?' });
    expect(backend.calls).toContain('restore_new_password');
    expect(document.body.innerHTML).not.toContain('test-secret-0002');
  });

  it('열 수 없는 첨부는 "복원하지 않습니다"로 쓰고, 결과에 목록을 더합니다', async () => {
    const { user } = setup({ appStatus: 'none', restore: { blobs: true } });
    await startRestore(user);
    const password = await screen.findByRole('dialog');
    await user.type(within(password).getByLabelText('마스터 비밀번호'), FAKE_PASSWORD);
    await user.click(within(password).getByRole('button', { name: '열기' }));
    const blobs = await screen.findByRole('alertdialog', { name: '첨부 2개를 열 수 없습니다' });
    expect(blobs.textContent).toContain('계속하면 이 첨부는 복원하지 않습니다.');
    expect(blobs.textContent).toContain('어느 항목도 쓰지 않는 첨부 1개도 복원하지 않습니다.');
    await user.click(within(blobs).getByRole('button', { name: '계속' }));
    const whole = await screen.findByRole('dialog', {
      name: '이 백업으로 볼트를 복원하시겠습니까?',
    });
    await user.click(within(whole).getByRole('button', { name: '복원' }));
    const done = await screen.findByRole('dialog', { name: '볼트를 복원했습니다' });
    expect(done.textContent).toContain('첨부 1개는 열 수 없어 복원하지 못했습니다.');
    expect(within(done).getByText('receipt.png')).toBeTruthy();
  });

  it('이전 볼트의 스냅샷이 남은 폴더는 비밀번호보다 먼저 묻고, "취소"가 primary이고 처음 초점입니다', async () => {
    const { backend, user } = setup({ appStatus: 'remnants' });
    // 새 볼트 만들기는 막혀 있지만 복원은 누를 수 있습니다.
    expect(await screen.findByRole('button', { name: '새 볼트 만들기' })).toBeTruthy();
    expect(disabled('새 볼트 만들기')).toBe(true);
    await startRestore(user);
    const dialog = await screen.findByRole('alertdialog', {
      name: '이전 볼트의 스냅샷을 지우고 복원하시겠습니까?',
    });
    const buttons = within(dialog).getAllByRole('button');
    expect(buttons.map((b) => b.textContent?.trim())).toEqual(['복원', '취소']);
    expect(document.activeElement).toBe(buttons[1]);
    expect(backend.calls).not.toContain('restore_password');
    await user.click(buttons[0] as HTMLElement);
    await screen.findByRole('dialog', { name: '백업의 마스터 비밀번호를 입력하십시오' });
    expect(backend.calls).toContain('restore_remnants');
  });

  it('"취소"는 복원을 버리고 시작 화면에 머뭅니다', async () => {
    const { backend, user } = setup({ appStatus: 'remnants' });
    await startRestore(user);
    const dialog = await screen.findByRole('alertdialog');
    await user.click(within(dialog).getByRole('button', { name: '취소' }));
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(backend.calls).toContain('restore_cancel');
    expect(screen.getByRole('button', { name: '백업 파일에서 복원' })).toBeTruthy();
  });

  it('복원이 열지 못하면 제목과 시작 방법 사이의 Notice가 이전 볼트의 흔적 안내를 대신합니다', async () => {
    const { user } = setup({
      appStatus: 'remnants',
      restore: { error: 'backup_invalid', errorAt: 'open' },
    });
    await screen.findByText(/이전 볼트의 스냅샷이나 첨부가 남아 있습니다/);
    await startRestore(user);
    await screen.findByText(/PassVault 백업이 아니거나 손상되었습니다/);
    expect(screen.getAllByRole('note')).toHaveLength(1);
    expect(screen.queryByText(/이전 볼트의 스냅샷이나 첨부가 남아 있습니다/)).toBeNull();
  });

  it('앱이 낮으면 시작 화면에서도 "업데이트 방법" 안내를 엽니다', async () => {
    const { user } = setup({
      appStatus: 'none',
      restore: { error: 'backup_app_too_old', errorAt: 'open' },
    });
    await startRestore(user);
    await user.click(await screen.findByRole('button', { name: '업데이트 방법' }));
    await screen.findByRole('dialog', { name: '앱을 업데이트하는 방법' });
  });

  it('그 사이 볼트가 생겼으면(vault_exists) 상태를 다시 물어 따릅니다', async () => {
    const { backend, user } = setup({
      appStatus: 'none',
      restore: { error: 'vault_exists', errorAt: 'open' },
    });
    await startRestore(user);
    await waitFor(() => expect(backend.calls.filter((c) => c === 'app_status')).toHaveLength(2));
    expect(screen.queryByRole('note')).toBeNull();
  });

  it('쓰는 동안은 일하는 대화상자이고 취소해도 닫히지 않습니다', async () => {
    const { user } = setup({ appStatus: 'none', restore: { hold: 'finish' } });
    await startRestore(user);
    const password = await screen.findByRole('dialog');
    await user.type(within(password).getByLabelText('마스터 비밀번호'), FAKE_PASSWORD);
    await user.click(within(password).getByRole('button', { name: '열기' }));
    const whole = await screen.findByRole('dialog', {
      name: '이 백업으로 볼트를 복원하시겠습니까?',
    });
    await user.click(within(whole).getByRole('button', { name: '복원' }));
    const working = await screen.findByRole('dialog', { name: '백업을 복원하는 중입니다' });
    expect(working.getAttribute('aria-busy')).toBe('true');
    await user.keyboard('{Escape}');
    expect(screen.getByRole('dialog', { name: '백업을 복원하는 중입니다' })).toBeTruthy();
  });

  it('확인하는 동안의 제목은 "백업을 확인하는 중입니다"입니다', async () => {
    const { user } = setup({ appStatus: 'none', restore: { hold: 'verify' } });
    await startRestore(user);
    const password = await screen.findByRole('dialog');
    await user.type(within(password).getByLabelText('마스터 비밀번호'), FAKE_PASSWORD);
    await user.click(within(password).getByRole('button', { name: '열기' }));
    const working = await screen.findByRole('dialog', { name: '백업을 확인하는 중입니다' });
    expect(working.getAttribute('aria-busy')).toBe('true');
  });
});

describe('직전 버전으로 연 볼트', () => {
  beforeEach(installFakeResizeObserver);

  it('볼트 파일이 손상되어 vault.bak으로 열었으면(setAside) 그 문구를 보입니다', async () => {
    const backend = createFakeBackend({ appStatus: 'locked', unlock: 'set_aside' });
    const user = userEvent.setup();
    render(App, { backend, locale: 'ko', clock: () => FAKE_NOW });
    await user.type(await screen.findByLabelText('마스터 비밀번호'), FAKE_PASSWORD);
    await user.click(button('열기'));
    const note = await screen.findByRole('note');
    expect(text(note)).toBe('볼트 파일이 손상되어 직전 버전으로 열었습니다.');
  });

  it('English 문구', async () => {
    const backend = createFakeBackend({ appStatus: 'locked', unlock: 'set_aside' });
    const user = userEvent.setup();
    render(App, { backend, locale: 'en', clock: () => FAKE_NOW });
    await user.type(await screen.findByLabelText('Master password'), FAKE_PASSWORD);
    await user.click(button('Unlock'));
    expect(text(await screen.findByRole('note'))).toBe(
      'The vault file was damaged, so the previous version was opened.',
    );
  });
});
