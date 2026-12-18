// 메인 화면(읽기)의 동작을 확인합니다: 목록·거르기·검색, "보기"는 그 칸 하나만 받고 가리면 버림, 다른 항목으로
// 옮기면 가림, 중간 구간 서랍(초점, inert, Esc), ⌘K 빠른 검색, 빈 볼트, 목록 위 알림.
// 복사: 값은 화면에 오지 않고 Rust(가짜 클립보드)에 들어감, Toast의 남은 시간은 clipboard_status 기준, 비워지거나
// 바뀌면 닫음, .env 전체 복사, 빠른 검색의 Enter, 실패 알림.
import { cleanup, render, screen, waitFor, within } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { flushSync } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App.svelte';
import { installFakeResizeObserver, resize } from '../lib/fixtures/resizeObserver';
import {
  createFakeBackend,
  FAKE_PASSWORD,
  type FakeBackendOptions,
} from '../../tests/support/fakeBackend';
import { FAKE_NOW } from '../../tests/support/fakeVault';

function setup(options: Partial<FakeBackendOptions> = {}) {
  const backend = createFakeBackend({ appStatus: 'unlocked', ...options });
  const user = userEvent.setup();
  render(App, { backend, locale: 'ko', clock: () => FAKE_NOW });
  return { backend, user };
}

const list = () => screen.getByRole('region', { name: '항목 목록' });
const rowTitles = () =>
  [...list().querySelectorAll('.rows [role="listitem"] > button .title')].map((node) =>
    node.textContent?.trim(),
  );
const frame = () => document.querySelector('.frame') as HTMLElement;

describe('메인 화면', () => {
  beforeEach(installFakeResizeObserver);
  afterEach(() => vi.restoreAllMocks());

  it('목록은 최근 수정순이고 첫 항목의 상세를 엽니다. 사이드바로 거릅니다', async () => {
    const { user } = setup();
    await screen.findByRole('heading', { name: 'api-server / production' });
    expect(rowTitles().slice(0, 3)).toEqual([
      'api-server / production',
      'GitHub',
      'gcp-service-account.json',
    ]);
    expect(within(list()).getByText('어제')).toBeTruthy();
    expect(within(list()).getByText('11월 28일')).toBeTruthy();
    // 충돌은 배지와 사이드바의 "충돌 해결 필요"로 보입니다.
    const nav = screen.getByRole('navigation', { name: '볼트 탐색' });
    await user.click(within(nav).getByRole('button', { name: /충돌 해결 필요/ }));
    expect(rowTitles()).toEqual(['api-server / production']);
    await user.click(within(nav).getByRole('button', { name: /^파일/ }));
    expect(rowTitles()).toHaveLength(4);
    await user.click(within(nav).getByRole('button', { name: '#personal' }));
    expect(rowTitles()).toEqual(['공유기 관리자', '손님용 Wi-Fi']);
  });

  it('검색은 Rust(vault_search)를 부르고 찾은 순서로 보입니다. 없으면 한 줄로 알립니다', async () => {
    const { backend, user } = setup();
    await screen.findByRole('heading', { name: 'api-server / production' });
    await user.type(screen.getByRole('searchbox', { name: '볼트 검색' }), 'api');
    await waitFor(() =>
      expect(rowTitles()).toEqual(['Stripe API', 'api-server / production', 'openapi-spec.json']),
    );
    expect(backend.calls).toContain('vault_search');
    await user.clear(screen.getByRole('searchbox', { name: '볼트 검색' }));
    await user.type(screen.getByRole('searchbox', { name: '볼트 검색' }), 'zzz');
    expect(await screen.findByText("'zzz'와 일치하는 항목이 없습니다")).toBeTruthy();
  });

  it('앱 밖에서 바뀐 볼트 파일(vault_file_change)을 결과마다 목록 위 Notice로 알립니다', async () => {
    setup({ fileChange: 'other_vault' });
    await screen.findByRole('heading', { name: 'api-server / production' });
    const text = await within(list()).findByText(/이 볼트의 내용이 아니어서 합치지 않았습니다/);
    expect(text.textContent).toBe(
      '앱 밖에서 볼트 파일이 바뀌었습니다.\n이 볼트의 내용이 아니어서 합치지 않았습니다.\n바뀐 파일은 볼트 폴더에 다른 이름으로 남겼습니다.',
    );
    // 남긴 파일의 이름·경로는 적지 않습니다.
    expect(text.textContent).not.toContain('rejected');
    // 남긴 파일에서 고르는 "항목 골라서 가져오기"가 있습니다.
    expect(within(list()).getByRole('button', { name: '항목 골라서 가져오기' })).toBeTruthy();
    cleanup();
    // 열 수 없는 파일은 골라 가져올 수 없습니다.
    setup({ fileChange: 'unreadable' });
    await screen.findByRole('heading', { name: 'api-server / production' });
    await within(list()).findByText(/앱 밖에서 볼트 파일이 바뀌었습니다/);
    expect(screen.queryByRole('button', { name: '항목 골라서 가져오기' })).toBeNull();
  });

  it('"항목 골라서 가져오기"는 남긴 사본의 고르기 목록을 열고, 가져오면 볼트로 돌아와 목록을 다시 받습니다', async () => {
    const { backend, user } = setup({ fileChange: 'other_vault' });
    await screen.findByRole('heading', { name: 'api-server / production' });
    await user.click(await within(list()).findByRole('button', { name: '항목 골라서 가져오기' }));
    expect(await screen.findByRole('heading', { name: '항목 골라서 가져오기' })).toBeTruthy();
    expect(backend.calls).toContain('restore_open_copy');
    // 사본의 이름은 보이지 않고, 까닭 Notice도 없습니다(남긴 파일은 앱 밖 변경 Notice가 이미 알림).
    expect(screen.queryByText('passvault-2026-09-14.passvault-backup')).toBeNull();
    expect(screen.getByRole('button', { name: '볼트로 돌아가기' })).toBeTruthy();
    const lists = backend.calls.filter((call) => call === 'vault_list').length;
    await user.click(screen.getByRole('button', { name: /^항목 \d+개 가져오기$/ }));
    expect(await screen.findByText(/^항목 \d+개를 가져왔습니다$/)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: '완료' }));
    await screen.findByRole('heading', { name: 'api-server / production' });
    expect(backend.calls.filter((call) => call === 'vault_list').length).toBeGreaterThan(lists);
    expect(frame().inert).toBe(false);
  });

  it('남긴 사본을 열지 못하면 볼트로 돌아와 목록 위 Notice로 알립니다', async () => {
    const { user } = setup({
      fileChange: 'other_vault',
      restore: { error: 'backup_invalid', errorAt: 'open' },
    });
    await screen.findByRole('heading', { name: 'api-server / production' });
    await user.click(await within(list()).findByRole('button', { name: '항목 골라서 가져오기' }));
    expect(
      await within(list()).findByText(/이 파일은 PassVault 백업이 아니거나 손상되었습니다/),
    ).toBeTruthy();
    expect(screen.queryByRole('heading', { name: '항목 골라서 가져오기' })).toBeNull();
  });

  it('잠그면 고르기 실패 Notice를 버려, 다시 열었을 때 남지 않습니다', async () => {
    const { user } = setup({
      fileChange: 'other_vault',
      restore: { error: 'backup_invalid', errorAt: 'open' },
    });
    await screen.findByRole('heading', { name: 'api-server / production' });
    await user.click(await within(list()).findByRole('button', { name: '항목 골라서 가져오기' }));
    await within(list()).findByText(/이 파일은 PassVault 백업이 아니거나 손상되었습니다/);
    await user.click(screen.getAllByRole('button', { name: /잠그기/ })[0] as HTMLElement);
    await screen.findByRole('heading', { name: '볼트가 잠겨 있습니다' });
    await user.type(screen.getByLabelText('마스터 비밀번호'), `${FAKE_PASSWORD}{Enter}`);
    await screen.findByRole('heading', { name: 'api-server / production' });
    expect(screen.queryByText(/이 파일은 PassVault 백업이 아니거나 손상되었습니다/)).toBeNull();
  });

  it('합쳤으면 한 문장이고, 이 앱보다 새 버전이 필요하면 "업데이트 방법"이 그 대화상자를 엽니다', async () => {
    setup({ fileChange: 'merged' });
    await screen.findByRole('heading', { name: 'api-server / production' });
    expect(
      await within(list()).findByText('앱 밖에서 볼트 파일이 바뀌어 합쳤습니다.'),
    ).toBeTruthy();
    cleanup();
    const { user } = setup({ fileChange: 'app_too_old' });
    await screen.findByRole('heading', { name: 'api-server / production' });
    await within(list()).findByText(/이 앱보다 새 버전이 필요한 내용이어서 합치지 않았습니다/);
    await user.click(screen.getByRole('button', { name: '업데이트 방법' }));
    expect(await screen.findByRole('dialog', { name: '앱을 업데이트하는 방법' })).toBeTruthy();
    expect(frame().inert).toBe(true);
  });

  it('키가 교체된 파일은 남기지 않고 그대로 둔다고 알리고, "지금 잠그기"로 잠급니다', async () => {
    const { backend, user } = setup({ fileChange: 'newer_key' });
    await screen.findByRole('heading', { name: 'api-server / production' });
    const text = await within(list()).findByText(/키가 교체된 파일이어서 합치지 않았습니다/);
    expect(text.textContent).toBe(
      '앱 밖에서 볼트 파일이 바뀌었습니다.\n키가 교체된 파일이어서 합치지 않았습니다.\n그 파일은 그대로 두었고, 잠근 뒤 다시 열 때까지 저장하지 않습니다.',
    );
    await user.click(within(list()).getByRole('button', { name: '지금 잠그기' }));
    await waitFor(() => expect(backend.calls).toContain('lock'));
  });

  it('보기를 누른 칸 하나만 받고, 다른 항목으로 옮기면 가리고 값을 버립니다', async () => {
    const { backend, user } = setup();
    await screen.findByRole('heading', { name: 'api-server / production' });
    expect(backend.calls).not.toContain('vault_reveal');
    expect(document.body.innerHTML).not.toContain('test-secret');
    // 충돌한 칸은 보기와 복사가 없고, 끝 네 글자만 보입니다.
    expect(screen.queryByRole('button', { name: 'API_KEY 값 보기' })).toBeNull();
    expect(document.body.textContent).toContain('4f2a');
    expect(document.body.textContent).not.toContain('test-api-key');

    await user.click(screen.getByRole('button', { name: 'DATABASE_URL 값 보기' }));
    expect(await screen.findByText('test-secret-0001')).toBeTruthy();
    expect(backend.calls.filter((call) => call === 'vault_reveal')).toHaveLength(1);
    // 다시 누르면 가리고 값을 버립니다.
    await user.click(screen.getByRole('button', { name: 'DATABASE_URL 값 가리기' }));
    expect(document.body.innerHTML).not.toContain('test-secret-0001');

    await user.click(screen.getByRole('button', { name: 'REDIS_URL 값 보기' }));
    expect(await screen.findByText('test-secret-0003')).toBeTruthy();
    await user.click(within(list()).getByText('GitHub'));
    await screen.findByRole('heading', { name: 'GitHub' });
    expect(document.body.innerHTML).not.toContain('test-secret-0003');
  });

  it('중간 구간: 탐색 버튼이 서랍을 열고, 초점·inert·Esc·메뉴 고름으로 닫습니다', async () => {
    const { user } = setup();
    await screen.findByRole('heading', { name: 'api-server / production' });
    resize(673, 841);
    flushSync();
    const open = screen.getByRole('button', { name: '사이드바 열기, 지금 전체' });
    expect(open.getAttribute('aria-expanded')).toBe('false');
    await user.click(open);
    const drawer = await screen.findByRole('navigation', { name: '볼트 탐색' });
    expect(open.getAttribute('aria-expanded')).toBe('true');
    expect(document.activeElement?.textContent).toContain('전체');
    expect(frame().inert).toBe(true);
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('navigation', { name: '볼트 탐색' })).toBeNull());
    expect(document.activeElement).toBe(open);
    expect(frame().inert).toBe(false);
    // 메뉴를 고르면 닫고 이름이 바뀝니다.
    await user.click(open);
    await user.click(
      within(await screen.findByRole('navigation')).getByRole('button', { name: /^로그인/ }),
    );
    expect(await screen.findByRole('button', { name: '사이드바 열기, 지금 로그인' })).toBeTruthy();
    expect(drawer.isConnected).toBe(false);
  });

  it('⌘K로 빠른 검색을 열고 Esc로 닫으면 초점을 돌려줍니다', async () => {
    const { user } = setup();
    await screen.findByRole('heading', { name: 'api-server / production' });
    const search = screen.getByRole('searchbox', { name: '볼트 검색' });
    search.focus();
    await user.keyboard('{Meta>}k{/Meta}');
    const dialog = await screen.findByRole('dialog', { name: '볼트 검색' });
    await user.keyboard('api');
    await waitFor(() => expect(within(dialog).getAllByRole('option')).toHaveLength(3));
    expect(within(dialog).getByText('결과 3개')).toBeTruthy();
    expect(
      within(dialog).getByRole('button', { name: 'api-server / production 충돌 해결' }),
    ).toBeTruthy();
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(document.activeElement).toBe(search);
  });

  it('다른 항목을 고르면 새 상세가 오기 전에 옛 상세를 비워 옛 항목의 보기를 누를 수 없습니다', async () => {
    const fake = createFakeBackend({ appStatus: 'unlocked' });
    let release: () => void = () => undefined;
    let gate: Promise<void> = Promise.resolve();
    const backend = {
      ...fake,
      vaultEntry: (id: string) => gate.then(() => fake.vaultEntry(id)),
    };
    const user = userEvent.setup();
    render(App, { backend, locale: 'ko', clock: () => FAKE_NOW });
    await screen.findByRole('heading', { name: 'api-server / production' });
    gate = new Promise((resolve) => (release = resolve));
    await user.click(within(list()).getByText('GitHub'));
    // 새 상세(GitHub)가 오기 전: 옛 상세(api-server)와 그 보기 버튼이 없습니다.
    expect(screen.queryByRole('heading', { name: 'api-server / production' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'DATABASE_URL 값 보기' })).toBeNull();
    release();
    expect(await screen.findByRole('heading', { name: 'GitHub' })).toBeTruthy();
    expect(fake.calls).not.toContain('vault_reveal');
  });

  it('빠른 검색: 대화상자 어디서든 Esc로 닫고, Tab을 가두며, 열 때 서랍을 닫습니다', async () => {
    const { user } = setup();
    await screen.findByRole('heading', { name: 'api-server / production' });
    resize(673, 841);
    flushSync();
    await user.click(screen.getByRole('button', { name: '사이드바 열기, 지금 전체' }));
    await screen.findByRole('navigation', { name: '볼트 탐색' });
    await user.keyboard('{Meta>}k{/Meta}');
    const dialog = await screen.findByRole('dialog', { name: '볼트 검색' });
    expect(screen.queryByRole('navigation', { name: '볼트 탐색' })).toBeNull();
    await user.keyboard('api');
    const resolve = await within(dialog).findByRole('button', {
      name: 'api-server / production 충돌 해결',
    });
    // Tab은 대화상자 안(입력 칸, 충돌 해결)만 돕니다.
    resolve.focus();
    await user.tab();
    expect(dialog.contains(document.activeElement)).toBe(true);
    await user.tab({ shift: true });
    expect(dialog.contains(document.activeElement)).toBe(true);
    // 입력 칸 밖(충돌 해결 버튼)에서도 Esc로 닫히고, 초점은 탐색 버튼으로 돌아갑니다.
    resolve.focus();
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(document.activeElement).toBe(
      screen.getByRole('button', { name: '사이드바 열기, 지금 전체' }),
    );
  });

  it('빈 볼트는 EmptyState이고 검색 칸을 숨깁니다', async () => {
    setup({ vault: 'empty' });
    expect(await screen.findByRole('heading', { name: '볼트가 비어 있습니다' })).toBeTruthy();
    expect(screen.queryByRole('searchbox')).toBeNull();
    expect(screen.getByRole('button', { name: '메모장에서 가져오기' })).toBeTruthy();
  });

  it('제목 없이 살아난 항목은 "제목 없음"으로 보입니다', async () => {
    setup({ vault: 'revived' });
    expect(await screen.findByRole('heading', { name: '제목 없음' })).toBeTruthy();
    expect(rowTitles()[0]).toBe('제목 없음');
  });

  it('잠그면 vault_list가 거부되어 다시 열어야 합니다', async () => {
    const { backend } = setup();
    await screen.findByRole('heading', { name: 'api-server / production' });
    await backend.lock();
    await expect(backend.vaultList()).rejects.toEqual({ code: 'vault_locked' });
  });

  it('복사는 값을 화면에 받지 않고 Rust가 넣으며, Toast는 Rust가 아는 남은 시간을 적고 바뀌면 닫습니다', async () => {
    const { backend, user } = setup();
    await screen.findByRole('heading', { name: 'api-server / production' });
    await user.click(within(list()).getByText('GitHub'));
    await screen.findByRole('heading', { name: 'GitHub' });
    await user.click(screen.getByRole('button', { name: '비밀번호 복사' }));
    expect(await screen.findByText('비밀번호를 복사했습니다')).toBeTruthy();
    expect(screen.getByText('30초 뒤 삭제')).toBeTruthy();
    expect(backend.clipboard).toBe('test-secret-0001');
    expect(backend.calls).toContain('vault_copy');
    expect(backend.calls).not.toContain('vault_reveal');
    expect(document.body.innerHTML).not.toContain('test-secret');
    // 남은 시간은 1초마다 clipboard_status로 받습니다(가짜 시계를 3초 앞으로).
    const start = Date.now();
    vi.spyOn(Date, 'now').mockImplementation(() => start + 3_000);
    expect(await screen.findByText('27초 뒤 삭제', {}, { timeout: 2_500 })).toBeTruthy();
    // 아이디는 따로 복사합니다(같은 Rust 경로).
    await user.click(screen.getByRole('button', { name: '아이디 복사' }));
    expect(await screen.findByText('아이디를 복사했습니다')).toBeTruthy();
    expect(backend.clipboard).toBe('dev@example.com');
    // 다른 내용을 복사하면 다음 물음에서 null이 와 Toast를 닫습니다.
    backend.clipboard = 'copied-elsewhere-0001';
    await waitFor(() => expect(screen.queryByText('아이디를 복사했습니다')).toBeNull(), {
      timeout: 2_500,
    });
  });

  it('.env 전체 복사는 환경변수 수를 적고, 충돌한 항목에서는 누를 수 없습니다', async () => {
    const { backend, user } = setup();
    await screen.findByRole('heading', { name: 'api-server / production' });
    const copyEnv = () => screen.getByRole('button', { name: '.env 전체 복사' });
    expect(copyEnv().getAttribute('aria-disabled')).toBe('true');
    await user.click(copyEnv());
    expect(backend.calls).not.toContain('vault_copy_env');
    expect(screen.queryByRole('button', { name: 'API_KEY 값 복사' })).toBeNull();
    await user.click(within(list()).getByText('local / dev'));
    await screen.findByRole('heading', { name: 'local / dev' });
    await user.click(copyEnv());
    expect(await screen.findByText('환경변수 1개를 복사했습니다')).toBeTruthy();
    expect(backend.clipboard).toBe('DATABASE_URL=test-secret-0001\n');
    expect(backend.calls).toContain('vault_copy_env');
  });

  it('빠른 검색: Enter로 고른 결과를 복사하고 닫습니다. 실패하면 목록 위에 알립니다', async () => {
    const { backend, user } = setup();
    await screen.findByRole('heading', { name: 'api-server / production' });
    await user.keyboard('{Meta>}k{/Meta}');
    const dialog = await screen.findByRole('dialog', { name: '볼트 검색' });
    await user.keyboard('github');
    await waitFor(() => expect(within(dialog).getAllByRole('option')).toHaveLength(1));
    await user.keyboard('{Enter}');
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(await screen.findByText('GitHub 비밀번호를 복사했습니다')).toBeTruthy();
    expect(backend.clipboard).toBe('test-secret-0001');

    backend.vaultCopy = () => Promise.reject({ code: 'clipboard_failed' });
    await user.click(screen.getByRole('button', { name: 'DATABASE_URL 값 복사' }));
    expect(await screen.findByText('복사하지 못했습니다. 다시 시도하십시오.')).toBeTruthy();
  });
});
