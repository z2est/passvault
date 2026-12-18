// 가짜 백엔드가 ipc.ts와 같은 명령 목록과 타입을 쓰는지 봅니다.
// 명령이 늘면 ipc.ts의 COMMANDS·Backend와 가짜 백엔드가 같이 바뀌어야 통과합니다. Rust 명령 목록과 ipc.ts의
// 대조는 app/src-tauri/src/commands/mod.rs의 테스트가 합니다.
import { describe, expect, it } from 'vitest';
import { COMMANDS, ERROR_CODES, type Backend, type CommandName } from '../../src/lib/ipc';
import {
  APP_STATUS_SCENARIOS,
  FAKE_HEAVY_KDF,
  FAKE_PASSWORD,
  FAKE_VERIFY,
  FAKE_WORDS,
  createFakeBackend,
} from './fakeBackend';

type CamelCase<S extends string> = S extends `${infer Head}_${infer Tail}`
  ? `${Head}${Capitalize<CamelCase<Tail>>}`
  : S;

// 컴파일 시점 확인: Backend의 메서드가 COMMANDS와 한 대 일로 맞아야 합니다. 어긋나면 타입 오류입니다.
type Same<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false;
const backendMatchesCommands: Same<keyof Backend, CamelCase<CommandName>> = true;

function camelCase(command: string): string {
  return command.replace(/_([a-z])/g, (_match, letter: string) => letter.toUpperCase());
}

describe('가짜 백엔드와 ipc.ts', () => {
  const documented: readonly string[] = COMMANDS;

  it('Backend의 메서드가 COMMANDS와 맞습니다', () => {
    expect(documented.length).toBeGreaterThan(0);
    expect(backendMatchesCommands).toBe(true);
  });

  it('명령마다 같은 이름의 메서드가 있고, 그 밖의 메서드는 없습니다', () => {
    const fake = createFakeBackend({ appStatus: 'none' });
    // 명령이 아닌 것: 확장 이벤트 듣기(ExtensionEvents)와 그 이벤트를 흉내 내는 테스트 도구입니다.
    const notCommands = [
      'onExtConfirm',
      'onExtCopied',
      'emitExtConfirm',
      'expireExtConfirm',
      'emitExtCopied',
    ];
    const methods = Object.keys(fake)
      .filter((key) => typeof (fake as unknown as Record<string, unknown>)[key] === 'function')
      .filter((key) => !notCommands.includes(key))
      .sort();
    expect(methods).toEqual(documented.map(camelCase).sort());
  });

  it('app_status의 오류 시나리오가 볼트 폴더 오류 코드(vault_folder_*)와 같습니다', () => {
    const codes = ERROR_CODES.filter((code) => code.startsWith('vault_folder_'));
    expect(codes.length).toBeGreaterThan(0);
    const errorScenarios = APP_STATUS_SCENARIOS.filter((s) => s.startsWith('vault_folder_'));
    expect([...errorScenarios].sort()).toEqual([...codes].sort());
  });
});

describe('app_status', () => {
  it.each(['none', 'locked'] as const)('볼트 상태 %s를 돌려줍니다', async (vault) => {
    const fake = createFakeBackend({ appStatus: vault });
    await expect(fake.appStatus()).resolves.toEqual({ vault });
    expect(fake.calls).toEqual(['app_status']);
  });

  it('오류 코드는 { code }로 거부합니다', async () => {
    const fake = createFakeBackend({ appStatus: 'vault_folder_unsafe' });
    await expect(fake.appStatus()).rejects.toEqual({ code: 'vault_folder_unsafe' });
  });

  it('pending은 끝나지 않습니다', async () => {
    const fake = createFakeBackend({ appStatus: 'pending' });
    const outcome = await Promise.race([
      fake.appStatus().then(() => 'settled'),
      new Promise((resolve) => setTimeout(() => resolve('waiting'), 20)),
    ]);
    expect(outcome).toBe('waiting');
  });
});

const wordAt = (n: number) => FAKE_WORDS[n - 1] ?? '';

describe('처음 설정', () => {
  it('단계 순서와 결과가 Rust 설정과 같습니다', async () => {
    const fake = createFakeBackend({ appStatus: 'none' });
    await expect(fake.setupRecoveryWords()).rejects.toEqual({ code: 'setup_state' });
    await expect(fake.setupBegin('short', 'short')).rejects.toEqual({ code: 'password_weak' });
    await expect(fake.setupBegin('test-secret-0001', 'test-secret-0002')).rejects.toEqual({
      code: 'password_mismatch',
    });
    await fake.setupBegin('test-secret-0001', 'test-secret-0001');
    const shown = await fake.setupRecoveryWords();
    expect(shown.words).toEqual(FAKE_WORDS);
    expect(shown.verify).toEqual(FAKE_VERIFY);
    await expect(fake.setupRecoveryWords()).rejects.toEqual({ code: 'setup_state' });
    await expect(fake.setupCheckWord(1, 'abandon')).rejects.toEqual({ code: 'invalid_argument' });
    expect(await fake.setupCheckWord(11, 'acces')).toBe('not_in_list');
    expect(await fake.setupCheckWord(11, 'zoo')).toBe('wrong');
    await expect(fake.setupFinish()).rejects.toEqual({ code: 'setup_state' });
    for (const n of FAKE_VERIFY) {
      expect(await fake.setupCheckWord(n, ` ${wordAt(n)} `)).toBe('correct');
    }
    await expect(fake.setupFinish()).resolves.toEqual({ vault: 'locked' });
  });

  it('setup_finish의 실패를 고를 수 있습니다', async () => {
    const fake = createFakeBackend({ appStatus: 'none', setupFinish: 'vault_folder_failed' });
    await fake.setupBegin('test-secret-0001', 'test-secret-0001');
    await fake.setupRecoveryWords();
    for (const n of FAKE_VERIFY) await fake.setupCheckWord(n, wordAt(n));
    await expect(fake.setupFinish()).rejects.toEqual({ code: 'vault_folder_failed' });
  });
});

describe('잠금 해제', () => {
  it('비밀번호가 맞으면 열고 틀리면 unlock_failed이며, 열린 동안은 unlock_state입니다', async () => {
    const fake = createFakeBackend({ appStatus: 'locked' });
    await expect(fake.unlockPassword('test-secret-0002')).rejects.toEqual({
      code: 'unlock_failed',
    });
    await expect(fake.unlockPassword(FAKE_PASSWORD)).resolves.toEqual({
      result: 'unlocked',
      settingsRejected: false,
      fromBackup: false,
      setAside: false,
    });
    await expect(fake.unlockPassword(FAKE_PASSWORD)).rejects.toEqual({ code: 'unlock_state' });
    await fake.lock();
    await expect(fake.unlockPassword(FAKE_PASSWORD)).resolves.toMatchObject({ result: 'unlocked' });
  });

  it('무거운 KDF는 확인한 뒤에 열고, 버리면 다시 확인할 수 없습니다', async () => {
    const fake = createFakeBackend({ appStatus: 'locked', unlock: 'confirm_kdf' });
    await expect(fake.unlockConfirmKdf()).rejects.toEqual({ code: 'unlock_state' });
    await expect(fake.unlockPassword(FAKE_PASSWORD)).resolves.toEqual({
      result: 'confirm_kdf',
      ...FAKE_HEAVY_KDF,
    });
    await fake.unlockCancel();
    await expect(fake.unlockConfirmKdf()).rejects.toEqual({ code: 'unlock_state' });
    await fake.unlockPassword(FAKE_PASSWORD);
    await expect(fake.unlockConfirmKdf()).resolves.toMatchObject({ result: 'unlocked' });
  });

  it('앱 버전 안내는 요구 1.4, 지금 1.2입니다', async () => {
    const fake = createFakeBackend({ appStatus: 'locked', unlock: 'app_too_old' });
    await expect(fake.unlockPassword(FAKE_PASSWORD)).resolves.toEqual({
      result: 'app_too_old',
      required: '1.4',
      current: '1.2',
    });
  });

  it('복구 키를 확인한 뒤에만 새 비밀번호를 정합니다', async () => {
    const fake = createFakeBackend({ appStatus: 'locked' });
    await expect(fake.recoverReset(FAKE_PASSWORD, FAKE_PASSWORD)).rejects.toEqual({
      code: 'unlock_state',
    });
    await expect(fake.recoverCheck('abandon ability')).rejects.toEqual({
      code: 'recovery_invalid',
    });
    const other = [...FAKE_WORDS].reverse().join(' ');
    await expect(fake.recoverCheck(other)).rejects.toEqual({ code: 'unlock_failed' });
    await expect(fake.recoverCheck(FAKE_WORDS.join(' '))).resolves.toEqual({
      result: 'recovery_verified',
    });
    await expect(fake.recoverReset('short', 'short')).rejects.toEqual({ code: 'password_weak' });
    await expect(fake.recoverReset(FAKE_PASSWORD, FAKE_PASSWORD)).resolves.toMatchObject({
      result: 'unlocked',
    });
  });
});

describe('메인 화면', () => {
  it('열기 전에는 vault_locked이고, 목록은 공개 정보만 담습니다', async () => {
    const fake = createFakeBackend({ appStatus: 'locked' });
    await expect(fake.vaultList()).rejects.toEqual({ code: 'vault_locked' });
    await fake.unlockPassword(FAKE_PASSWORD);
    const list = await fake.vaultList();
    expect(list.items).toHaveLength(24);
    expect(list.items.filter((item) => item.kind === 'login')).toHaveLength(11);
    expect(JSON.stringify(list)).not.toContain('test-secret');
    expect(list.items.map((item) => item.title).slice(0, 3)).toEqual([
      'api-server / production',
      'GitHub',
      'gcp-service-account.json',
    ]);
  });

  it('검색은 Rust와 같은 순위이고 비밀값을 찾지 않습니다', async () => {
    const fake = createFakeBackend({ appStatus: 'unlocked' });
    const { items } = await fake.vaultList();
    const title = (id: string) => items.find((item) => item.id === id)?.title;
    expect((await fake.vaultSearch('api')).ids.map(title)).toEqual([
      'Stripe API',
      'api-server / production',
      'openapi-spec.json',
    ]);
    expect((await fake.vaultSearch('test-secret')).ids).toEqual([]);
  });

  it('보기는 충돌하지 않은 비밀 칸 하나만 풀고, 잠그면 거부합니다', async () => {
    const fake = createFakeBackend({ appStatus: 'unlocked' });
    const { items } = await fake.vaultList();
    const env = items[0]?.id ?? '';
    const detail = await fake.vaultEntry(env);
    expect(JSON.stringify(detail)).not.toContain('test-secret');
    await expect(fake.vaultReveal(env, ['env', 'DATABASE_URL'])).resolves.toEqual({
      value: 'test-secret-0001',
    });
    await expect(fake.vaultReveal(env, ['env', 'API_KEY'])).rejects.toEqual({
      code: 'invalid_argument',
    });
    await fake.lock();
    await expect(fake.vaultReveal(env, ['env', 'DATABASE_URL'])).rejects.toEqual({
      code: 'vault_locked',
    });
  });

  it('복사는 값을 돌려주지 않고 가짜 클립보드에 넣습니다. 충돌 칸은 거부하고, 잠그면 비웁니다', async () => {
    const fake = createFakeBackend({ appStatus: 'unlocked' });
    const { items } = await fake.vaultList();
    const env = items[0]?.id ?? '';
    const github = items.find((item) => item.title === 'GitHub')?.id ?? '';
    await expect(fake.vaultCopy(github, ['password'])).resolves.toEqual({ seconds: 30 });
    expect(fake.clipboard).toMatch(/^test-/);
    await expect(fake.vaultCopy(github, ['username'])).resolves.toEqual({ seconds: 30 });
    expect(fake.clipboard).toBe('dev@example.com');
    await expect(fake.clipboardStatus()).resolves.toEqual({ seconds: 30 });
    await expect(fake.vaultCopy(env, ['env', 'API_KEY'])).rejects.toEqual({
      code: 'invalid_argument',
    });
    await expect(fake.vaultCopyEnv(env)).rejects.toEqual({ code: 'invalid_argument' });
    fake.clipboard = 'copied-elsewhere-0001';
    await expect(fake.clipboardStatus()).resolves.toEqual({ seconds: null });
    await fake.vaultCopy(env, ['env', 'DATABASE_URL']);
    await fake.lock();
    expect(fake.clipboard).toBeUndefined();
    await expect(fake.vaultCopy(env, ['env', 'DATABASE_URL'])).rejects.toEqual({
      code: 'vault_locked',
    });
  });
});

describe('처음 설정 버림', () => {
  it('만드는 동안 버렸으면 끝난 만들기는 설정을 두지 않습니다', async () => {
    let open = () => {};
    const beginGate = new Promise<void>((resolve) => (open = resolve));
    const fake = createFakeBackend({ appStatus: 'none', beginGate });
    const begun = fake.setupBegin('test-secret-0001', 'test-secret-0001');
    await fake.setupCancel();
    open();
    await expect(begun).rejects.toEqual({ code: 'setup_state' });
    await expect(fake.setupRecoveryWords()).rejects.toEqual({ code: 'setup_state' });
  });
});

describe('백업 내보내기', () => {
  it('열린 볼트에서만 내보내고, 동기화 폴더면 묻고 나서 씁니다', async () => {
    const locked = createFakeBackend({ appStatus: 'locked' });
    await expect(locked.backupExport()).rejects.toEqual({ code: 'vault_locked' });
    const fake = createFakeBackend({ appStatus: 'unlocked', backupExport: 'icloud' });
    await expect(fake.backupReveal()).rejects.toEqual({ code: 'invalid_argument' });
    await expect(fake.backupExport()).resolves.toMatchObject({
      result: 'confirm',
      folder: 'icloud',
    });
    await expect(fake.backupExportConfirm(true)).resolves.toMatchObject({
      result: 'saved',
      entries: 24,
      size: '1887437',
      skipped: [],
    });
    await expect(fake.backupReveal()).resolves.toBeNull();
    await expect(fake.backupExportConfirm(true)).rejects.toEqual({ code: 'invalid_argument' });
  });

  it('partial은 넣지 못한 첨부를 담고, 오류 코드는 그 코드로 거부합니다', async () => {
    const partial = createFakeBackend({ appStatus: 'unlocked', backupExport: 'partial' });
    const saved = await partial.backupExport();
    expect(saved).toMatchObject({ result: 'saved' });
    expect(saved.result === 'saved' && saved.skipped.map((s) => s.fileName)).toEqual([
      'contract.pdf',
      'receipt.png',
    ]);
    const failing = createFakeBackend({ appStatus: 'unlocked', backupExport: 'backup_too_large' });
    await expect(failing.backupExport()).rejects.toEqual({ code: 'backup_too_large' });
  });
});

describe('복원과 가져오기의 순서', () => {
  it('통째 복원: 비밀번호 → 확인 → 마지막 확인 → 쓰기이고, 순서가 어긋나면 restore_state입니다', async () => {
    const fake = createFakeBackend({ appStatus: 'none' });
    await expect(fake.restoreVerify()).rejects.toEqual({ code: 'restore_state' });
    await expect(fake.restoreOpen()).resolves.toMatchObject({ step: 'password' });
    await expect(fake.restorePassword('test-secret-0002')).rejects.toEqual({
      code: 'unlock_failed',
    });
    await expect(fake.restorePassword(FAKE_PASSWORD)).resolves.toEqual({ step: 'verify' });
    await expect(fake.restoreVerify()).resolves.toMatchObject({ step: 'whole', entries: 24 });
    await expect(fake.restoreFinish()).resolves.toMatchObject({ kind: 'restored', count: 24 });
    await expect(fake.restoreFinish()).rejects.toEqual({ code: 'restore_state' });
  });

  it('복구 키로 열면 통째 복원은 새 비밀번호를 받고, 가져오기는 받지 않습니다', async () => {
    const whole = createFakeBackend({ appStatus: 'none' });
    await whole.restoreOpen();
    await expect(whole.restoreRecovery(FAKE_WORDS.join(' '))).resolves.toEqual({
      step: 'new_password',
    });
    await expect(whole.restoreNewPassword('short', 'short')).rejects.toEqual({
      code: 'password_weak',
    });
    await expect(whole.restoreNewPassword('test-secret-0002', 'test-secret-0002')).resolves.toEqual(
      { step: 'verify' },
    );
    const merge = createFakeBackend({ appStatus: 'unlocked', restore: { password: true } });
    await merge.restoreOpen();
    await expect(merge.restoreRecovery(FAKE_WORDS.join(' '))).resolves.toEqual({ step: 'verify' });
  });

  it('남은 스냅샷, 무거운 설정, 열 수 없는 첨부 단계를 거치고 취소하면 처음으로 돌아갑니다', async () => {
    const fake = createFakeBackend({
      appStatus: 'remnants',
      restore: { heavy: true, blobs: true },
    });
    await expect(fake.restoreOpen()).resolves.toEqual({ step: 'remnants' });
    await expect(fake.restoreRemnants()).resolves.toMatchObject({ step: 'heavy' });
    await expect(fake.restoreConfirmKdf()).resolves.toMatchObject({ step: 'password' });
    await fake.restorePassword(FAKE_PASSWORD);
    await expect(fake.restoreVerify()).resolves.toMatchObject({
      step: 'blobs',
      whole: true,
      unreferenced: 1,
    });
    await expect(fake.restoreContinue()).resolves.toMatchObject({ step: 'whole' });
    await fake.restoreCancel();
    await expect(fake.restoreFinish()).rejects.toEqual({ code: 'restore_state' });
    await expect(fake.restoreOpen()).resolves.toEqual({ step: 'remnants' });
  });

  it('같은 볼트 가져오기는 고르기 뒤 합치기 요약까지 가고 merged로 끝납니다', async () => {
    const fake = createFakeBackend({ appStatus: 'unlocked' });
    await expect(fake.restoreOpen()).resolves.toMatchObject({ step: 'mode' });
    await expect(fake.restoreMode(false)).resolves.toEqual({ step: 'verify' });
    await expect(fake.restoreVerify()).resolves.toMatchObject({ step: 'merge', added: 2 });
    await expect(fake.restoreFinish()).resolves.toEqual({ kind: 'merged', count: 5, failed: [] });
  });

  it('남긴 사본은 앱 밖 변경으로 남긴 파일이 있을 때만 열고, 사본의 고르기 목록으로 갑니다', async () => {
    const none = createFakeBackend({ appStatus: 'unlocked' });
    await expect(none.restoreOpenCopy()).rejects.toMatchObject({ code: 'invalid_argument' });
    const merged = createFakeBackend({ appStatus: 'unlocked', fileChange: 'merged' });
    await expect(merged.restoreOpenCopy()).rejects.toMatchObject({ code: 'invalid_argument' });
    const fake = createFakeBackend({ appStatus: 'unlocked', fileChange: 'other_vault' });
    await expect(fake.restoreOpenCopy()).resolves.toEqual({ step: 'verify' });
    await expect(fake.restoreVerify()).resolves.toMatchObject({
      step: 'pick',
      copy: true,
      reason: 'other_vault',
      fileName: '',
    });
  });

  it('골라서 가져오기는 목록 뒤 고른 수로 imported로 끝나고, 합치기 쓰기는 받지 않습니다', async () => {
    const fake = createFakeBackend({ appStatus: 'unlocked' });
    await fake.restoreOpen();
    await fake.restoreMode(true);
    const step = await fake.restoreVerify();
    expect(step).toMatchObject({ step: 'pick', reason: 'chosen', copy: false });
    await expect(fake.restoreFinish()).rejects.toMatchObject({ code: 'restore_state' });
    const ids = step.step === 'pick' ? step.rows.filter((r) => r.picked).map((r) => r.id) : [];
    await expect(fake.restoreImport(ids)).resolves.toEqual({
      kind: 'imported',
      count: 3,
      failed: [],
    });
  });

  it('합칠 수 없으면 복원을 남기고 restore_pick이 목록으로 잇습니다', async () => {
    const fake = createFakeBackend({
      appStatus: 'unlocked',
      restore: { merge: 'backup_cannot_merge' },
    });
    await fake.restoreOpen();
    await fake.restoreMode(false);
    await expect(fake.restoreVerify()).rejects.toMatchObject({ code: 'backup_cannot_merge' });
    await expect(fake.restorePick()).resolves.toMatchObject({ step: 'pick' });
  });
});
