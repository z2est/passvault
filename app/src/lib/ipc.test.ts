// 화면의 IPC 모듈과 isolation 훅이 같은 명령 목록을 쓰는지 확인합니다. Rust 명령 목록은
// app/src-tauri/src/commands/mod.rs의 테스트가 이 파일의 COMMANDS와 비교합니다.
import { describe, expect, it, vi } from 'vitest';
import { COMMANDS, errorCode, tauriBackend } from './ipc';
import { loadHook, VALID_ARGS } from './fixtures/isolationHook';

const invoke = vi.hoisted(() => vi.fn());
vi.mock('@tauri-apps/api/core', () => ({ invoke }));

describe('명령 목록', () => {
  it('isolation 훅은 목록의 명령만 통과시킵니다', () => {
    const hook = loadHook();
    for (const cmd of COMMANDS) {
      expect(() => hook({ cmd, callback: 1, error: 2, payload: VALID_ARGS[cmd] })).not.toThrow();
    }
  });
});

describe('tauriBackend', () => {
  it('appStatus는 인자 없이 app_status를 부릅니다', async () => {
    invoke.mockResolvedValueOnce({ vault: 'locked' });
    await expect(tauriBackend.appStatus()).resolves.toEqual({ vault: 'locked' });
    expect(invoke).toHaveBeenCalledWith('app_status');
  });

  it('처음 설정 명령은 정해진 이름과 인자로 부릅니다', async () => {
    invoke.mockReset();
    invoke.mockResolvedValue(null);
    await tauriBackend.setupPasswordStrength('test-secret-0001');
    await tauriBackend.setupBegin('test-secret-0001', 'test-secret-0001');
    await tauriBackend.setupRecoveryWords();
    await tauriBackend.setupCheckWord(3, 'able');
    await tauriBackend.setupFinish();
    await expect(tauriBackend.setupCancel()).resolves.toBeUndefined();
    expect(invoke.mock.calls).toEqual([
      ['setup_password_strength', VALID_ARGS.setup_password_strength],
      ['setup_begin', VALID_ARGS.setup_begin],
      ['setup_recovery_words'],
      ['setup_check_word', VALID_ARGS.setup_check_word],
      ['setup_finish'],
      ['setup_cancel'],
    ]);
  });

  it('잠금 해제·잠금 명령은 정해진 이름과 인자로 부릅니다', async () => {
    invoke.mockReset();
    invoke.mockResolvedValue(null);
    await tauriBackend.unlockPassword('test-secret-0001');
    await tauriBackend.unlockConfirmKdf();
    await tauriBackend.unlockCancel();
    await tauriBackend.recoverCheck('abandon ability able');
    await tauriBackend.recoverReset('test-secret-0001', 'test-secret-0001');
    await expect(tauriBackend.lock()).resolves.toBeUndefined();
    await expect(tauriBackend.noteActivity()).resolves.toBeUndefined();
    expect(invoke.mock.calls).toEqual([
      ['unlock_password', VALID_ARGS.unlock_password],
      ['unlock_confirm_kdf'],
      ['unlock_cancel'],
      ['recover_check', VALID_ARGS.recover_check],
      ['recover_reset', VALID_ARGS.recover_reset],
      ['lock'],
      ['note_activity'],
    ]);
  });

  it('메인 화면 명령은 정해진 이름과 인자로 부릅니다', async () => {
    invoke.mockReset();
    invoke.mockResolvedValue(null);
    const { id } = VALID_ARGS.vault_entry as { id: string };
    await tauriBackend.vaultList();
    await tauriBackend.vaultSearch('github');
    await tauriBackend.vaultEntry(id);
    await tauriBackend.vaultReveal(id, ['env', 'API_KEY']);
    await tauriBackend.vaultFileChange();
    await tauriBackend.vaultCopy(id, ['password']);
    await tauriBackend.vaultCopyEnv(id);
    await tauriBackend.clipboardStatus();
    expect(invoke.mock.calls).toEqual([
      ['vault_list'],
      ['vault_search', VALID_ARGS.vault_search],
      ['vault_entry', VALID_ARGS.vault_entry],
      ['vault_reveal', VALID_ARGS.vault_reveal],
      ['vault_file_change'],
      ['vault_copy', VALID_ARGS.vault_copy],
      ['vault_copy_env', VALID_ARGS.vault_copy_env],
      ['clipboard_status'],
    ]);
  });

  it('백업·복원 명령은 정해진 이름과 인자로 부릅니다', async () => {
    invoke.mockReset();
    invoke.mockResolvedValue(null);
    await tauriBackend.backupExport();
    await tauriBackend.backupExportConfirm(true);
    await expect(tauriBackend.backupReveal()).resolves.toBeNull();
    await tauriBackend.backupProgress();
    await tauriBackend.restoreOpen();
    await tauriBackend.restoreRemnants();
    await tauriBackend.restoreConfirmKdf();
    await tauriBackend.restorePassword('test-secret-0001');
    await tauriBackend.restoreRecovery('abandon ability able');
    await tauriBackend.restoreNewPassword('test-secret-0002', 'test-secret-0002');
    await tauriBackend.restoreVerify();
    await tauriBackend.restoreContinue();
    await tauriBackend.restoreMode(true);
    await tauriBackend.restorePick();
    await tauriBackend.restoreImport(['0123456789abcdef0123456789abcdef']);
    await tauriBackend.restoreOpenCopy();
    await tauriBackend.restoreFinish();
    await expect(tauriBackend.restoreCancel()).resolves.toBeNull();
    expect(invoke.mock.calls).toEqual([
      ['backup_export'],
      ['backup_export_confirm', VALID_ARGS.backup_export_confirm],
      ['backup_reveal'],
      ['backup_progress'],
      ['restore_open'],
      ['restore_remnants'],
      ['restore_confirm_kdf'],
      ['restore_password', VALID_ARGS.restore_password],
      ['restore_recovery', VALID_ARGS.restore_recovery],
      ['restore_new_password', VALID_ARGS.restore_new_password],
      ['restore_verify'],
      ['restore_continue'],
      ['restore_mode', VALID_ARGS.restore_mode],
      ['restore_pick'],
      ['restore_import', VALID_ARGS.restore_import],
      ['restore_open_copy'],
      ['restore_finish'],
      ['restore_cancel'],
    ]);
  });

  it('보낸 인자는 isolation 훅을 통과합니다', async () => {
    const hook = loadHook();
    invoke.mockReset();
    invoke.mockResolvedValue(null);
    await tauriBackend.setupPasswordStrength('x'.repeat(1024));
    await tauriBackend.setupCheckWord(24, 'zoo');
    await tauriBackend.unlockPassword('x'.repeat(1024));
    await tauriBackend.recoverCheck(Array.from({ length: 24 }, () => 'abandon').join(' '));
    // 검색어 상한(256 코드 포인트)은 4바이트 글자로도 훅을 통과합니다.
    await tauriBackend.vaultSearch('\u{1F600}'.repeat(256));
    await tauriBackend.vaultReveal('f'.repeat(32), ['extra', 'a'.repeat(32), 'value']);
    await tauriBackend.vaultCopy('f'.repeat(32), ['env', 'A'.repeat(256)]);
    await tauriBackend.vaultCopyEnv('f'.repeat(32));
    for (const [cmd, payload] of invoke.mock.calls as [string, unknown][]) {
      expect(() => hook({ cmd, callback: 1, error: 2, payload })).not.toThrow();
    }
  });
});

describe('errorCode', () => {
  it('{ code } 모양만 코드로 읽습니다', () => {
    expect(errorCode({ code: 'setup_state' })).toBe('setup_state');
    expect(errorCode('command setup_begin not allowed')).toBeUndefined();
    expect(errorCode({ code: 1 })).toBeUndefined();
    expect(errorCode(null)).toBeUndefined();
  });
});
