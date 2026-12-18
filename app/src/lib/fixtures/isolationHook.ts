// 테스트 전용: isolation 훅(app/src-tauri/isolation/index.js)을 읽어 실행하고, 명령마다 올바른 인자를 둡니다.
// 훅은 isolation iframe에서 도는 일반 스크립트라 원문을 가짜 window에 실행합니다. 같은 영역(realm)에서
// 실행해야 훅의 "평범한 객체" 검사가 테스트가 만든 객체를 알아봅니다.
import hookSource from '../../../src-tauri/isolation/index.js?raw';
import type { CommandName } from '../ipc';

export type Hook = (message: unknown) => unknown;

export function loadHook(): Hook {
  const fakeWindow: { __TAURI_ISOLATION_HOOK__?: Hook } = {};
  new Function('window', hookSource)(fakeWindow);
  const hook = fakeWindow.__TAURI_ISOLATION_HOOK__;
  if (hook === undefined) throw new Error('훅이 window.__TAURI_ISOLATION_HOOK__에 없습니다');
  return hook;
}

/** 명령마다 올바른 인자입니다. 명령이 늘면 Record 타입 때문에 여기에도 더해야 합니다. */
export const VALID_ARGS: Record<CommandName, Record<string, unknown>> = {
  app_status: {},
  setup_password_strength: { password: 'test-secret-0001' },
  setup_begin: { password: 'test-secret-0001', confirm: 'test-secret-0001' },
  setup_recovery_words: {},
  setup_check_word: { position: 3, word: 'able' },
  setup_finish: {},
  setup_cancel: {},
  unlock_password: { password: 'test-secret-0001' },
  unlock_confirm_kdf: {},
  unlock_cancel: {},
  recover_check: { words: 'abandon ability able' },
  recover_reset: { password: 'test-secret-0001', confirm: 'test-secret-0001' },
  lock: {},
  note_activity: {},
  vault_list: {},
  vault_search: { query: 'github' },
  vault_entry: { id: '0123456789abcdef0123456789abcdef' },
  vault_reveal: { id: '0123456789abcdef0123456789abcdef', path: ['env', 'API_KEY'] },
  vault_file_change: {},
  vault_copy: { id: '0123456789abcdef0123456789abcdef', path: ['password'] },
  vault_copy_env: { id: '0123456789abcdef0123456789abcdef' },
  clipboard_status: {},
  vault_save_entry: { edit: validEdit() },
  vault_delete_entry: { id: '0123456789abcdef0123456789abcdef' },
  vault_resolve: {
    id: '0123456789abcdef0123456789abcdef',
    path: ['password'],
    install: 'fedcba9876543210fedcba9876543210',
    counter: 7,
  },
  vault_pick_file: {},
  vault_unpick_file: {},
  vault_export_file: { id: '0123456789abcdef0123456789abcdef' },
  vault_export_confirm: { save: true },
  import_open_file: {},
  import_close_file: {},
  import_preview: { text: 'GitHub\ndev@example.com / example-pass-1' },
  import_save: {
    text: 'GitHub\ndev@example.com / example-pass-1',
    picks: [{ index: 0, title: 'GitHub' }],
    total: 1,
  },
  settings_get: {},
  settings_set: { key: 'auto_lock', seconds: 1800, password: 'test-secret-0001' },
  password_change: {
    current: 'test-secret-0001',
    password: 'test-secret-0002',
    confirm: 'test-secret-0002',
  },
  rotate_begin: { current: 'test-secret-0001', password: null, confirm: null },
  rotate_recovery_words: {},
  rotate_check_word: { position: 3, word: 'able' },
  rotate_finish: {},
  rotate_cancel: {},
  backup_export: {},
  backup_export_confirm: { save: true },
  backup_reveal: {},
  backup_progress: {},
  restore_open: {},
  restore_remnants: {},
  restore_confirm_kdf: {},
  restore_password: { password: 'test-secret-0001' },
  restore_recovery: { words: 'abandon ability able' },
  restore_new_password: { password: 'test-secret-0002', confirm: 'test-secret-0002' },
  restore_verify: {},
  restore_continue: {},
  restore_mode: { pick: true },
  restore_pick: {},
  restore_import: { ids: ['0123456789abcdef0123456789abcdef'] },
  restore_open_copy: {},
  restore_finish: {},
  restore_cancel: {},
  ext_confirm_get: {},
  ext_confirm_answer: { request: 1, copy: true },
  ext_reregister: {},
  ext_open_notification_settings: {},
  ext_reveal_system_manifest: {},
};

/** vault_save_entry의 올바른 편집(환경변수 항목, 모든 키). */
export function validEdit(): Record<string, unknown> {
  return {
    id: '0123456789abcdef0123456789abcdef',
    kind: 'env',
    title: 'Example',
    tags: ['work'],
    username: null,
    url: null,
    password: null,
    notes: null,
    vars: [
      { name: 'API_KEY', from: 'API_KEY', value: null },
      { name: 'NEW_KEY', from: null, value: 'test-secret-0001' },
    ],
    envPaste: 'EXTRA=1',
    file: false,
  };
}
