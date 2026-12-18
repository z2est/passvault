// isolation 훅(app/src-tauri/isolation/index.js)의 거부와 통과를 확인합니다.
import { describe, expect, it } from 'vitest';
import { loadHook, VALID_ARGS, validEdit } from './fixtures/isolationHook';
import { COMMANDS } from './ipc';

/** Tauri core.js의 invoke가 만드는 메시지 모양입니다. */
function message(cmd: unknown, payload: unknown, extra: Record<string, unknown> = {}) {
  return { cmd, callback: 1, error: 2, payload, options: undefined, ...extra };
}

describe('isolation 훅', () => {
  const hook = loadHook();

  it.each(COMMANDS)('알려진 명령 %s는 그대로 통과합니다', (cmd) => {
    const sent = message(cmd, VALID_ARGS[cmd]);
    expect(hook(sent)).toBe(sent);
  });

  it.each([
    'unknown',
    'App_Status',
    'app_status ',
    'plugin:event|emit',
    'plugin:event|emit_to',
    '__proto__',
    'toString',
    1,
    null,
  ])('모르는 명령 %s를 거부합니다', (cmd) => {
    expect(() => hook(message(cmd, {}))).toThrow('모르는 명령');
  });

  // 확장 이벤트 듣기: 두 이벤트 이름만, Tauri listen·unlisten의 인자 모양일 때만 통과합니다.
  it('확장 이벤트 둘만 듣고 그만 들을 수 있습니다', () => {
    for (const event of ['ext-confirm', 'ext-copied']) {
      const listen = message('plugin:event|listen', { event, target: { kind: 'Any' }, handler: 7 });
      expect(hook(listen)).toBe(listen);
      const unlisten = message('plugin:event|unlisten', { event, eventId: 3 });
      expect(hook(unlisten)).toBe(unlisten);
    }
    for (const payload of [
      { event: 'tauri://close-requested', target: { kind: 'Any' }, handler: 7 },
      { event: 'ext-confirm', target: { kind: 'Any' }, handler: 7, extra: 1 },
      { event: 'ext-confirm', target: { kind: 'Any' }, handler: '7' },
      { event: 'ext-confirm', target: null, handler: 7 },
    ]) {
      expect(() => hook(message('plugin:event|listen', payload))).toThrow('인자 모양');
    }
    expect(() => hook(message('plugin:event|unlisten', { event: 'other', eventId: 3 }))).toThrow(
      '인자 모양',
    );
  });

  it.each([
    ['인자 키가 더 있음', { path: '/tmp' }],
    ['배열', []],
    ['null', null],
    ['문자열', 'x'],
    ['없음', undefined],
    ['바이트', new Uint8Array([1])],
    ['프로토타입이 다른 객체', Object.create({ inherited: 1 })],
  ])('app_status의 잘못된 인자(%s)를 거부합니다', (_name, payload) => {
    expect(() => hook(message('app_status', payload))).toThrow('인자 모양');
  });

  it.each([
    ['키 없음', {}],
    ['키가 더 있음', { password: 'test-secret-0001', confirm: 'test-secret-0001' }],
    ['너무 김', { password: 'x'.repeat(1025) }],
  ])('unlock_password의 잘못된 인자(%s)를 거부합니다', (_name, payload) => {
    expect(() => hook(message('unlock_password', payload))).toThrow('인자 모양');
  });

  it.each([
    ['키 없음', {}],
    ['문자열 아님', { query: 1 }],
    ['너무 김', { query: 'x'.repeat(513) }],
    ['키가 더 있음', { query: 'a', id: 'b' }],
  ])('vault_search의 잘못된 인자(%s)를 거부합니다', (_name, payload) => {
    expect(() => hook(message('vault_search', payload))).toThrow('인자 모양');
  });

  it.each([
    ['대문자 ID', { id: 'A'.repeat(32), path: ['password'] }],
    ['짧은 ID', { id: 'a'.repeat(31), path: ['password'] }],
    ['빈 경로', { id: 'a'.repeat(32), path: [] }],
    ['긴 경로', { id: 'a'.repeat(32), path: ['a', 'b', 'c', 'd', 'e'] }],
    ['문자열 아닌 부분', { id: 'a'.repeat(32), path: [1] }],
    ['긴 부분', { id: 'a'.repeat(32), path: ['x'.repeat(257)] }],
    ['배열 아닌 경로', { id: 'a'.repeat(32), path: 'password' }],
    ['키가 더 있음', { id: 'a'.repeat(32), path: ['password'], value: 'x' }],
  ])('vault_reveal·vault_copy의 잘못된 인자(%s)를 거부합니다', (_name, payload) => {
    expect(() => hook(message('vault_reveal', payload))).toThrow('인자 모양');
    expect(() => hook(message('vault_copy', payload))).toThrow('인자 모양');
  });

  it.each([
    ['키 없음', {}],
    ['대문자 ID', { id: 'A'.repeat(32) }],
    ['키가 더 있음', { id: 'a'.repeat(32), path: ['password'] }],
  ])('vault_copy_env의 잘못된 인자(%s)를 거부합니다', (_name, payload) => {
    expect(() => hook(message('vault_copy_env', payload))).toThrow('인자 모양');
  });

  it.each([
    ['키 없음', {}],
    ['문자열 아님', { words: ['abandon'] }],
    ['너무 김', { words: 'x'.repeat(1025) }],
    ['키가 더 있음', { words: 'abandon', password: 'a' }],
  ])('recover_check의 잘못된 인자(%s)를 거부합니다', (_name, payload) => {
    expect(() => hook(message('recover_check', payload))).toThrow('인자 모양');
  });

  it.each([
    'setup_recovery_words',
    'setup_finish',
    'setup_cancel',
    'unlock_confirm_kdf',
    'unlock_cancel',
    'lock',
    'note_activity',
  ])('인자 없는 %s는 빈 객체만 받습니다', (cmd) => {
    expect(() => hook(message(cmd, { position: 1 }))).toThrow('인자 모양');
  });

  it.each([
    ['키 없음', {}],
    ['키가 더 있음', { password: 'test-secret-0001', confirm: 'test-secret-0001' }],
    ['문자열 아님', { password: 1 }],
    ['너무 김', { password: 'x'.repeat(1025) }],
  ])('setup_password_strength의 잘못된 인자(%s)를 거부합니다', (_name, payload) => {
    expect(() => hook(message('setup_password_strength', payload))).toThrow('인자 모양');
  });

  it.each([
    ['confirm 없음', { password: 'test-secret-0001' }],
    ['키 이름 다름', { password: 'a', confirm2: 'a' }],
    ['confirm 너무 김', { password: 'a', confirm: 'x'.repeat(1025) }],
  ])('setup_begin의 잘못된 인자(%s)를 거부합니다', (_name, payload) => {
    expect(() => hook(message('setup_begin', payload))).toThrow('인자 모양');
  });

  it.each([
    ['번호 0', { position: 0, word: 'able' }],
    ['번호 25', { position: 25, word: 'able' }],
    ['번호 소수', { position: 1.5, word: 'able' }],
    ['번호 문자열', { position: '3', word: 'able' }],
    ['단어 너무 김', { position: 3, word: 'x'.repeat(65) }],
    ['단어 없음', { position: 3 }],
  ])('setup_check_word의 잘못된 인자(%s)를 거부합니다', (_name, payload) => {
    expect(() => hook(message('setup_check_word', payload))).toThrow('인자 모양');
  });

  it.each([
    ['키 하나 빠짐', (e: Record<string, unknown>) => delete e['file']],
    ['키가 더 있음', (e: Record<string, unknown>) => (e['path'] = '/tmp/a')],
    ['모르는 종류', (e: Record<string, unknown>) => (e['kind'] = 'card')],
    ['대문자 ID', (e: Record<string, unknown>) => (e['id'] = 'A'.repeat(32))],
    ['제목 너무 김', (e: Record<string, unknown>) => (e['title'] = 'x'.repeat(16_385))],
    ['태그가 배열 아님', (e: Record<string, unknown>) => (e['tags'] = 'work')],
    ['태그 너무 많음', (e: Record<string, unknown>) => (e['tags'] = Array(65).fill('t'))],
    ['비밀번호 숫자', (e: Record<string, unknown>) => (e['password'] = 1)],
    ['메모 너무 김', (e: Record<string, unknown>) => (e['notes'] = 'x'.repeat(262_145))],
    [
      '변수 키가 더 있음',
      (e: Record<string, unknown>) => (e['vars'] = [{ name: 'A', from: null, value: '1', x: 1 }]),
    ],
    [
      '변수 이름 너무 김',
      (e: Record<string, unknown>) =>
        (e['vars'] = [{ name: 'A'.repeat(257), from: null, value: '1' }]),
    ],
    ['붙여넣기 너무 김', (e: Record<string, unknown>) => (e['envPaste'] = 'x'.repeat(262_145))],
    ['file 문자열', (e: Record<string, unknown>) => (e['file'] = 'true')],
  ])('vault_save_entry의 잘못된 편집(%s)을 거부합니다', (_name, change) => {
    const edit = validEdit();
    change(edit);
    expect(() => hook(message('vault_save_entry', { edit }))).toThrow('인자 모양');
    expect(() => hook(message('vault_save_entry', { edit: validEdit(), extra: 1 }))).toThrow(
      '인자 모양',
    );
  });

  it.each([
    ['카운터 0', { counter: 0 }],
    ['카운터 소수', { counter: 1.5 }],
    ['카운터 너무 큼', { counter: 2 ** 53 }],
    ['설치 ID 짧음', { install: 'ab' }],
    ['경로 없음', { path: [] }],
  ])('vault_resolve의 잘못된 인자(%s)를 거부합니다', (_name, change) => {
    const payload = { ...VALID_ARGS.vault_resolve, ...change };
    expect(() => hook(message('vault_resolve', payload))).toThrow('인자 모양');
  });

  it('vault_export_confirm은 참·거짓만 받고, 경로를 받는 명령은 없습니다', () => {
    expect(() => hook(message('vault_export_confirm', { save: 'yes' }))).toThrow('인자 모양');
    expect(() => hook(message('vault_pick_file', { path: '/tmp/a' }))).toThrow('인자 모양');
    expect(() =>
      hook(message('vault_export_file', { id: 'a'.repeat(32), path: '/tmp/a' })),
    ).toThrow('인자 모양');
  });

  it.each([
    ['글이 너무 김', { text: 'x'.repeat(524_289) }],
    ['글이 숫자', { text: 1 }],
    ['고른 줄이 배열 아님', { picks: { index: 0, title: 'a' } }],
    ['번호가 음수', { picks: [{ index: -1, title: 'a' }] }],
    ['번호가 소수', { picks: [{ index: 0.5, title: 'a' }] }],
    ['번호가 너무 큼', { picks: [{ index: 20_000, title: 'a' }] }],
    ['제목이 너무 김', { picks: [{ index: 0, title: 'x'.repeat(65_537) }] }],
    ['고른 줄에 모르는 키', { picks: [{ index: 0, title: 'a', value: 'x' }] }],
    ['줄 수가 너무 큼', { total: 20_001 }],
    ['줄 수가 음수', { total: -1 }],
  ])('import_save의 잘못된 인자(%s)를 거부합니다', (_name, change) => {
    const payload = { ...VALID_ARGS.import_save, ...change };
    expect(() => hook(message('import_save', payload))).toThrow('인자 모양');
  });

  it.each([
    ['비었음', { ids: [] }],
    ['배열 아님', { ids: '0123456789abcdef0123456789abcdef' }],
    ['형식 밖 ID', { ids: ['0123456789ABCDEF0123456789ABCDEF'] }],
    ['너무 많음', { ids: Array.from({ length: 20_001 }, () => 'a'.repeat(32)) }],
    ['모르는 키', { ids: ['a'.repeat(32)], path: '/tmp/a' }],
  ])('restore_import의 잘못된 인자(%s)를 거부합니다', (_name, payload) => {
    expect(() => hook(message('restore_import', payload))).toThrow('인자 모양');
  });

  it('restore_mode는 참·거짓만 받고, restore_open_copy·restore_pick은 경로를 받지 않습니다', () => {
    expect(() => hook(message('restore_mode', { pick: 'yes' }))).toThrow('인자 모양');
    expect(() => hook(message('restore_open_copy', { path: '/tmp/a' }))).toThrow('인자 모양');
    expect(() => hook(message('restore_pick', { ids: [] }))).toThrow('인자 모양');
    const most = message('restore_import', {
      ids: Array.from({ length: 20_000 }, () => 'a'.repeat(32)),
    });
    expect(hook(most)).toBe(most);
  });

  it('import_preview는 글 하나만 받고, import_open_file은 경로를 받지 않습니다', () => {
    expect(() => hook(message('import_preview', { text: 'x'.repeat(524_289) }))).toThrow(
      '인자 모양',
    );
    expect(() => hook(message('import_preview', { text: 'a', path: '/tmp/a' }))).toThrow(
      '인자 모양',
    );
    expect(() => hook(message('import_open_file', { path: '/tmp/a' }))).toThrow('인자 모양');
    expect(() => hook(message('import_close_file', { path: '/tmp/a' }))).toThrow('인자 모양');
  });

  it('import_save는 파일에서 연 글이면 text를 null로 받습니다', () => {
    const sent = message('import_save', { ...VALID_ARGS.import_save, text: null });
    expect(hook(sent)).toBe(sent);
  });

  it.each([
    ['모르는 키', { key: 'theme' }],
    ['초가 소수', { seconds: 1.5 }],
    ['초가 너무 큼', { seconds: 86_401 }],
    ['초가 0', { seconds: 0 }],
    ['비밀번호가 숫자', { password: 1 }],
    ['비밀번호가 너무 김', { password: 'x'.repeat(1025) }],
  ])('settings_set의 잘못된 인자(%s)를 거부합니다', (_name, change) => {
    const payload = { ...VALID_ARGS.settings_set, ...change };
    expect(() => hook(message('settings_set', payload))).toThrow('인자 모양');
  });

  it('settings_set은 비밀번호 없이(null) 받습니다', () => {
    const sent = message('settings_set', { ...VALID_ARGS.settings_set, password: null });
    expect(hook(sent)).toBe(sent);
  });

  it.each([
    ['새 비밀번호만 있음', { password: 'test-secret-0002', confirm: null }],
    ['확인만 있음', { password: null, confirm: 'test-secret-0002' }],
    ['지금 비밀번호 없음', { current: null }],
    ['너무 김', { current: 'x'.repeat(1025) }],
  ])('rotate_begin의 잘못된 인자(%s)를 거부합니다', (_name, change) => {
    const payload = { ...VALID_ARGS.rotate_begin, ...change };
    expect(() => hook(message('rotate_begin', payload))).toThrow('인자 모양');
  });

  it('rotate_begin은 새 비밀번호 두 칸(유출이 의심됨)도 받습니다', () => {
    const payload = {
      current: 'test-secret-0001',
      password: 'test-secret-0002',
      confirm: 'test-secret-0002',
    };
    const sent = message('rotate_begin', payload);
    expect(hook(sent)).toBe(sent);
  });

  it('password_change는 세 칸이 모두 문자열이어야 합니다', () => {
    const payload = { ...VALID_ARGS.password_change, confirm: null };
    expect(() => hook(message('password_change', payload))).toThrow('인자 모양');
  });

  it('invoke의 options(헤더)를 준 메시지를 거부합니다', () => {
    const sent = message('app_status', {}, { options: { headers: { 'x-a': '1' } } });
    expect(() => hook(sent)).toThrow('options');
  });

  it('모르는 메시지 키와 객체가 아닌 메시지를 거부합니다', () => {
    expect(() => hook(message('app_status', {}, { extra: true }))).toThrow('메시지 키');
    expect(() => hook('app_status')).toThrow('메시지 모양');
    expect(() => hook(null)).toThrow('메시지 모양');
  });
});
