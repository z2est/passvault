// Tauri isolation 패턴의 훅입니다. 화면에서 Rust로 가는 IPC 메시지가 여기를 지납니다.
// 아래 목록에 없는 명령, 인자 모양이 맞지 않는 메시지, invoke의 options(헤더)를 준 메시지에 예외를 던집니다.
// 예외를 던진 메시지는 이 경로로는 Rust에 가지 않습니다(tauri-utils 2.11 isolation.js의 payloadHandler).
//
// 이 훅은 정상 화면 코드의 실수를 잡는 보조 장치이고 보안 경계가 아닙니다. Tauri는 훅 뒤에 payload만
// 암호화하고 cmd·options는 평문으로 메인 프레임을 거쳐 보내며, Rust는 둘을 암호문과 묶어 확인하지
// 않습니다. 화면에 들어온 스크립트는 이 훅을 통과한 암호문에 다른 cmd·options를 붙여 다시 보낼 수
// 있습니다. 명령의 관문은 Rust ACL(capabilities)이고, 인자는 각 Rust 명령이 다시 검증합니다.
//
// 명령 목록은 app/src/lib/ipc.ts의 COMMANDS와 같게 두고, app/src/lib/isolation.test.ts가 확인합니다.
(function () {
  'use strict';

  /** 이 프레임에서 만든 평범한 객체인지 봅니다. 배열, null, 클래스 객체, 프로토타입을 바꾼 객체는 아닙니다. */
  function isPlainObject(value) {
    return (
      typeof value === 'object' &&
      value !== null &&
      Object.getPrototypeOf(value) === Object.prototype
    );
  }

  /** 인자가 없는 명령: 빈 객체만 받습니다. */
  function noArgs(args) {
    return isPlainObject(args) && Object.keys(args).length === 0;
  }

  /** 정확히 keys의 키만 가진 평범한 객체인지 봅니다. */
  function exactKeys(args, keys) {
    if (!isPlainObject(args)) return false;
    const own = Object.keys(args);
    return own.length === keys.length && keys.every((key) => Object.hasOwn(args, key));
  }

  /** 마스터 비밀번호 입력 상한(core MAX_MASTER_PASSWORD_INPUT, 1024바이트). UTF-16 길이로는 넉넉히 봅니다. */
  const MAX_PASSWORD = 1024;

  /** 복구 키 입력 상한(core MAX_RECOVERY_PHRASE_INPUT, 1024바이트). UTF-16 길이로는 넉넉히 봅니다. */
  const MAX_RECOVERY = 1024;

  function isPassword(value) {
    return typeof value === 'string' && value.length <= MAX_PASSWORD;
  }

  /** 검색어 상한(Rust vault_view::MAX_QUERY_CHARS, 256글자). UTF-16 길이로는 넉넉히 봅니다. */
  const MAX_QUERY = 512;

  /** 항목 ID: 소문자 hex 32자. */
  function isEntryId(value) {
    return typeof value === 'string' && /^[0-9a-f]{32}$/.test(value);
  }

  /** 칸 경로: 1~4개의 문자열, 하나는 256자 이하(types FieldPath). */
  function isFieldPath(value) {
    return (
      Array.isArray(value) &&
      Object.getPrototypeOf(value) === Array.prototype &&
      value.length >= 1 &&
      value.length <= 4 &&
      value.every((part) => typeof part === 'string' && part.length <= 256)
    );
  }

  /** 편집 칸 상한(ipc.ts MAX_PUBLIC_INPUT, MAX_SECRET_FIELD, MAX_ENV_PASTE, MAX_ENV_VARS, MAX_TAGS). */
  const MAX_PUBLIC = 16384;
  const MAX_SECRET_FIELD = 262144;
  const MAX_ENV_PASTE = 262144;
  const MAX_ENV_VARS = 999;
  const MAX_TAGS = 64;
  /** 환경변수 이름 상한(core MAX_ENV_NAME, 256바이트). */
  const MAX_ENV_NAME = 256;
  const KINDS = Object.freeze(['login', 'env', 'note', 'file']);
  const EDIT_KEYS = Object.freeze([
    'id',
    'kind',
    'title',
    'tags',
    'username',
    'url',
    'password',
    'notes',
    'vars',
    'envPaste',
    'file',
  ]);

  function isPlainArray(value) {
    return Array.isArray(value) && Object.getPrototypeOf(value) === Array.prototype;
  }

  /** null이거나 max 이하 문자열. */
  function optionalText(value, max) {
    return value === null || (typeof value === 'string' && value.length <= max);
  }

  function isEnvVar(value) {
    return (
      exactKeys(value, ['name', 'from', 'value']) &&
      typeof value.name === 'string' &&
      value.name.length <= MAX_ENV_NAME &&
      optionalText(value.from, MAX_ENV_NAME) &&
      optionalText(value.value, MAX_SECRET_FIELD)
    );
  }

  /** vault_save_entry의 edit: 모든 키가 있고 값 모양이 맞습니다. */
  function isEntryEdit(edit) {
    return (
      exactKeys(edit, EDIT_KEYS) &&
      (edit.id === null || isEntryId(edit.id)) &&
      KINDS.includes(edit.kind) &&
      optionalText(edit.title, MAX_PUBLIC) &&
      (edit.tags === null ||
        (isPlainArray(edit.tags) &&
          edit.tags.length <= MAX_TAGS &&
          edit.tags.every((tag) => typeof tag === 'string' && tag.length <= MAX_PUBLIC))) &&
      optionalText(edit.username, MAX_PUBLIC) &&
      optionalText(edit.url, MAX_PUBLIC) &&
      optionalText(edit.password, MAX_SECRET_FIELD) &&
      optionalText(edit.notes, MAX_SECRET_FIELD) &&
      (edit.vars === null ||
        (isPlainArray(edit.vars) &&
          edit.vars.length <= MAX_ENV_VARS &&
          edit.vars.every(isEnvVar))) &&
      optionalText(edit.envPaste, MAX_ENV_PASTE) &&
      typeof edit.file === 'boolean'
    );
  }

  /** 메모장 가져오기 상한(ipc.ts MAX_IMPORT_TEXT, MAX_IMPORT_ROWS. 제목은 core 공개 칸 상한 64KiB). */
  const MAX_IMPORT_TEXT = 524288;
  const MAX_IMPORT_ROWS = 20000;
  const MAX_IMPORT_TITLE = 65536;

  function isImportText(value) {
    return typeof value === 'string' && value.length <= MAX_IMPORT_TEXT;
  }

  function isImportPick(value) {
    return (
      exactKeys(value, ['index', 'title']) &&
      Number.isInteger(value.index) &&
      value.index >= 0 &&
      value.index < MAX_IMPORT_ROWS &&
      typeof value.title === 'string' &&
      value.title.length <= MAX_IMPORT_TITLE
    );
  }

  /** setup_check_word, rotate_check_word: 물은 번호(1~24)와 64자 이하 단어. */
  function isWordCheck(args) {
    return (
      exactKeys(args, ['position', 'word']) &&
      Number.isInteger(args.position) &&
      args.position >= 1 &&
      args.position <= 24 &&
      typeof args.word === 'string' &&
      args.word.length <= 64
    );
  }

  /** settings_set의 key. 시간 키는 seconds, 확장 키는 enabled를 받습니다. */
  const TIME_KEYS = Object.freeze(['auto_lock', 'clipboard_clear']);
  const FLAG_KEYS = Object.freeze(['extension_connection', 'extension_copy_confirm']);

  /** 화면이 듣는 Rust 이벤트. 이 밖의 이벤트는 듣지 않습니다. */
  const EVENTS = Object.freeze(['ext-confirm', 'ext-copied']);

  /** 명령 이름 → 인자 모양 확인. */
  const COMMANDS = Object.freeze({
    app_status: noArgs,
    setup_password_strength: (args) => exactKeys(args, ['password']) && isPassword(args.password),
    setup_begin: (args) =>
      exactKeys(args, ['password', 'confirm']) &&
      isPassword(args.password) &&
      isPassword(args.confirm),
    setup_recovery_words: noArgs,
    setup_check_word: isWordCheck,
    setup_finish: noArgs,
    setup_cancel: noArgs,
    unlock_password: (args) => exactKeys(args, ['password']) && isPassword(args.password),
    unlock_confirm_kdf: noArgs,
    unlock_cancel: noArgs,
    recover_check: (args) =>
      exactKeys(args, ['words']) &&
      typeof args.words === 'string' &&
      args.words.length <= MAX_RECOVERY,
    recover_reset: (args) =>
      exactKeys(args, ['password', 'confirm']) &&
      isPassword(args.password) &&
      isPassword(args.confirm),
    lock: noArgs,
    note_activity: noArgs,
    vault_list: noArgs,
    vault_search: (args) =>
      exactKeys(args, ['query']) &&
      typeof args.query === 'string' &&
      args.query.length <= MAX_QUERY,
    vault_entry: (args) => exactKeys(args, ['id']) && isEntryId(args.id),
    vault_reveal: (args) =>
      exactKeys(args, ['id', 'path']) && isEntryId(args.id) && isFieldPath(args.path),
    vault_file_change: noArgs,
    vault_copy: (args) =>
      exactKeys(args, ['id', 'path']) && isEntryId(args.id) && isFieldPath(args.path),
    vault_copy_env: (args) => exactKeys(args, ['id']) && isEntryId(args.id),
    clipboard_status: noArgs,
    vault_save_entry: (args) => exactKeys(args, ['edit']) && isEntryEdit(args.edit),
    vault_delete_entry: (args) => exactKeys(args, ['id']) && isEntryId(args.id),
    vault_resolve: (args) =>
      exactKeys(args, ['id', 'path', 'install', 'counter']) &&
      isEntryId(args.id) &&
      isFieldPath(args.path) &&
      isEntryId(args.install) &&
      Number.isSafeInteger(args.counter) &&
      args.counter >= 1,
    vault_pick_file: noArgs,
    vault_unpick_file: noArgs,
    vault_export_file: (args) => exactKeys(args, ['id']) && isEntryId(args.id),
    vault_export_confirm: (args) => exactKeys(args, ['save']) && typeof args.save === 'boolean',
    import_open_file: noArgs,
    import_close_file: noArgs,
    import_preview: (args) => exactKeys(args, ['text']) && isImportText(args.text),
    import_save: (args) =>
      exactKeys(args, ['text', 'picks', 'total']) &&
      (args.text === null || isImportText(args.text)) &&
      isPlainArray(args.picks) &&
      args.picks.length <= MAX_IMPORT_ROWS &&
      args.picks.every(isImportPick) &&
      Number.isInteger(args.total) &&
      args.total >= 0 &&
      args.total <= MAX_IMPORT_ROWS,
    settings_get: noArgs,
    settings_set: (args) =>
      ((exactKeys(args, ['key', 'seconds', 'password']) &&
        TIME_KEYS.includes(args.key) &&
        Number.isInteger(args.seconds) &&
        args.seconds >= 1 &&
        args.seconds <= 86400) ||
        (exactKeys(args, ['key', 'enabled', 'password']) &&
          FLAG_KEYS.includes(args.key) &&
          typeof args.enabled === 'boolean')) &&
      (args.password === null || isPassword(args.password)),
    password_change: (args) =>
      exactKeys(args, ['current', 'password', 'confirm']) &&
      isPassword(args.current) &&
      isPassword(args.password) &&
      isPassword(args.confirm),
    rotate_begin: (args) =>
      exactKeys(args, ['current', 'password', 'confirm']) &&
      isPassword(args.current) &&
      ((args.password === null && args.confirm === null) ||
        (isPassword(args.password) && isPassword(args.confirm))),
    rotate_recovery_words: noArgs,
    rotate_check_word: isWordCheck,
    rotate_finish: noArgs,
    rotate_cancel: noArgs,
    backup_export: noArgs,
    backup_export_confirm: (args) => exactKeys(args, ['save']) && typeof args.save === 'boolean',
    backup_reveal: noArgs,
    backup_progress: noArgs,
    restore_open: noArgs,
    restore_remnants: noArgs,
    restore_confirm_kdf: noArgs,
    restore_password: (args) => exactKeys(args, ['password']) && isPassword(args.password),
    restore_recovery: (args) =>
      exactKeys(args, ['words']) &&
      typeof args.words === 'string' &&
      args.words.length <= MAX_RECOVERY,
    restore_new_password: (args) =>
      exactKeys(args, ['password', 'confirm']) &&
      isPassword(args.password) &&
      isPassword(args.confirm),
    restore_verify: noArgs,
    restore_continue: noArgs,
    restore_mode: (args) => exactKeys(args, ['pick']) && typeof args.pick === 'boolean',
    restore_pick: noArgs,
    restore_import: (args) =>
      exactKeys(args, ['ids']) &&
      isPlainArray(args.ids) &&
      args.ids.length >= 1 &&
      args.ids.length <= MAX_PICKS &&
      args.ids.every(isEntryId),
    restore_open_copy: noArgs,
    restore_finish: noArgs,
    restore_cancel: noArgs,
    ext_confirm_get: noArgs,
    ext_confirm_answer: (args) =>
      exactKeys(args, ['request', 'copy']) &&
      Number.isSafeInteger(args.request) &&
      args.request >= 1 &&
      typeof args.copy === 'boolean',
    ext_reregister: noArgs,
    ext_open_notification_settings: noArgs,
    ext_reveal_system_manifest: noArgs,
    // Rust 이벤트 듣기(@tauri-apps/api event의 listen·unlisten). 확장 이벤트 둘만 받습니다.
    'plugin:event|listen': (args) =>
      exactKeys(args, ['event', 'target', 'handler']) &&
      EVENTS.includes(args.event) &&
      isPlainObject(args.target) &&
      Number.isInteger(args.handler),
    'plugin:event|unlisten': (args) =>
      exactKeys(args, ['event', 'eventId']) &&
      EVENTS.includes(args.event) &&
      Number.isInteger(args.eventId),
  });

  /** 골라서 가져오기에서 한 번에 고르는 항목 수 상한(Rust pick::MAX_PICKS, 볼트 항목 수 상한). */
  const MAX_PICKS = 20000;

  /** Tauri가 메시지에 담는 키(tauri 2.13 core.js의 invoke). 이 밖의 키가 있으면 거부합니다. */
  const MESSAGE_KEYS = Object.freeze(['callback', 'cmd', 'error', 'options', 'payload']);

  function reject(reason) {
    throw new Error('PassVault IPC: ' + reason);
  }

  window.__TAURI_ISOLATION_HOOK__ = function (message) {
    if (!isPlainObject(message)) reject('메시지 모양이 아닙니다');
    if (!Object.keys(message).every((key) => MESSAGE_KEYS.includes(key))) {
      reject('모르는 메시지 키입니다');
    }
    const { cmd, payload, options } = message;
    if (typeof cmd !== 'string' || !Object.hasOwn(COMMANDS, cmd)) reject('모르는 명령입니다');
    if (!COMMANDS[cmd](payload)) reject('인자 모양이 맞지 않습니다');
    if (options !== undefined && options !== null) reject('options를 쓰지 않습니다');
    return message;
  };
})();
