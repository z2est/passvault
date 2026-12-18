// 가짜 백엔드입니다. 앱 루트의 `backend` props에 끼워 Tauri 없이 화면을 띄웁니다.
// 명령 이름과 타입은 lib/ipc.ts와 같고, 같은지 fakeBackend.test.ts가 봅니다.
// 예시 데이터의 계정은 dev@example.com, 비밀값은 test-secret-0001처럼
// 누가 봐도 가짜인 값만 씁니다. 복구 키는 단어 목록의 처음 24개이고,
// 물을 번호는 3, 11, 20입니다. 잠금 해제의 맞는 비밀번호는 FAKE_PASSWORD이고, 앱 버전
// 안내는 1.4와 1.2입니다. 열린 볼트의 항목은 fakeVault.ts입니다.
import { BIP39_ENGLISH } from '../../src/lib/bip39English';
import { AUTO_LOCK_CHOICES, CLIPBOARD_CHOICES, ERROR_CODES, MAX_QUERY } from '../../src/lib/ipc';
import type {
  AppStatus,
  Backend,
  BackupAttachment,
  BackupExportResult,
  BackupProgress,
  ClipboardStatus,
  CommandError,
  Copied,
  CommandName,
  ConfirmView,
  EntryDetail,
  ExtensionCopied,
  ExtensionEvents,
  ExtensionKey,
  EntryEdit,
  ExportResult,
  FileChange,
  FileChangeOutcome,
  ImportFile,
  ImportPick,
  ImportRow,
  ImportSaved,
  PasswordStrength,
  PickReason,
  PickRow,
  PickedFile,
  RecoveryWordsResult,
  Reregistered,
  RestoreDone,
  RestoreStep,
  RotateResult,
  SaveResult,
  SettingKey,
  SettingsView,
  SyncFolder,
  UnlockResult,
  VaultList,
  VaultPresence,
  WordCheck,
  WriteResult,
} from '../../src/lib/ipc';
import { textOf } from '../../src/lib/editForm';
import { fakeImport, fakeImportText } from './fakeImport';
import {
  FAKE_AUTO_LOCK_SECS,
  FAKE_NOW,
  fakeSearch,
  fakeVault,
  hexId,
  type FakeEntry,
  type VaultScenario,
} from './fakeVault';

/** `app_status`를 부를 때 일어날 일입니다. */
export type AppStatusScenario =
  /** 볼트가 없습니다(시작 화면). */
  | VaultPresence
  /** 응답하지 않습니다. 스플래시에 머무는 모습을 찍을 때 씁니다. */
  | 'pending'
  /** 오류 코드로 거부합니다. */
  | CommandError['code'];

/** 처음 설정 명령의 결과입니다. 'ok'가 아니면 그 오류 코드로 거부합니다. */
export type SetupOutcome = 'ok' | CommandError['code'];

/**
 * 잠금 해제(`unlock_password`)에서 일어날 일입니다. ok는 맞는 비밀번호면 열고 틀리면 unlock_failed입니다.
 * confirm_kdf는 맞는 비밀번호에 무거운 KDF 확인을 먼저 묻고(기준은 마지막으로 연 설정), confirm_kdf_default는 같은 확인을
 * 기준값 없이 기본 설정과 비교해 묻습니다. app_too_old는 앱 버전 안내, settings_rejected와
 * from_backup은 그 표시를 붙여 엽니다. 오류 코드는 그 코드로 거부합니다.
 */
export type UnlockScenario =
  | 'ok'
  | 'confirm_kdf'
  | 'confirm_kdf_default'
  | 'app_too_old'
  | 'settings_rejected'
  | 'from_backup'
  | 'set_aside'
  | CommandError['code'];

/** 복구 키 확인(`recover_check`)에서 일어날 일입니다. */
export type RecoverScenario = 'ok' | 'app_too_old' | CommandError['code'];

export const UNLOCK_SCENARIOS: readonly string[] = [
  'ok',
  'confirm_kdf',
  'confirm_kdf_default',
  'app_too_old',
  'settings_rejected',
  'from_backup',
  'set_aside',
];

export function isUnlockScenario(value: unknown): value is UnlockScenario {
  return UNLOCK_SCENARIOS.includes(value as string) || isSetupOutcome(value);
}

export function isRecoverScenario(value: unknown): value is RecoverScenario {
  return value === 'app_too_old' || isSetupOutcome(value);
}

/** 백업 내보내기(`backup_export`)에서 일어날 일입니다. hold는 끝나지 않아 일하는 대화상자에 머뭅니다. */
export type BackupExportScenario =
  'saved' | 'partial' | 'hold' | 'cancel' | SyncFolder | CommandError['code'];

/** 복원·가져오기에서 일어날 일입니다. 통째 복원인지 가져오기인지는 열린 볼트인지로 정합니다(Rust와 같음). */
export interface FakeRestoreOptions {
  /** 백업의 Argon2 설정이 무겁습니다(restore_open 뒤 heavy). */
  heavy?: boolean;
  /** 열 수 없는 첨부가 있습니다(verify 뒤 blobs). */
  blobs?: boolean;
  /**
   * 가져오기에서 비밀번호를 묻고 골라서 가져오기로 갑니다(다른 볼트·옛 키 세대, reason). 같은 볼트 백업은 묻지 않고
   * 합치기·골라서 가져오기를 고르게 합니다(mode). 통째 복원은 늘 묻습니다.
   */
  password?: boolean;
  /** 비밀번호로 연 가져오기의 골라서 가져오기 까닭입니다. 기본 other_vault. */
  reason?: Exclude<PickReason, 'chosen'>;
  /** 같은 볼트 백업을 합치기로 골랐을 때의 결과입니다. 기본 merge(합치기 요약). */
  merge?: 'merge' | 'before_baseline' | 'backup_cannot_merge' | 'backup_nothing_new';
  /** 이 단계의 응답이 끝나지 않아 일하는 대화상자에 머뭅니다. */
  hold?: 'verify' | 'finish';
  /** 파일 열기 대화상자를 닫습니다(cancelled). */
  cancel?: boolean;
  /** error 코드로 거부할 단계입니다. 기본 open. */
  error?: CommandError['code'];
  errorAt?: 'open' | 'password' | 'verify' | 'finish';
}

/** desktop-restore의 고르기 목록(볼트에 없는 항목 셋, 볼트의 값이 더 새로움, 지운 항목)입니다. */
function fakePickRows(locale: 'ko' | 'en'): PickRow[] {
  const row = (
    id: number,
    kind: PickRow['kind'],
    title: string,
    status: PickRow['status'],
  ): PickRow => ({
    id: hexId(id),
    kind,
    title,
    fileName: kind === 'file' ? title : null,
    status,
    picked: status === 'new',
  });
  return [
    row(1, 'login', 'Cloudflare', 'new'),
    row(2, 'env', 'legacy-api / production', 'new'),
    row(3, 'file', 'ssl-cert-2025.pem', 'new'),
    row(4, 'login', 'GitHub', 'vault_newer'),
    row(5, 'login', locale === 'ko' ? '공유기 관리자' : 'Router admin', 'deleted'),
  ];
}

export interface FakeBackendOptions {
  appStatus: AppStatusScenario;
  /** `setup_begin`의 결과입니다. 기본 'ok'. */
  setupBegin?: SetupOutcome;
  /** 주면 `setup_begin`이 이 Promise가 끝날 때까지 기다립니다(Argon2가 도는 동안을 흉내). */
  beginGate?: Promise<void>;
  /** `setup_finish`의 결과입니다. 기본 'ok'(세 단어를 다 맞혔을 때). */
  setupFinish?: SetupOutcome;
  /** `unlock_password`의 결과입니다. 기본 'ok'. */
  unlock?: UnlockScenario;
  /** `recover_check`의 결과입니다. 기본 'ok'(FAKE_WORDS면 맞음). */
  recover?: RecoverScenario;
  /** 열린 볼트의 항목입니다(fakeVault.ts). 기본 'sample'(24개). */
  vault?: VaultScenario;
  /** 예시 항목 제목의 언어입니다("공유기 관리자"/"Router admin"). 기본 'ko'. */
  locale?: 'ko' | 'en';
  /** 쓰기 명령(저장·삭제·충돌 해결)의 결과입니다. 'ok'가 아니면 그 오류 코드로 거부합니다. 기본 'ok'. */
  write?: SetupOutcome;
  /** 내보내기 대화상자에서 고른 폴더입니다. 동기화 폴더면 confirm으로 묻습니다. 기본 일반 폴더. */
  exportFolder?: SyncFolder | 'plain' | 'cancel';
  /** 파일 고르기 대화상자의 결과입니다. 기본 gcp-service-account.json(2.3 KB). */
  pick?: PickedFile | null | CommandError['code'];
  /** 가져오기 파일 열기 대화상자에서 고른 파일의 글입니다. null은 닫음, 오류 코드는 그 코드로 거부. 기본 예시 글. */
  importFile?: { text: string } | null | CommandError['code'];
  /** 주면 import_preview가 이 오류 코드로 거부합니다. */
  importPreview?: CommandError['code'];
  /** 설정 화면의 처음 값입니다. 기본 자동 잠금 10분, 클립보드 30초, 옛 키 4개 아님. */
  settings?: Partial<SettingsView>;
  /**
   * 설정·비밀번호 변경·키 교체 저장(settings_set, password_change, rotate_finish)의 결과입니다. 'ok'가 아니면 그
   * 오류 코드로 거부합니다. 비밀번호 확인(FAKE_PASSWORD)과 새 비밀번호 규칙을 먼저 봅니다. 기본 'ok'.
   */
  settingsWrite?: SetupOutcome;
  /** rotate_finish의 첨부 결과입니다. 기본 모두 옮김. */
  rotateResult?: RotateResult;
  /** 백업 내보내기의 결과입니다. 기본 saved. */
  backupExport?: BackupExportScenario;
  /** backup_progress의 값입니다. 기본 null(센 첨부 없음). */
  backupProgress?: BackupProgress;
  /** 복원·가져오기의 시나리오입니다. */
  restore?: FakeRestoreOptions;
  /** vault_file_change가 돌려줄 앱 밖 변경 결과입니다. 기본 없음(null). */
  fileChange?: FileChangeOutcome;
  /** 열 때 이미 기다리는 확장 복사 확인 요청입니다(ext_confirm_get). 기본 없음. */
  extConfirm?: ConfirmView;
  /** ext_reregister의 결과입니다. 기본 ok(등록 줄이 사라짐). */
  reregister?: Reregistered;
}

/** desktop-ext-confirm(맞지 않는 항목)과 -match(맞는 항목)의 확인 요청입니다. */
export function fakeConfirmView(match: boolean): ConfirmView {
  return match
    ? {
        request: 1,
        title: 'GitHub',
        field: 'password',
        reason: null,
        saved: { muted: '', bold: 'github.com' },
        browser: { muted: 'gist.', bold: 'github.com' },
        savedWarning: 'github.com',
        browserWarning: 'github.com',
        expiresIn: 120,
      }
    : {
        request: 1,
        title: 'Example',
        field: 'password',
        reason: 'site',
        saved: { muted: '', bold: 'example.com' },
        browser: { muted: 'login.', bold: 'examp1e.com' },
        savedWarning: 'example.com',
        browserWarning: 'examp1e.com',
        expiresIn: 120,
      };
}

export interface FakeBackend extends Backend, ExtensionEvents {
  /** Rust가 ext-confirm을 보낸 것처럼 확인 요청을 둡니다(테스트 전용). */
  emitExtConfirm(view: ConfirmView): void;
  /** Rust가 시간이 지난 확인 요청을 버린 것처럼 지웁니다(이벤트는 없음, 테스트 전용). */
  expireExtConfirm(): void;
  /** Rust가 ext-copied를 보낸 것처럼 알립니다. 가짜 클립보드에도 넣습니다(테스트 전용). */
  emitExtCopied(copied: Omit<ExtensionCopied, 'seconds'>): void;
  /** 불린 명령의 이름입니다. 화면이 명령을 부르는 횟수와 순서를 테스트가 봅니다. */
  readonly calls: CommandName[];
  /**
   * 가짜 클립보드의 내용입니다(Rust가 넣은 값). 화면에는 가지 않고 테스트만 봅니다. 테스트가 값을 넣으면 다른
   * 프로그램이나 사용자가 다른 내용을 복사한 것입니다(clipboard_status가 null이 됨).
   */
  clipboard: string | undefined;
  /** 마지막 vault_save_entry의 편집입니다(테스트가 보낸 값을 봄). 비밀값도 담깁니다(테스트 전용). */
  readonly lastEdit: EntryEdit | undefined;
  /** 쓴 첨부 파일(내보내기)의 이름입니다. */
  readonly exported: string[];
}

/** 저장 경고의 위치(iCloud Drive › 문서)입니다. */
const FAKE_EXPORT_LOCATION: Record<'ko' | 'en', string[]> = {
  ko: ['문서'],
  en: ['Documents'],
};

/** desktop-export의 저장한 곳(USB 드라이브)입니다. */
const FAKE_BACKUP_LOCATION: Record<'ko' | 'en', string> = { ko: 'USB 드라이브', en: 'USB drive' };

/** 열 수 없는 첨부입니다. */
function fakeBlobs(locale: 'ko' | 'en'): BackupAttachment[] {
  return [
    { fileName: 'contract.pdf', title: locale === 'ko' ? '계약 서류' : 'Contract papers' },
    { fileName: 'receipt.png', title: locale === 'ko' ? '영수증' : 'Receipt' },
  ];
}

/** desktop-restore-password의 백업 파일과 만든 날(2026년 9월 14일, 시간대 걱정 없이 정오 UTC)입니다. */
export const FAKE_BACKUP_FILE = 'passvault-2026-09-14.passvault-backup';
/** desktop-restore-heavy의 백업 파일입니다. */
const FAKE_HEAVY_FILE = 'passvault-2026-11-02.passvault-backup';
const FAKE_BACKUP_CREATED = Math.floor(Date.UTC(2026, 8, 14, 12) / 1000);

/** 가짜 클립보드 삭제 시간(초)입니다(보안 설정 기본값). */
export const FAKE_CLEAR_SECS = 30;

/** 가짜 복구 키: 단어 목록의 처음 24개. */
export const FAKE_WORDS: readonly string[] = BIP39_ENGLISH.slice(0, 24);
/** 3단어 확인에서 묻는 번호. */
export const FAKE_VERIFY: readonly number[] = [3, 11, 20];
/** 잠금 해제의 맞는 비밀번호입니다. 누가 봐도 가짜인 값입니다. */
export const FAKE_PASSWORD = 'test-secret-0001';
/** 무거운 KDF 확인에서 보이는 비용입니다. */
export const FAKE_HEAVY_KDF = {
  cost: { memoryMib: 1024, iterations: 10, parallelism: 8 },
  estimatedSecs: 25,
  baseline: { memoryMib: 256, iterations: 3, parallelism: 4 },
  baselineIsDefault: false,
} as const;
/** 앱 버전 안내입니다. */
const TOO_OLD: UnlockResult = { result: 'app_too_old', required: '1.4', current: '1.2' };

export const APP_STATUS_SCENARIOS: readonly AppStatusScenario[] = [
  'none',
  'locked',
  'unlocked',
  'remnants',
  'pending',
  'vault_folder_unsafe',
  'vault_folder_denied',
  'vault_folder_failed',
];

export function isAppStatusScenario(value: unknown): value is AppStatusScenario {
  return APP_STATUS_SCENARIOS.includes(value as AppStatusScenario);
}

export function isSetupOutcome(value: unknown): value is SetupOutcome {
  return value === 'ok' || (ERROR_CODES as readonly unknown[]).includes(value);
}

function isSyncFolder(value: unknown): value is SyncFolder {
  return ['icloud', 'onedrive', 'dropbox', 'google_drive', 'cloud', 'downloads'].includes(
    value as string,
  );
}

function reject<T>(code: CommandError['code']): Promise<T> {
  return Promise.reject({ code } satisfies CommandError);
}

/**
 * 가짜 강도: 10자 미만은 약함, 10자 이상은 강함(예시 비밀번호 example-passphrase가 "강함")입니다. 실제 점수는
 * Rust의 zxcvbn이 정합니다.
 */
export function fakeStrength(password: string): PasswordStrength {
  if (password === '') return { level: 0, acceptable: false };
  if (password.length < 10) return { level: 1, acceptable: false };
  return { level: 3, acceptable: true };
}

/** 새 비밀번호 두 칸의 규칙(Rust setup::new_password와 같은 순서). */
function newPasswordError(password: string, confirm: string): CommandError['code'] | undefined {
  if (password !== confirm) return 'password_mismatch';
  return fakeStrength(password).acceptable ? undefined : 'password_weak';
}

/** 가짜 복구 키의 position번 단어와 word를 비교하고, 맞으면 `confirmed`에 번호를 둡니다(Rust WordQuiz와 같은 판단). */
function fakeCheck(position: number, word: string, confirmed: Set<number>): WordCheck {
  const typed = word.trim().toLowerCase();
  const result: WordCheck = !BIP39_ENGLISH.includes(typed)
    ? 'not_in_list'
    : typed === FAKE_WORDS[position - 1]
      ? 'correct'
      : 'wrong';
  if (result === 'correct') confirmed.add(position);
  else confirmed.delete(position);
  return result;
}

/** 새 항목의 빈 기록입니다. */
function newEntry(id: string, kind: EntryEdit['kind']): FakeEntry {
  const now = Math.floor(FAKE_NOW / 1000);
  return {
    item: {
      id,
      kind,
      title: null,
      username: null,
      url: null,
      fileName: null,
      fileSize: null,
      envCount: 0,
      tags: [],
      updatedAt: now,
      conflict: false,
    },
    detail: {
      id,
      kind,
      title: null,
      fileName: null,
      updatedAt: now,
      tags: [],
      conflict: false,
      fields: [],
    },
    secrets: new Map(),
  };
}

/** 칸 하나를 바꾸거나(값) 지웁니다(빈 값, 공개 칸). */
function setText(entry: FakeEntry, name: string, value: string | null) {
  if (value === null) return;
  const fields = entry.detail.fields.filter((f) => f.path.join('/') !== name);
  if (value !== '') fields.push({ class: 'text', path: [name], values: [value], conflict: null });
  entry.detail.fields = fields;
}

function setSecret(entry: FakeEntry, path: string[], value: string | null, keepEmpty = false) {
  if (value === null) return;
  const key = path.join('/');
  const fields = entry.detail.fields.filter((f) => f.path.join('/') !== key);
  entry.secrets.delete(key);
  if (value !== '' || keepEmpty) {
    fields.push({ class: 'secret', path, conflict: null });
    entry.secrets.set(key, value);
  }
  entry.detail.fields = fields;
}

/** Rust edit::apply와 같은 규칙으로 가짜 항목을 고칩니다(바꾼 칸만, 빈 값은 지우기, 변수 목록 전체). */
function applyEdit(entry: FakeEntry, edit: EntryEdit, file: PickedFile | undefined) {
  setText(entry, 'title', edit.title);
  if (edit.tags !== null) entry.detail.tags = [...new Set(edit.tags)].sort();
  setText(entry, 'username', edit.username);
  setText(entry, 'url', edit.url);
  setSecret(entry, ['password'], edit.password);
  setSecret(entry, ['notes'], edit.notes);
  if (edit.vars !== null) {
    const old = new Map(entry.secrets);
    for (const field of entry.detail.fields.filter((f) => f.path[0] === 'env')) {
      setSecret(entry, field.path, '');
    }
    for (const v of edit.vars) {
      const value = v.value ?? old.get(['env', v.from ?? v.name].join('/')) ?? '';
      setSecret(entry, ['env', v.name], value, true);
    }
  }
  if (edit.envPaste !== null) {
    for (const line of edit.envPaste.split('\n')) {
      const match = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(line.trim());
      if (match?.[1] !== undefined) setSecret(entry, ['env', match[1]], match[2] ?? '', true);
    }
  }
  if (file !== undefined) {
    entry.detail.fields = entry.detail.fields.filter((f) => f.class !== 'file');
    entry.detail.fields.push({ class: 'file', path: ['file'], unreadable: false });
    setText(entry, 'file_name', file.name);
    setText(entry, 'file_size', file.size);
  }
  entry.detail.fields.sort((a, b) => (a.path.join('/') < b.path.join('/') ? -1 : 1));
  entry.detail.updatedAt = Math.floor(FAKE_NOW / 1000);
  refresh(entry);
}

/** 상세에서 목록 줄과 상세 머리를 다시 만듭니다. */
function refresh(entry: FakeEntry) {
  const text = (name: string) => textOf(entry.detail, name) || null;
  const conflict = entry.detail.fields.some(
    (f) => (f.class === 'secret' || f.class === 'text') && f.conflict !== null,
  );
  entry.detail.title = text('title');
  entry.detail.fileName = text('file_name');
  entry.detail.conflict = conflict;
  entry.item = {
    ...entry.item,
    title: text('title'),
    username: text('username'),
    url: text('url'),
    fileName: text('file_name'),
    fileSize: text('file_size'),
    envCount: entry.detail.fields.filter((f) => f.path[0] === 'env').length,
    tags: [...entry.detail.tags],
    updatedAt: entry.detail.updatedAt,
    conflict,
  };
}

export function createFakeBackend(options: FakeBackendOptions): FakeBackend {
  const calls: CommandName[] = [];
  // 실제 Rust 설정(Pending)처럼 단계를 기억합니다.
  let pending = false;
  /** setup_cancel마다 오릅니다. 만드는 동안 버렸으면 끝난 만들기가 설정을 두지 않습니다. */
  let generation = 0;
  let shown = false;
  /** 맞게 입력한 번호입니다. */
  const confirmed = new Set<number>();
  // 잠금 해제 상태도 실제 Rust 상태(AppState의 세션)처럼 기억합니다.
  // app_status가 unlocked이면(창을 다시 읽음) 처음부터 열려 있습니다.
  let open = options.appStatus === 'unlocked';
  let confirmPending = false;
  const entries = fakeVault(options.vault ?? 'sample', options.locale ?? 'ko');
  const find = (id: string) => entries.find((entry) => entry.item.id === id);
  let recoveryVerified = false;
  // 가짜 클립보드: Rust처럼 우리가 넣은 값과 넣은 때(Date.now, 테스트의 가짜 시계)를 기억합니다.
  let clipboard: string | undefined;
  /** 우리가 넣은 때(Date.now)입니다. 다른 내용이 들어오면 undefined입니다. */
  let copiedAt: number | undefined;
  const place = (text: string): Promise<Copied> => {
    clipboard = text;
    copiedAt = Date.now();
    return Promise.resolve({ seconds: FAKE_CLEAR_SECS });
  };
  /** 우리가 넣은 값이 남아 있으면 비웁니다(잠금, 시간이 다 됨). */
  const clearOurs = () => {
    if (copiedAt !== undefined) clipboard = undefined;
    copiedAt = undefined;
  };
  /** 항목의 칸 하나와 그 비밀값(있으면)입니다. */
  const fieldOf = (entry: NonNullable<ReturnType<typeof find>>, path: string[]) => {
    const key = path.join('/');
    return {
      field: entry.detail.fields.find((f) => f.path.join('/') === key),
      secret: entry.secrets.get(key),
    };
  };
  let lastEdit: EntryEdit | undefined;
  let staged: PickedFile | undefined;
  let pendingExport: string | undefined;
  /** import_open_file로 읽어 둔 글입니다(실제 Rust의 EditSlot.import). */
  let openedImport: string | undefined;
  const exported: string[] = [];
  let nextId = entries.length + 1;
  // desktop-settings의 "10분", "30초"입니다(목록의 남은 시간 9:42와 따로).
  let settings: SettingsView = {
    autoLockSecs: 600,
    clipboardClearSecs: FAKE_CLEAR_SECS,
    rotateBlocked: null,
    extensionConnection: false,
    extensionCopyConfirm: false,
    extensionRegistration: 'ok',
    extensionNotifications: true,
    ...options.settings,
  };
  // 확장: 기다리는 확인 요청과 화면이 듣는 이벤트입니다.
  let extPending: ConfirmView | undefined = options.extConfirm;
  const confirmListeners = new Set<(view: ConfirmView) => void>();
  const copiedListeners = new Set<(copied: ExtensionCopied) => void>();
  const listen = <T>(set: Set<(value: T) => void>, handler: (value: T) => void) => {
    set.add(handler);
    return Promise.resolve(() => {
      set.delete(handler);
    });
  };
  /** 키 교체: 시작했는지, 단어를 내줬는지, 맞게 입력한 번호. */
  let rotating = false;
  let rotateShown = false;
  const rotateConfirmed = new Set<number>();
  /** 설정 쓰기의 공통 확인: 열려 있는지, 일부러 실패시키는지. */
  const settingsWritable = (): CommandError['code'] | undefined => {
    if (!open) return 'vault_locked';
    const outcome = options.settingsWrite ?? 'ok';
    return outcome === 'ok' ? undefined : outcome;
  };

  /** 쓰기 명령의 공통 확인: 열려 있는지, 일부러 실패시키는지. */
  const writable = (): CommandError['code'] | undefined => {
    if (!open) return 'vault_locked';
    const outcome = options.write ?? 'ok';
    return outcome === 'ok' ? undefined : outcome;
  };
  // 백업 내보내기와 복원·가져오기: 실제 Rust 상태처럼 단계를 기억합니다.
  const locale = options.locale ?? 'ko';
  const restoreOptions = options.restore ?? {};
  let pendingBackup = false;
  let backupSaved = false;
  type RestorePhase =
    | 'idle'
    | 'remnants'
    | 'heavy'
    | 'password'
    | 'new_password'
    | 'verify'
    | 'blobs'
    | 'mode'
    | 'confirm'
    | 'pick'
    /** 합칠 수 없다고 알려 Notice의 "골라서 가져오기"를 기다립니다(Rust가 복원을 남겨 둠). */
    | 'kept'
    | 'finished';
  let restorePhase: RestorePhase = 'idle';
  let restoreWhole = false;
  /** 골라서 가져오기로 가는 까닭입니다(undefined면 합치기나 통째 복원). */
  let pickReason: PickReason | undefined;
  /** 남긴 사본(restore_open_copy)에서 시작했습니다. */
  let restoreCopy = false;
  let heavyDone = false;
  let restoreRecovered = false;
  /** 새 복원을 시작합니다(restore_open, restore_open_copy). */
  const resetRestore = (whole: boolean, copy: boolean) => {
    restoreWhole = whole;
    restoreCopy = copy;
    heavyDone = false;
    restoreRecovered = false;
    pickReason = undefined;
  };
  const restoreFails = (at: NonNullable<FakeRestoreOptions['errorAt']>) =>
    restoreOptions.error !== undefined && (restoreOptions.errorAt ?? 'open') === at;
  /**
   * 열린 백업의 다음 단계: 무거운 설정 확인 → 비밀번호 → 확인입니다. 같은 볼트·같은 키 세대 가져오기는 비밀번호도
   * 무거운 설정 확인도 없이 합치기·골라서 가져오기를 고릅니다(Rust와 같음).
   */
  const afterOpened = (): RestoreStep => {
    const asks = restoreWhole || restoreOptions.password === true;
    if (asks && restoreOptions.heavy === true && !heavyDone) {
      restorePhase = 'heavy';
      return { step: 'heavy', fileName: FAKE_HEAVY_FILE, memoryMib: 1024, baselineMib: 256 };
    }
    if (asks) {
      if (!restoreWhole) pickReason = restoreOptions.reason ?? 'other_vault';
      restorePhase = 'password';
      return { step: 'password', fileName: FAKE_BACKUP_FILE, createdAt: FAKE_BACKUP_CREATED };
    }
    restorePhase = 'mode';
    return { step: 'mode', fileName: FAKE_BACKUP_FILE, createdAt: FAKE_BACKUP_CREATED };
  };
  /** 고르기 목록 단계입니다. */
  const pickStep = (): RestoreStep => {
    restorePhase = 'pick';
    return {
      step: 'pick',
      fileName: restoreCopy ? '' : FAKE_BACKUP_FILE,
      createdAt: restoreCopy ? 0 : FAKE_BACKUP_CREATED,
      copy: restoreCopy,
      reason: pickReason ?? 'chosen',
      entries: 5,
      rows: fakePickRows(locale),
    };
  };
  /** 검증을 마친 뒤의 마지막 확인 단계입니다. 합칠 수 없으면 그 오류 코드입니다(Rust는 복원을 남김). */
  const lastConfirm = (): RestoreStep | CommandError['code'] => {
    if (!restoreWhole) {
      const merge = restoreOptions.merge;
      if (pickReason === undefined && merge === 'before_baseline') pickReason = 'before_baseline';
      if (pickReason !== undefined) return pickStep();
      if (merge === 'backup_cannot_merge' || merge === 'backup_nothing_new') {
        restorePhase = 'kept';
        return merge;
      }
    }
    restorePhase = 'confirm';
    return restoreWhole
      ? {
          step: 'whole',
          fileName: FAKE_BACKUP_FILE,
          createdAt: FAKE_BACKUP_CREATED,
          entries: 24,
          attachments: 3,
        }
      : {
          step: 'merge',
          added: 2,
          modified: 2,
          deleted: 1,
          titles: ['GitHub', 'api-server', locale === 'ko' ? '공유기 관리자' : 'Router admin'],
        };
  };
  const inPhase = (phase: RestorePhase): CommandError['code'] | undefined =>
    restorePhase === phase ? undefined : 'restore_state';
  const restoreConfirm = (): Promise<RestoreStep> => {
    const next = lastConfirm();
    return typeof next === 'string' ? reject(next) : Promise.resolve(next);
  };
  const unlocked = (): UnlockResult => ({
    result: 'unlocked',
    settingsRejected: options.unlock === 'settings_rejected',
    fromBackup: options.unlock === 'from_backup',
    setAside: options.unlock === 'set_aside',
  });

  /** 저장한 백업의 결과입니다. */
  const savedBackup = (partial: boolean): BackupExportResult => {
    backupSaved = true;
    return {
      result: 'saved',
      fileName: `passvault-2026-12-${partial ? '14' : '09'}.passvault-backup`,
      entries: 24,
      size: '1887437',
      location: FAKE_BACKUP_LOCATION[locale],
      skipped: partial ? fakeBlobs(locale) : [],
    };
  };

  return {
    calls,
    get clipboard() {
      return clipboard;
    },
    set clipboard(text: string | undefined) {
      clipboard = text;
      copiedAt = undefined;
    },
    appStatus(): Promise<AppStatus> {
      calls.push('app_status');
      const scenario = options.appStatus;
      if (scenario === 'pending') return new Promise(() => undefined);
      if (
        scenario === 'none' ||
        scenario === 'locked' ||
        scenario === 'unlocked' ||
        scenario === 'remnants'
      ) {
        return Promise.resolve({ vault: scenario });
      }
      return reject(scenario);
    },
    setupPasswordStrength(password: string): Promise<PasswordStrength> {
      calls.push('setup_password_strength');
      return Promise.resolve(fakeStrength(password));
    },
    async setupBegin(password: string, confirm: string): Promise<void> {
      calls.push('setup_begin');
      const started = generation;
      await options.beginGate;
      const outcome = options.setupBegin ?? 'ok';
      if (outcome !== 'ok') return reject(outcome);
      const rule = newPasswordError(password, confirm);
      if (rule !== undefined) return reject(rule);
      if (started !== generation) return reject('setup_state');
      pending = true;
      shown = false;
      confirmed.clear();
      return Promise.resolve();
    },
    setupRecoveryWords(): Promise<RecoveryWordsResult> {
      calls.push('setup_recovery_words');
      if (!pending || shown) return reject('setup_state');
      shown = true;
      // 화면이 받은 배열을 비우므로 부를 때마다 새 배열을 줍니다.
      return Promise.resolve({ words: [...FAKE_WORDS], verify: [...FAKE_VERIFY] });
    },
    setupCheckWord(position: number, word: string): Promise<WordCheck> {
      calls.push('setup_check_word');
      if (!pending || !shown) return reject('setup_state');
      if (!FAKE_VERIFY.includes(position)) return reject('invalid_argument');
      return Promise.resolve(fakeCheck(position, word, confirmed));
    },
    setupFinish(): Promise<AppStatus> {
      calls.push('setup_finish');
      if (!pending || !FAKE_VERIFY.every((n) => confirmed.has(n))) {
        return reject('setup_state');
      }
      const outcome = options.setupFinish ?? 'ok';
      if (outcome !== 'ok') return reject(outcome);
      pending = false;
      return Promise.resolve({ vault: 'locked' });
    },
    setupCancel(): Promise<void> {
      calls.push('setup_cancel');
      generation += 1;
      pending = false;
      return Promise.resolve();
    },
    unlockPassword(password: string): Promise<UnlockResult> {
      calls.push('unlock_password');
      if (open) return reject('unlock_state');
      const scenario = options.unlock ?? 'ok';
      if (isSetupOutcome(scenario) && scenario !== 'ok') return reject(scenario);
      if (password !== FAKE_PASSWORD) return reject('unlock_failed');
      if (scenario === 'app_too_old') {
        return Promise.resolve(TOO_OLD);
      }
      if (scenario === 'confirm_kdf' || scenario === 'confirm_kdf_default') {
        confirmPending = true;
        return Promise.resolve({
          result: 'confirm_kdf',
          ...FAKE_HEAVY_KDF,
          baselineIsDefault: scenario === 'confirm_kdf_default',
        });
      }
      open = true;
      return Promise.resolve(unlocked());
    },
    unlockConfirmKdf(): Promise<UnlockResult> {
      calls.push('unlock_confirm_kdf');
      if (!confirmPending || open) return reject('unlock_state');
      confirmPending = false;
      open = true;
      return Promise.resolve(unlocked());
    },
    unlockCancel(): Promise<void> {
      calls.push('unlock_cancel');
      confirmPending = false;
      recoveryVerified = false;
      return Promise.resolve();
    },
    recoverCheck(words: string): Promise<UnlockResult> {
      calls.push('recover_check');
      if (open) return reject('unlock_state');
      const scenario = options.recover ?? 'ok';
      if (scenario !== 'ok' && scenario !== 'app_too_old') return reject(scenario);
      const typed = words.trim().split(/\s+/);
      if (typed.length !== 24 || !typed.every((word) => BIP39_ENGLISH.includes(word))) {
        return reject('recovery_invalid');
      }
      if (typed.join(' ') !== FAKE_WORDS.join(' ')) return reject('unlock_failed');
      if (scenario === 'app_too_old') {
        return Promise.resolve(TOO_OLD);
      }
      recoveryVerified = true;
      return Promise.resolve({ result: 'recovery_verified' });
    },
    recoverReset(password: string, confirm: string): Promise<UnlockResult> {
      calls.push('recover_reset');
      if (!recoveryVerified || open) return reject('unlock_state');
      const rule = newPasswordError(password, confirm);
      if (rule !== undefined) return reject(rule);
      recoveryVerified = false;
      open = true;
      return Promise.resolve(unlocked());
    },
    lock(): Promise<void> {
      calls.push('lock');
      // 실제 앱은 창을 새로 만들어 이 Promise가 끝나지 않습니다. 가짜는 상태만 잠그고 끝내 화면이 잠금 화면으로
      // 돌아가는 모습을 테스트합니다.
      open = false;
      confirmPending = false;
      recoveryVerified = false;
      // 잠그면 우리가 넣은 값을 비웁니다.
      clearOurs();
      return Promise.resolve();
    },
    noteActivity(): Promise<void> {
      calls.push('note_activity');
      return Promise.resolve();
    },
    vaultList(): Promise<VaultList> {
      calls.push('vault_list');
      if (!open) return reject('vault_locked');
      return Promise.resolve({
        items: entries.map((entry) => structuredClone(entry.item)),
        autoLockSecs: FAKE_AUTO_LOCK_SECS,
      });
    },
    vaultSearch(query: string): Promise<{ ids: string[] }> {
      calls.push('vault_search');
      if (!open) return reject('vault_locked');
      if ([...query].length > MAX_QUERY) return reject('invalid_argument');
      return Promise.resolve({ ids: fakeSearch(entries, query) });
    },
    vaultEntry(id: string): Promise<EntryDetail> {
      calls.push('vault_entry');
      if (!open) return reject('vault_locked');
      const entry = find(id);
      if (entry === undefined) return reject('entry_missing');
      return Promise.resolve(structuredClone(entry.detail));
    },
    vaultFileChange(): Promise<FileChange | null> {
      calls.push('vault_file_change');
      if (!open) return reject('vault_locked');
      const outcome = options.fileChange;
      return Promise.resolve(outcome === undefined ? null : { seq: 1, outcome });
    },
    vaultReveal(id: string, path: string[]): Promise<{ value: string }> {
      calls.push('vault_reveal');
      if (!open) return reject('vault_locked');
      const entry = find(id);
      if (entry === undefined) return reject('entry_missing');
      const { field, secret } = fieldOf(entry, path);
      if (field === undefined) return reject('entry_missing');
      if (field.class !== 'secret' || secret === undefined) return reject('invalid_argument');
      return Promise.resolve({ value: secret });
    },
    vaultCopy(id: string, path: string[]): Promise<Copied> {
      calls.push('vault_copy');
      if (!open) return reject('vault_locked');
      const entry = find(id);
      if (entry === undefined) return reject('entry_missing');
      const { field, secret } = fieldOf(entry, path);
      if (field === undefined) return reject('entry_missing');
      // 파일 칸과 충돌한 칸은 넣지 않습니다.
      if (field.class === 'file') return reject('invalid_argument');
      if (field.class === 'text') {
        const [value, other] = field.values;
        if (value === undefined || other !== undefined) return reject('invalid_argument');
        return place(value);
      }
      if (field.conflict !== null || secret === undefined) return reject('invalid_argument');
      return place(secret);
    },
    vaultCopyEnv(id: string): Promise<Copied> {
      calls.push('vault_copy_env');
      if (!open) return reject('vault_locked');
      const entry = find(id);
      if (entry === undefined) return reject('entry_missing');
      const vars = entry.detail.fields.filter((f) => f.path[0] === 'env');
      if (entry.detail.kind !== 'env' || vars.length === 0) return reject('invalid_argument');
      // 예시 볼트의 변수는 이미 이름 순입니다(Rust 본문의 경로 순과 같음, fakeVault.ts).
      const lines: string[] = [];
      for (const field of vars) {
        const { secret } = fieldOf(entry, field.path);
        if (field.class !== 'secret' || field.conflict !== null || secret === undefined) {
          return reject('invalid_argument');
        }
        // 예시 값은 따옴표가 필요 없는 글자만 씁니다(Rust의 인용 규칙은 vault_view.rs 테스트가 봅니다).
        lines.push(`${field.path[1] ?? ''}=${secret}\n`);
      }
      return place(lines.join(''));
    },
    get lastEdit() {
      return lastEdit;
    },
    exported,
    vaultSaveEntry(edit: EntryEdit): Promise<SaveResult> {
      calls.push('vault_save_entry');
      const failed = writable();
      if (failed !== undefined) return reject(failed);
      // 화면의 Svelte 프록시가 섞일 수 있어 JSON으로 복사합니다(Tauri invoke도 JSON으로 보냄).
      lastEdit = JSON.parse(JSON.stringify(edit)) as EntryEdit;
      edit = lastEdit;
      let entry = edit.id === null ? undefined : find(edit.id);
      if (edit.id !== null && entry === undefined) return reject('entry_missing');
      if (entry !== undefined && entry.detail.kind !== edit.kind) return reject('invalid_argument');
      if (edit.kind === 'file' && edit.file && staged === undefined) {
        return reject('invalid_argument');
      }
      if (entry === undefined) {
        entry = newEntry(hexId(nextId++), edit.kind);
        entries.unshift(entry);
      }
      applyEdit(entry, edit, edit.file ? staged : undefined);
      if (edit.file) staged = undefined;
      return Promise.resolve({ id: entry.item.id, merged: false });
    },
    vaultDeleteEntry(id: string): Promise<WriteResult> {
      calls.push('vault_delete_entry');
      const failed = writable();
      if (failed !== undefined) return reject(failed);
      const index = entries.findIndex((entry) => entry.item.id === id);
      if (index === -1) return reject('entry_missing');
      entries.splice(index, 1);
      return Promise.resolve({ merged: false });
    },
    vaultResolve(
      id: string,
      sent: string[],
      install: string,
      counter: number,
    ): Promise<WriteResult> {
      calls.push('vault_resolve');
      // 화면의 Svelte 프록시 배열이 섞이지 않게 복사합니다.
      const path = [...sent];
      const failed = writable();
      if (failed !== undefined) return reject(failed);
      const entry = find(id);
      if (entry === undefined) return reject('entry_missing');
      const key = path.join('/');
      const index = entry.detail.fields.findIndex((f) => f.path.join('/') === key);
      const field = entry.detail.fields[index];
      if (field === undefined) return reject('entry_missing');
      if (field.class === 'secret' && field.conflict !== null) {
        const chosen = field.conflict.find((v) => v.install === install && v.counter === counter);
        if (chosen === undefined) return reject('entry_missing');
        entry.detail.fields[index] = { class: 'secret', path, conflict: null };
        // 가짜 볼트는 충돌 값의 전체를 두지 않으므로 끝 네 글자로 값을 만듭니다.
        entry.secrets.set(key, `test-api-key-${chosen.tail}`);
      } else if (field.class === 'text' && field.conflict !== null) {
        const chosen = field.conflict.find((v) => v.install === install && v.counter === counter);
        if (chosen === undefined) return reject('entry_missing');
        entry.detail.fields[index] = {
          class: 'text',
          path,
          values: [chosen.value],
          conflict: null,
        };
      } else {
        return reject('invalid_argument');
      }
      refresh(entry);
      return Promise.resolve({ merged: false });
    },
    vaultPickFile(): Promise<PickedFile | null> {
      calls.push('vault_pick_file');
      if (!open) return reject('vault_locked');
      const pick =
        options.pick === undefined
          ? { name: 'gcp-service-account.json', size: '2355' }
          : options.pick;
      if (typeof pick === 'string') return reject(pick);
      staged = pick ?? undefined;
      return Promise.resolve(pick === null ? null : { ...pick });
    },
    vaultUnpickFile(): Promise<void> {
      calls.push('vault_unpick_file');
      if (!open) return reject('vault_locked');
      staged = undefined;
      return Promise.resolve();
    },
    vaultExportFile(id: string): Promise<ExportResult> {
      calls.push('vault_export_file');
      if (!open) return reject('vault_locked');
      const entry = find(id);
      if (entry === undefined) return reject('entry_missing');
      if (entry.detail.kind !== 'file') return reject('invalid_argument');
      const name = entry.item.fileName ?? '';
      const folder = options.exportFolder ?? 'plain';
      if (folder === 'cancel') return Promise.resolve({ result: 'cancelled' });
      if (folder === 'plain') {
        exported.push(name);
        return Promise.resolve({ result: 'saved' });
      }
      pendingExport = name;
      return Promise.resolve({
        result: 'confirm',
        folder,
        fileName: name,
        location: [...FAKE_EXPORT_LOCATION[options.locale ?? 'ko']],
      });
    },
    vaultExportConfirm(save: boolean): Promise<ExportResult> {
      calls.push('vault_export_confirm');
      if (!open) return reject('vault_locked');
      if (pendingExport === undefined) return reject('invalid_argument');
      if (save) exported.push(pendingExport);
      pendingExport = undefined;
      return Promise.resolve({ result: save ? 'saved' : 'cancelled' });
    },
    importOpenFile(): Promise<ImportFile | null> {
      calls.push('import_open_file');
      if (!open) return reject('vault_locked');
      const file =
        options.importFile === undefined
          ? { text: fakeImportText(options.locale ?? 'ko') }
          : options.importFile;
      if (file === null) return Promise.resolve(null);
      if (typeof file === 'string') return reject(file);
      const parsed = fakeImport(file.text);
      if (typeof parsed === 'string') return reject(parsed);
      // 실제 Rust처럼 글은 들고 있고 화면에는 이름과 줄만 줍니다.
      openedImport = file.text;
      return Promise.resolve({ name: 'notes.txt', rows: parsed.rows });
    },
    importCloseFile(): Promise<void> {
      calls.push('import_close_file');
      if (!open) return reject('vault_locked');
      openedImport = undefined;
      return Promise.resolve();
    },
    importPreview(text: string): Promise<{ rows: ImportRow[] }> {
      calls.push('import_preview');
      if (!open) return reject('vault_locked');
      if (options.importPreview !== undefined) return reject(options.importPreview);
      const parsed = fakeImport(text);
      return typeof parsed === 'string' ? reject(parsed) : Promise.resolve(parsed);
    },
    importSave(sentText: string | null, sent: ImportPick[], total: number): Promise<ImportSaved> {
      calls.push('import_save');
      const failed = writable();
      if (failed !== undefined) return reject(failed);
      const text = sentText ?? openedImport;
      if (text === undefined) return reject('invalid_argument');
      const parsed = fakeImport(text);
      if (typeof parsed === 'string') return reject(parsed);
      // 화면의 Svelte 프록시가 섞이지 않게 복사합니다.
      const picks = sent.map((pick) => ({ ...pick }));
      const indexes = new Set(picks.map((pick) => pick.index));
      const rows = parsed.rows;
      if (
        rows.length !== total ||
        picks.length === 0 ||
        indexes.size !== picks.length ||
        picks.some((pick) => rows[pick.index] === undefined)
      ) {
        return reject('invalid_argument');
      }
      for (const pick of picks) {
        const row = rows[pick.index];
        if (row === undefined) continue;
        const entry = newEntry(hexId(nextId++), row.kind);
        entries.unshift(entry);
        applyEdit(
          entry,
          {
            id: null,
            kind: row.kind,
            title: pick.title,
            tags: null,
            username: row.kind === 'login' ? row.username : null,
            url: row.kind === 'login' ? row.url : null,
            password: row.kind === 'login' ? 'test-secret-0001' : null,
            notes: row.kind === 'note' ? pick.title : null,
            vars:
              row.kind === 'env'
                ? row.names.map((name) => ({ name, from: null, value: 'test-secret-0001' }))
                : null,
            envPaste: null,
            file: false,
          },
          undefined,
        );
      }
      openedImport = undefined;
      return Promise.resolve({ count: picks.length, merged: false });
    },
    settingsGet(): Promise<SettingsView> {
      calls.push('settings_get');
      if (!open) return reject('vault_locked');
      return Promise.resolve({ ...settings });
    },
    settingsSet<K extends SettingKey | ExtensionKey>(
      key: K,
      value: K extends ExtensionKey ? boolean : number,
      password: string | null,
    ): Promise<SettingsView> {
      calls.push('settings_set');
      if (!open) return reject('vault_locked');
      if (typeof value === 'boolean') {
        const connection = key === 'extension_connection';
        const current = connection ? settings.extensionConnection : settings.extensionCopyConfirm;
        if (value === current) return Promise.resolve({ ...settings });
        if (connection ? value : !value) {
          if (password === null) return reject('invalid_argument');
          if (password !== FAKE_PASSWORD) return reject('unlock_failed');
        }
        const failed = settingsWritable();
        if (failed !== undefined) return reject(failed);
        settings = connection
          ? { ...settings, extensionConnection: value }
          : { ...settings, extensionCopyConfirm: value };
        return Promise.resolve({ ...settings });
      }
      const seconds = value as number;
      const auto = key === 'auto_lock';
      const choices: readonly number[] = auto ? AUTO_LOCK_CHOICES : CLIPBOARD_CHOICES;
      if (!choices.includes(seconds)) return reject('invalid_argument');
      const current = auto ? settings.autoLockSecs : settings.clipboardClearSecs;
      if (seconds > current) {
        if (password === null) return reject('invalid_argument');
        if (password !== FAKE_PASSWORD) return reject('unlock_failed');
      }
      const failed = settingsWritable();
      if (failed !== undefined) return reject(failed);
      settings = auto
        ? { ...settings, autoLockSecs: seconds }
        : { ...settings, clipboardClearSecs: seconds };
      return Promise.resolve({ ...settings });
    },
    passwordChange(current: string, password: string, confirm: string): Promise<void> {
      calls.push('password_change');
      if (!open) return reject('vault_locked');
      const rule = newPasswordError(password, confirm);
      if (rule !== undefined) return reject(rule);
      if (current !== FAKE_PASSWORD) return reject('unlock_failed');
      const failed = settingsWritable();
      return failed === undefined ? Promise.resolve() : reject(failed);
    },
    rotateBegin(current: string, password: string | null, confirm: string | null): Promise<void> {
      calls.push('rotate_begin');
      if (!open) return reject('vault_locked');
      if (settings.rotateBlocked !== null) return reject('rotate_blocked');
      if ((password === null) !== (confirm === null)) return reject('invalid_argument');
      if (password !== null && confirm !== null) {
        const rule = newPasswordError(password, confirm);
        if (rule !== undefined) return reject(rule);
      }
      if (current !== FAKE_PASSWORD) return reject('unlock_failed');
      rotating = true;
      rotateShown = false;
      rotateConfirmed.clear();
      return Promise.resolve();
    },
    rotateRecoveryWords(): Promise<RecoveryWordsResult> {
      calls.push('rotate_recovery_words');
      if (!open) return reject('vault_locked');
      if (!rotating || rotateShown) return reject('rotate_state');
      rotateShown = true;
      return Promise.resolve({ words: [...FAKE_WORDS], verify: [...FAKE_VERIFY] });
    },
    rotateCheckWord(position: number, word: string): Promise<WordCheck> {
      calls.push('rotate_check_word');
      if (!open) return reject('vault_locked');
      if (!rotating || !rotateShown) return reject('rotate_state');
      if (!FAKE_VERIFY.includes(position)) return reject('invalid_argument');
      return Promise.resolve(fakeCheck(position, word, rotateConfirmed));
    },
    rotateFinish(): Promise<RotateResult> {
      calls.push('rotate_finish');
      if (!open) return reject('vault_locked');
      if (!rotating || !FAKE_VERIFY.every((n) => rotateConfirmed.has(n))) {
        return reject('rotate_state');
      }
      const failed = settingsWritable();
      if (failed !== undefined) return reject(failed);
      rotating = false;
      return Promise.resolve(options.rotateResult ?? { blobsLeft: false, blobsUnreadable: 0 });
    },
    rotateCancel(): Promise<void> {
      calls.push('rotate_cancel');
      rotating = false;
      return Promise.resolve();
    },
    backupExport(): Promise<BackupExportResult> {
      calls.push('backup_export');
      if (!open) return reject('vault_locked');
      const scenario = options.backupExport ?? 'saved';
      if (scenario === 'hold') return new Promise(() => undefined);
      if (scenario === 'cancel') return Promise.resolve({ result: 'cancelled' });
      if (isSyncFolder(scenario)) {
        pendingBackup = true;
        return Promise.resolve({
          result: 'confirm',
          folder: scenario,
          fileName: 'passvault-2026-12-09.passvault-backup',
          location: [...FAKE_EXPORT_LOCATION[locale]],
        });
      }
      if (scenario !== 'saved' && scenario !== 'partial') return reject(scenario);
      return Promise.resolve(savedBackup(scenario === 'partial'));
    },
    backupExportConfirm(save: boolean): Promise<BackupExportResult> {
      calls.push('backup_export_confirm');
      if (!open) return reject('vault_locked');
      if (!pendingBackup) return reject('invalid_argument');
      pendingBackup = false;
      return Promise.resolve(save ? savedBackup(false) : { result: 'cancelled' });
    },
    backupReveal(): Promise<null> {
      calls.push('backup_reveal');
      if (!backupSaved) return reject('invalid_argument');
      return Promise.resolve(null);
    },
    backupProgress(): Promise<BackupProgress> {
      calls.push('backup_progress');
      // 실제 앱은 일하는 동안 null이 아니고, 첨부가 없으면 total이 0입니다.
      // null을 넘기면 아직 일하지 않음(저장 대화상자가 열린 동안)입니다.
      const progress =
        options.backupProgress === undefined ? { done: 0, total: 0 } : options.backupProgress;
      return Promise.resolve(progress);
    },
    restoreOpen(): Promise<RestoreStep> {
      calls.push('restore_open');
      // 남겨 둔 복원(kept)은 Rust처럼 새 복원이 버립니다.
      if (restorePhase !== 'idle' && restorePhase !== 'kept') return reject('restore_state');
      if (restoreFails('open')) return reject(restoreOptions.error ?? 'backup_invalid');
      if (restoreOptions.cancel === true) return Promise.resolve({ step: 'cancelled' });
      resetRestore(!open, false);
      if (restoreWhole && options.appStatus === 'remnants') {
        restorePhase = 'remnants';
        return Promise.resolve({ step: 'remnants' });
      }
      return Promise.resolve(afterOpened());
    },
    restoreRemnants(): Promise<RestoreStep> {
      calls.push('restore_remnants');
      const wrong = inPhase('remnants');
      if (wrong !== undefined) return reject(wrong);
      return Promise.resolve(afterOpened());
    },
    restoreConfirmKdf(): Promise<RestoreStep> {
      calls.push('restore_confirm_kdf');
      const wrong = inPhase('heavy');
      if (wrong !== undefined) return reject(wrong);
      heavyDone = true;
      return Promise.resolve(afterOpened());
    },
    restorePassword(password: string): Promise<RestoreStep> {
      calls.push('restore_password');
      const wrong = inPhase('password');
      if (wrong !== undefined) return reject(wrong);
      if (restoreFails('password')) return reject(restoreOptions.error ?? 'backup_invalid');
      if (password !== FAKE_PASSWORD) return reject('unlock_failed');
      restorePhase = 'verify';
      return Promise.resolve({ step: 'verify' });
    },
    restoreRecovery(words: string): Promise<RestoreStep> {
      calls.push('restore_recovery');
      const wrong = inPhase('password');
      if (wrong !== undefined) return reject(wrong);
      const typed = words.trim().split(/\s+/);
      if (typed.length !== 24 || !typed.every((word) => BIP39_ENGLISH.includes(word))) {
        return reject('recovery_invalid');
      }
      if (typed.join(' ') !== FAKE_WORDS.join(' ')) return reject('unlock_failed');
      restoreRecovered = true;
      if (restoreWhole) {
        restorePhase = 'new_password';
        return Promise.resolve({ step: 'new_password' });
      }
      restorePhase = 'verify';
      return Promise.resolve({ step: 'verify' });
    },
    restoreNewPassword(password: string, confirm: string): Promise<RestoreStep> {
      calls.push('restore_new_password');
      const wrong = inPhase('new_password');
      if (wrong !== undefined || !restoreRecovered) return reject('restore_state');
      const rule = newPasswordError(password, confirm);
      if (rule !== undefined) return reject(rule);
      restorePhase = 'verify';
      return Promise.resolve({ step: 'verify' });
    },
    restoreVerify(): Promise<RestoreStep> {
      calls.push('restore_verify');
      const wrong = inPhase('verify');
      if (wrong !== undefined) return reject(wrong);
      if (restoreOptions.hold === 'verify') return new Promise(() => undefined);
      if (restoreFails('verify')) return reject(restoreOptions.error ?? 'backup_invalid');
      if (restoreOptions.blobs === true) {
        restorePhase = 'blobs';
        return Promise.resolve({
          step: 'blobs',
          whole: restoreWhole,
          failed: fakeBlobs(locale),
          unreferenced: 1,
        });
      }
      return restoreConfirm();
    },
    restoreContinue(): Promise<RestoreStep> {
      calls.push('restore_continue');
      const wrong = inPhase('blobs');
      if (wrong !== undefined) return reject(wrong);
      return restoreConfirm();
    },
    restoreMode(pick: boolean): Promise<RestoreStep> {
      calls.push('restore_mode');
      const wrong = inPhase('mode');
      if (wrong !== undefined) return reject(wrong);
      if (pick) pickReason = 'chosen';
      restorePhase = 'verify';
      return Promise.resolve({ step: 'verify' });
    },
    restorePick(): Promise<RestoreStep> {
      calls.push('restore_pick');
      const wrong = inPhase('kept');
      if (wrong !== undefined) return reject(wrong);
      pickReason = 'chosen';
      return Promise.resolve(pickStep());
    },
    restoreImport(ids: string[]): Promise<RestoreDone> {
      calls.push('restore_import');
      const wrong = inPhase('pick');
      if (wrong !== undefined) return reject(wrong);
      if (ids.length === 0) return reject('invalid_argument');
      if (restoreOptions.hold === 'finish') return new Promise(() => undefined);
      if (restoreFails('finish')) return reject(restoreOptions.error ?? 'save_failed');
      restorePhase = 'idle';
      const failed = restoreOptions.blobs === true ? fakeBlobs(locale).slice(1) : [];
      return Promise.resolve({ kind: 'imported', count: ids.length, failed });
    },
    restoreOpenCopy(): Promise<RestoreStep> {
      calls.push('restore_open_copy');
      if (!open) return reject('vault_locked');
      // Rust처럼 앱 밖 변경으로 남긴 파일(OpenVault::set_aside_copy)이 있어야 엽니다.
      const kept = options.fileChange;
      if (
        kept !== 'other_vault' &&
        kept !== 'stale' &&
        kept !== 'old_key' &&
        kept !== 'unreadable'
      ) {
        return reject('invalid_argument');
      }
      if (restoreFails('open')) return reject(restoreOptions.error ?? 'backup_invalid');
      resetRestore(false, true);
      pickReason =
        restoreOptions.reason ??
        (kept === 'other_vault'
          ? 'other_vault'
          : kept === 'old_key'
            ? 'old_key'
            : 'before_baseline');
      if (restoreOptions.password === true) return Promise.resolve(afterOpened());
      restorePhase = 'verify';
      return Promise.resolve({ step: 'verify' });
    },
    restoreFinish(): Promise<RestoreDone> {
      calls.push('restore_finish');
      const wrong = inPhase('confirm');
      if (wrong !== undefined) return reject(wrong);
      if (restoreOptions.hold === 'finish') return new Promise(() => undefined);
      if (restoreFails('finish')) return reject(restoreOptions.error ?? 'save_failed');
      restorePhase = 'idle';
      const failed = restoreOptions.blobs === true ? fakeBlobs(locale).slice(1) : [];
      if (restoreWhole) {
        open = true;
        return Promise.resolve({ kind: 'restored', count: 24, failed });
      }
      return Promise.resolve({ kind: 'merged', count: 5, failed });
    },
    restoreCancel(): Promise<null> {
      calls.push('restore_cancel');
      restorePhase = 'idle';
      return Promise.resolve(null);
    },
    extConfirmGet(): Promise<ConfirmView | null> {
      calls.push('ext_confirm_get');
      if (!open) return reject('vault_locked');
      return Promise.resolve(extPending ?? null);
    },
    extConfirmAnswer(request: number, copy: boolean): Promise<Copied | null> {
      calls.push('ext_confirm_answer');
      if (!open) return reject('vault_locked');
      if (extPending?.request !== request) return reject('invalid_argument');
      extPending = undefined;
      return copy ? place('test-secret-0001') : Promise.resolve(null);
    },
    extReregister(): Promise<Reregistered> {
      calls.push('ext_reregister');
      if (!open) return reject('vault_locked');
      const result = options.reregister ?? 'ok';
      if (result === 'ok') settings = { ...settings, extensionRegistration: 'ok' };
      return Promise.resolve(result);
    },
    extOpenNotificationSettings(): Promise<void> {
      calls.push('ext_open_notification_settings');
      return open ? Promise.resolve() : reject('vault_locked');
    },
    extRevealSystemManifest(): Promise<void> {
      calls.push('ext_reveal_system_manifest');
      return open ? Promise.resolve() : reject('vault_locked');
    },
    onExtConfirm: (handler) => listen(confirmListeners, handler),
    onExtCopied: (handler) => listen(copiedListeners, handler),
    emitExtConfirm(view: ConfirmView) {
      extPending = view;
      for (const handler of confirmListeners) handler(view);
    },
    expireExtConfirm() {
      extPending = undefined;
    },
    emitExtCopied(copied: Omit<ExtensionCopied, 'seconds'>) {
      void place('test-secret-0001');
      for (const handler of copiedListeners) handler({ ...copied, seconds: FAKE_CLEAR_SECS });
    },
    clipboardStatus(): Promise<ClipboardStatus> {
      calls.push('clipboard_status');
      if (copiedAt === undefined) return Promise.resolve({ seconds: null });
      const left = FAKE_CLEAR_SECS * 1000 - (Date.now() - copiedAt);
      if (left <= 0) {
        clearOurs();
        return Promise.resolve({ seconds: null });
      }
      return Promise.resolve({ seconds: Math.ceil(left / 1000) });
    },
  };
}
