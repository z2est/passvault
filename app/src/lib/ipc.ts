// 화면에서 Rust 명령을 부르는 유일한 곳입니다. `invoke`는 이 파일에서만 부릅니다.
// 화면은 Backend 인터페이스만 보고, 앱 루트(main.ts)가 tauriBackend를 넘깁니다. 테스트의
// 가짜 백엔드는 같은 Backend를 구현해 바꿔 끼웁니다.
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';

/** 명령 이름입니다. isolation 훅(app/src-tauri/isolation/index.js)도 같은 목록입니다. */
export const COMMANDS = [
  'app_status',
  'setup_password_strength',
  'setup_begin',
  'setup_recovery_words',
  'setup_check_word',
  'setup_finish',
  'setup_cancel',
  'unlock_password',
  'unlock_confirm_kdf',
  'unlock_cancel',
  'recover_check',
  'recover_reset',
  'lock',
  'note_activity',
  'vault_list',
  'vault_search',
  'vault_entry',
  'vault_reveal',
  'vault_file_change',
  'vault_copy',
  'vault_copy_env',
  'clipboard_status',
  'vault_save_entry',
  'vault_delete_entry',
  'vault_resolve',
  'vault_pick_file',
  'vault_unpick_file',
  'vault_export_file',
  'vault_export_confirm',
  'import_open_file',
  'import_preview',
  'import_save',
  'import_close_file',
  'settings_get',
  'settings_set',
  'password_change',
  'rotate_begin',
  'rotate_recovery_words',
  'rotate_check_word',
  'rotate_finish',
  'rotate_cancel',
  'backup_export',
  'backup_export_confirm',
  'backup_reveal',
  'backup_progress',
  'restore_open',
  'restore_remnants',
  'restore_confirm_kdf',
  'restore_password',
  'restore_recovery',
  'restore_new_password',
  'restore_verify',
  'restore_continue',
  'restore_mode',
  'restore_pick',
  'restore_import',
  'restore_open_copy',
  'restore_finish',
  'restore_cancel',
  'ext_confirm_get',
  'ext_confirm_answer',
  'ext_reregister',
  'ext_open_notification_settings',
  'ext_reveal_system_manifest',
] as const;
export type CommandName = (typeof COMMANDS)[number];

/**
 * `app_status`의 볼트 상태입니다. remnants는 볼트 파일은 없지만 옛 볼트의 스냅샷·첨부가 남은 폴더이고,
 * 시작 화면에서 새 볼트를 만들지 않습니다. unlocked는 볼트가 열려 있습니다(잠그면 창을 새로
 * 만들므로 보통은 받지 않습니다).
 */
export type VaultPresence = 'none' | 'locked' | 'unlocked' | 'remnants';

export interface AppStatus {
  vault: VaultPresence;
}

/** `setup_password_strength`의 결과입니다. level 0은 빈 입력, 1~4는 막대에 채울 칸 수입니다. */
export interface PasswordStrength {
  level: 0 | 1 | 2 | 3 | 4;
  /** 10자 이상이고 zxcvbn 점수가 3 이상이면 true입니다. 이때만 "다음"을 누를 수 있습니다. */
  acceptable: boolean;
}

/** `setup_recovery_words`의 결과입니다. 한 번만 받습니다. 화면 컴포넌트 밖에 두지 않습니다. */
export interface RecoveryWordsResult {
  words: string[];
  /** 3단어 확인에서 물을 번호(1~24, 오름차순)입니다. */
  verify: number[];
}

/** `setup_check_word`의 결과입니다. */
export type WordCheck = 'correct' | 'wrong' | 'not_in_list';

/** 잠금 해제·복구 명령의 결과입니다. */
export type UnlockResult =
  /**
   * 볼트가 열렸습니다. settingsRejected는 보안 설정을 확인하지 못해 기본값을 쓴다는 뜻이고, fromBackup은 볼트 파일이
   * 없어 vault.bak으로 열었다는 뜻입니다. setAside는 볼트 파일이 손상되어 따로 치우고 vault.bak으로 열었다는 뜻입니다.
   */
  | { result: 'unlocked'; settingsRejected: boolean; fromBackup: boolean; setAside: boolean }
  /**
   * 파일의 KDF가 이 기기의 기준보다 무겁습니다. 이 비용으로 열지 묻습니다. 비밀번호는 Rust가 들고 있습니다.
   * baseline은 비교한 기준 비용이고 estimatedSecs는 예상 시간(초)입니다. baselineIsDefault가 false이면 이 기기에서
   * 마지막으로 연 비용이고, true이면 그 값이 없어 기본값과 비교한 것입니다(문구가 다릅니다).
   */
  | {
      result: 'confirm_kdf';
      cost: KdfCostView;
      estimatedSecs: number;
      baseline: KdfCostView;
      baselineIsDefault: boolean;
    }
  /** 복구 키가 맞습니다. 새 비밀번호를 받습니다. */
  | { result: 'recovery_verified' }
  /** 볼트가 요구하는 버전보다 앱이 낮아 열지 않았습니다. */
  | { result: 'app_too_old'; required: string; current: string };

/**
 * 비밀번호·복구 키 인자의 길이 상한(UTF-16 단위)입니다. isolation 훅이 이보다 긴 인자를 거부하면 invoke가 끝나지
 * 않으므로, 화면은 보내기 전에 길이를 보고 그 자리에서 오류를 보입니다. Rust 상한(1024바이트)보다
 * 짧지 않아 Rust가 받을 입력을 막지 않습니다.
 */
export const MAX_SECRET_INPUT = 1024;

/** 화면에 보이는 KDF 비용입니다(메모리는 MiB로 올림). */
export interface KdfCostView {
  memoryMib: number;
  iterations: number;
  parallelism: number;
}

/** 항목 종류입니다. 남은 존재 값의 종류가 서로 다르면 null입니다(정상 사용에서는 생기지 않음). */
export type EntryKind = 'login' | 'env' | 'file' | 'note';

/** 목록의 한 줄입니다. 공개 정보만 담습니다. */
export interface ListItem {
  id: string;
  kind: EntryKind | null;
  /** 삭제와 동시에 다른 칸을 고쳐 살아난 항목은 제목이 없을 수 있습니다. */
  title: string | null;
  username: string | null;
  url: string | null;
  fileName: string | null;
  /** 바이트 10진수 문자열입니다. 형식은 검사하지 않습니다. */
  fileSize: string | null;
  envCount: number;
  tags: string[];
  /** 마지막으로 고친 시각(유닉스 초, 표시용)입니다. */
  updatedAt: number | null;
  conflict: boolean;
}

export interface VaultList {
  /** 최근 수정순입니다. */
  items: ListItem[];
  /** 자동 잠금 시간(초)입니다. */
  autoLockSecs: number;
}

/** 충돌한 비밀 칸의 값 하나입니다. tail은 값의 끝 네 글자이고, 값이 짧으면 비어 있습니다. */
export interface ConflictValue {
  install: string;
  counter: number;
  tail: string;
  updatedAt: number | null;
}

/** 충돌한 공개 칸의 값 하나입니다. 공개 값이라 값을 담습니다. 고르기 전에는 복사하지 않습니다. */
export interface TextConflictValue {
  install: string;
  counter: number;
  value: string;
  updatedAt: number | null;
}

/** 상세의 칸 하나입니다. 비밀 칸은 값을 담지 않습니다. */
export type FieldView =
  | { class: 'text'; path: string[]; values: string[]; conflict: TextConflictValue[] | null }
  | { class: 'secret'; path: string[]; conflict: ConflictValue[] | null }
  /** unreadable: 키 교체 뒤 새 키로 옮기지 못해 열 수 없는 첨부입니다. */
  | { class: 'file'; path: string[]; unreadable: boolean };

/** 항목 하나의 상세입니다. */
export interface EntryDetail {
  id: string;
  kind: EntryKind | null;
  title: string | null;
  /** 제목이 없을 때 대신 적는 파일 이름입니다(목록과 같음). */
  fileName: string | null;
  updatedAt: number | null;
  tags: string[];
  conflict: boolean;
  /** 현재 값이 있는 칸(경로 순)입니다. 제목도 들어 있습니다. */
  fields: FieldView[];
}

/** 복사 명령의 결과입니다. 값은 돌려주지 않고 클립보드를 비울 때까지 남은 초만 돌려줍니다. */
export interface Copied {
  seconds: number;
}

/**
 * 앱 밖에서 바뀐 볼트 파일을 다룬 결과입니다. merged는 합침,
 * merged_password는 합쳤고 그 파일의 비밀번호가 이김, recreated는 지워져 다시 만듦이고 나머지는 합치지 않고 다른 이름으로
 * 남긴 까닭입니다.
 */
export const FILE_CHANGE_OUTCOMES = [
  'merged',
  'merged_password',
  'other_vault',
  'stale',
  'old_key',
  'unreadable',
  'newer_key',
  'app_too_old',
  'recreated',
] as const;
export type FileChangeOutcome = (typeof FILE_CHANGE_OUTCOMES)[number];

/** `vault_file_change`의 결과입니다. seq는 알릴 때마다 오릅니다. 아직 없으면 null입니다. */
export interface FileChange {
  seq: number;
  outcome: FileChangeOutcome;
}

/** `clipboard_status`의 결과입니다. 우리가 넣은 값이 없거나 다른 내용으로 바뀌었으면 null입니다. */
export interface ClipboardStatus {
  seconds: number | null;
}

/** 환경변수 한 줄의 편집입니다. from은 처음 보인 이름(새 줄은 null), value는 새 값(null이면 from의 값 그대로)입니다. */
export interface EnvVarEdit {
  name: string;
  from: string | null;
  value: string | null;
}

/**
 * 항목 하나의 추가·편집입니다. 모든 키를 늘 보냅니다(isolation 훅). 칸마다 null은
 * "바꾸지 않음"이고, 빈 문자열은 칸 지우기입니다. 비밀 칸(password, notes, vars의 value, envPaste)은 사용자가 새로 친
 * 칸만 보냅니다. 편집 화면은 기존 비밀값을 미리 받지 않습니다.
 */
export interface EntryEdit {
  id: string | null;
  kind: EntryKind;
  title: string | null;
  tags: string[] | null;
  username: string | null;
  url: string | null;
  password: string | null;
  notes: string | null;
  /** 저장 뒤의 환경변수 전체입니다. */
  vars: EnvVarEdit[] | null;
  /** 붙여 넣은 .env입니다. 같은 이름은 새 값으로 바꿉니다. */
  envPaste: string | null;
  /** vault_pick_file로 고른 첨부를 이 항목의 파일로 씁니다. */
  file: boolean;
}

/** 쓰기 결과입니다. merged는 디스크 파일이 앱 밖에서 바뀌어 그 내용과 병합한 뒤 저장했다는 뜻입니다. */
export interface WriteResult {
  merged: boolean;
}

/** `vault_save_entry`의 결과입니다. 저장한 항목의 ID(새 항목이면 새 ID)입니다. */
export interface SaveResult extends WriteResult {
  id: string;
}

/** 고른 첨부입니다. 경로는 오지 않습니다. size는 바이트 10진수 문자열입니다. */
export interface PickedFile {
  name: string;
  size: string;
}

/** 저장 경고의 폴더 종류입니다. */
export type SyncFolder = 'icloud' | 'onedrive' | 'dropbox' | 'google_drive' | 'cloud' | 'downloads';

/** 첨부 내보내기의 결과입니다. confirm이면 쓰지 않았고 vault_export_confirm으로 답합니다. */
export type ExportResult =
  | { result: 'saved' }
  | { result: 'cancelled' }
  | { result: 'confirm'; folder: SyncFolder; fileName: string; location: string[] };

/** 백업에 들어 있는 첨부 하나입니다. 첨부 파일 이름과 그 첨부가 든 항목의 제목입니다. */
export interface BackupAttachment {
  fileName: string;
  title: string;
}

/** `backup_export`·`backup_export_confirm`의 결과입니다. */
export type BackupExportResult =
  /** 백업을 저장했습니다. size는 바이트 10진수 문자열이고, location은 저장한 폴더의 표시 이름입니다. skipped는 열 수 없어 넣지 못한 첨부입니다. */
  | {
      result: 'saved';
      fileName: string;
      entries: number;
      size: string;
      location: string;
      skipped: BackupAttachment[];
    }
  /** 저장 대화상자를 닫았습니다. */
  | { result: 'cancelled' }
  /** 동기화 폴더·다운로드 폴더입니다. 쓰지 않았고 backup_export_confirm으로 답합니다. */
  | { result: 'confirm'; folder: SyncFolder; fileName: string; location: string[] };

/**
 * `backup_progress`의 결과입니다. 일하지 않으면 null입니다. total이 0이면 첨부가 없어 줄을 두지 않습니다. 내보내기는
 * 저장 대화상자를 닫고 일을 시작한 뒤에야 null이 아닙니다.
 */
export type BackupProgress = { done: number; total: number } | null;

/** 골라서 가져오기 줄의 상태입니다. new만 처음에 고른 채입니다. */
export type PickStatus = 'new' | 'differs' | 'vault_newer' | 'deleted' | 'same';

/** 골라서 가져오기로 온 까닭입니다. chosen은 사용자가 고른 것이라 Notice가 없습니다. */
export type PickReason = 'chosen' | 'other_vault' | 'old_key' | 'before_baseline';

/** 고르기 목록의 한 줄입니다. 공개 칸(종류, 제목, 파일 이름)과 상태만 옵니다. id는 restore_import에 돌려보냅니다. */
export interface PickRow {
  id: string;
  kind: 'login' | 'env' | 'file' | 'note' | null;
  title: string | null;
  fileName: string | null;
  status: PickStatus;
  picked: boolean;
}

/** 골라서 가져오기에서 한 번에 고르는 항목 수 상한(Rust pick::MAX_PICKS)입니다. isolation 훅도 같은 값을 봅니다. */
export const MAX_PICKS = 20_000;

/**
 * 복원·가져오기의 다음 단계입니다. Rust가 순서를 정하고 화면은 받은
 * 단계를 그립니다. 남긴 사본(restore_open_copy)은 fileName이 빈 문자열이고 createdAt이 0입니다.
 */
export type RestoreStep =
  /** 파일 열기 대화상자를 닫았습니다. 보일 것이 없습니다. */
  | { step: 'cancelled' }
  /** 볼트 폴더에 이전 볼트의 스냅샷이 남아 있습니다(통째 복원). */
  | { step: 'remnants' }
  /** 백업의 Argon2 설정이 기본보다 무겁습니다. */
  | { step: 'heavy'; fileName: string; memoryMib: number; baselineMib: number }
  /** 백업의 마스터 비밀번호를 받습니다. createdAt은 만든 날(유닉스 초)입니다. */
  | { step: 'password'; fileName: string; createdAt: number }
  /** 복구 키로 연 통째 복원이라 새 마스터 비밀번호를 받습니다. */
  | { step: 'new_password' }
  /** 백업을 열었습니다. restore_verify를 부르는 동안 확인 중 대화상자를 보입니다. */
  | { step: 'verify' }
  /** 열 수 없는 첨부가 있습니다. unreferenced는 어느 항목도 쓰지 않아 넣지 않는 첨부 수입니다. */
  | { step: 'blobs'; whole: boolean; failed: BackupAttachment[]; unreferenced: number }
  /** 통째 복원의 마지막 확인입니다. */
  | { step: 'whole'; fileName: string; createdAt: number; entries: number; attachments: number }
  /** 합치기의 변경 요약입니다. */
  | { step: 'merge'; added: number; modified: number; deleted: number; titles: string[] }
  /** 같은 볼트·같은 키 세대 백업: 합치기와 골라서 가져오기 중 고릅니다(restore_mode). */
  | { step: 'mode'; fileName: string; createdAt: number }
  /** 가져올 항목을 고릅니다(restore_import). copy면 남긴 사본이라 파일 이름과 만든 날이 없습니다. */
  | {
      step: 'pick';
      fileName: string;
      createdAt: number;
      copy: boolean;
      reason: PickReason;
      entries: number;
      rows: PickRow[];
    };

/** `restore_finish`의 결과입니다. 열 수 없어 가져오지 못한 첨부가 failed입니다. */
export interface RestoreDone {
  /** imported의 count는 고른 항목 수입니다. */
  kind: 'restored' | 'merged' | 'imported';
  count: number;
  failed: BackupAttachment[];
}

/**
 * 편집 칸의 길이 상한(UTF-16 단위)입니다. isolation 훅이 넘는 인자를 거부하면 invoke가 끝나지 않으므로 화면이 보내기
 * 전에 봅니다. 공개 칸은 core 상한 64KiB, 비밀 칸은 봉인 상한(1MiB)보다 작게, 붙여넣기는 가져오기 상한 512KiB입니다.
 */
export const MAX_PUBLIC_INPUT = 16_384;
export const MAX_SECRET_FIELD = 262_144;
export const MAX_ENV_PASTE = 262_144;
export const MAX_ENV_VARS = 999;
export const MAX_TAGS = 64;

/**
 * 메모장 가져오기의 상한입니다(isolation 훅과 같음). 글은 UTF-16 단위로 512KiB 바이트 상한의
 * 필요조건이고, 줄(후보) 수는 core 후보 상한입니다(훅은 제목도 65,536 단위로 막음). 정확한 검사는 core가 합니다.
 */
export const MAX_IMPORT_TEXT = 524_288;
export const MAX_IMPORT_ROWS = 20_000;

/** `import_preview`의 줄 하나입니다. 값은 담지 않습니다. 비밀값처럼 다루고 화면을 나가면 버립니다. */
export type ImportRow =
  | {
      kind: 'login';
      title: string | null;
      url: string | null;
      username: string | null;
      /** 비밀번호가 있는지입니다(값은 보내지 않음). 흔적 정리의 "비밀번호" 줄에 셉니다. */
      password: boolean;
    }
  /** comments는 가져오지 않는 주석 줄 수입니다(환경변수 항목에는 메모 칸이 없음). */
  | { kind: 'env'; title: string | null; names: string[]; comments: number }
  /** title은 메모로 가져올 때의 제목(첫 줄)이고, 첫 줄이 비밀값처럼 보이면 null입니다(화면이 번호 제목을 씀). */
  | { kind: 'note'; title: string | null };

/**
 * `import_open_file`의 결과입니다. 파일 이름과 미리보기 줄만 받고 글은 받지 않습니다(Rust가 들고 있다가 import_save의
 * text가 null이면 씀).
 */
export interface ImportFile {
  name: string;
  rows: ImportRow[];
}

/** `import_save`에 보내는 고른 줄입니다. index는 미리보기 줄 번호, title은 화면에 보인 제목입니다. */
export interface ImportPick {
  index: number;
  title: string;
}

/** `import_save`의 결과입니다. */
export interface ImportSaved extends WriteResult {
  /** 만든 항목 수입니다. */
  count: number;
}

/** 검색어의 최대 길이(코드 포인트)입니다. 더 길면 앞의 이만큼만 보냅니다(Rust vault_view::MAX_QUERY_CHARS). */
export const MAX_QUERY = 256;

/** 설정 화면의 값입니다. */
export interface SettingsView {
  /** 지금 쓰는 자동 잠금 시간(초). 고르는 목록 밖의 값일 수 있습니다. */
  autoLockSecs: number;
  /** 지금 쓰는 클립보드 비우기 시간(초). */
  clipboardClearSecs: number;
  /**
   * 옛 키가 4개 남아 키 교체(복구 키 재발급, "유출이 의심됩니다")를 할 수 없으면 그 까닭입니다. sync는 여러 기기 볼트
   * (동기화하면 정리됨), attachments는 혼자 쓰는 볼트에서 옮기지 못한 첨부가 있음입니다. 막히지 않았으면 null입니다.
   */
  rotateBlocked: RotateBlocked | null;
  /** "브라우저 확장 연결". */
  extensionConnection: boolean;
  /** "확장에서 복사할 때 앱에서 확인". */
  extensionCopyConfirm: boolean;
  /** 호스트 등록 상태. 등록을 본 명령만 채우고 그 밖은 null입니다. */
  extensionRegistration: Registration | null;
  /** OS 알림을 보낼 수 있는지. 등록과 같이 그것을 본 명령만 채웁니다. */
  extensionNotifications: boolean | null;
}

/** 호스트 등록 상태. changed면 "다시 등록" 줄을 둡니다. */
export type Registration = 'ok' | 'changed' | 'missing' | 'absent';

/** "다시 등록"의 결과. */
export type Reregistered = 'ok' | 'remains' | 'failed' | 'absent';

/** 확장 설정의 키(켜짐 여부를 받음). */
export type ExtensionKey = 'extension_connection' | 'extension_copy_confirm';

/** 주소 그림 조각: muted는 흐리게, bold는 굵게 이어 그립니다(등록 도메인 굵게). */
export interface AddressLabel {
  muted: string;
  bold: string;
}

/** 확장 복사의 앱 확인 대화상자. 비밀값은 없습니다. */
export interface ConfirmView {
  request: number;
  title: string;
  field: 'username' | 'password';
  /** 맞지 않는 까닭. null이면 맞는 항목(확인 설정이 켜졌거나 알릴 수 없어 띄움). */
  reason: 'site' | 'scheme' | 'no_address' | null;
  saved: AddressLabel | null;
  browser: AddressLabel | null;
  savedWarning: string | null;
  browserWarning: string | null;
  /** 스스로 닫힐 때까지 남은 초입니다. */
  expiresIn: number;
}

/** 창이 앞에 있을 때 확장 요청으로 넣었다는 알림(이벤트 ext-copied). 제목, 칸, 비울 때까지 남은 초만 있습니다. */
export interface ExtensionCopied {
  title: string;
  field: 'username' | 'password';
  seconds: number;
}

/** 키 교체가 막힌 까닭입니다. */
export type RotateBlocked = 'sync' | 'attachments';

/** 바꿀 보안 설정입니다. */
export type SettingKey = 'auto_lock' | 'clipboard_clear';

/** 고를 수 있는 값(초). Rust(settings.rs)가 같은 목록으로 다시 봅니다. */
export const AUTO_LOCK_CHOICES = [60, 300, 600, 900, 1800, 3600, 14400] as const;
export const CLIPBOARD_CHOICES = [10, 20, 30, 60, 120, 300] as const;
/** 기본값(초). */
export const DEFAULT_AUTO_LOCK = 600;
export const DEFAULT_CLIPBOARD_CLEAR = 30;

/** `rotate_finish`의 결과입니다. 볼트는 이미 새 키 세대이고 첨부 옮기기의 결과만 담습니다. */
export interface RotateResult {
  /** 첨부 옮기기가 멈춰 다음 잠금 해제 때 이어서 합니다. */
  blobsLeft: boolean;
  /** 열지 못해 옮기지 못한 첨부 수입니다. */
  blobsUnreadable: number;
}

export type UnlockOpened = Extract<UnlockResult, { result: 'unlocked' }>;
export type UnlockHeavy = Extract<UnlockResult, { result: 'confirm_kdf' }>;
export type UnlockOutdated = Extract<UnlockResult, { result: 'app_too_old' }>;

/** 명령의 오류 코드입니다. */
export const ERROR_CODES = [
  'vault_folder_unsafe',
  'vault_folder_denied',
  'vault_folder_failed',
  'invalid_argument',
  'password_too_long',
  'password_weak',
  'password_mismatch',
  'password_unassigned',
  'setup_state',
  'vault_exists',
  'vault_remnants',
  'setup_failed',
  'vault_missing',
  'vault_unreadable',
  'vault_changed',
  'unlock_failed',
  'recovery_invalid',
  'unlock_state',
  'unlock_error',
  'vault_locked',
  'entry_missing',
  'clipboard_failed',
  'save_failed',
  'limit_exceeded',
  'file_too_large',
  'file_failed',
  'env_paste_invalid',
  'import_too_large',
  'import_line_too_long',
  'import_too_many',
  'import_control',
  'import_not_utf8',
  'rotate_state',
  'rotate_blocked',
  'backup_invalid',
  'backup_app_too_old',
  'backup_kdf_out_of_range',
  'backup_changed',
  'backup_key_unknown',
  'backup_nothing_new',
  'backup_cannot_merge',
  'backup_in_vault_folder',
  'backup_too_large',
  'restore_state',
] as const;

/** 명령이 실패하면 Promise가 이 값으로 거부됩니다. */
export interface CommandError {
  code: (typeof ERROR_CODES)[number];
}

/** 거부 값이 ERROR_CODES의 오류이면 그 코드, 아니면(Tauri가 명령 전에 거부한 문자열 등) undefined입니다. */
export function errorCode(error: unknown): CommandError['code'] | undefined {
  if (typeof error !== 'object' || error === null || !('code' in error)) return undefined;
  const code = (error as { code: unknown }).code;
  return typeof code === 'string' ? (code as CommandError['code']) : undefined;
}

/** 화면이 쓰는 명령입니다. 명령 하나에 메서드 하나입니다. */
export interface Backend {
  /** 볼트가 있는지 묻습니다. 스플래시가 다음 화면을 고를 때 한 번 부릅니다. */
  appStatus(): Promise<AppStatus>;
  /** 새 비밀번호의 강도를 잽니다. password는 칸에서 그 자리에서 읽은 값이고 상태에 담지 않습니다. */
  setupPasswordStrength(password: string): Promise<PasswordStrength>;
  /** 비밀번호를 넘겨 볼트 키와 복구 키를 만듭니다. 부르기 전에 두 칸을 비웁니다. */
  setupBegin(password: string, confirm: string): Promise<void>;
  /** 24단어와 물을 번호를 한 번만 받습니다. */
  setupRecoveryWords(): Promise<RecoveryWordsResult>;
  /** position번 단어가 word인지 묻습니다. */
  setupCheckWord(position: number, word: string): Promise<WordCheck>;
  /** 볼트를 저장합니다. 성공하면 볼트는 잠긴 상태입니다. */
  setupFinish(): Promise<AppStatus>;
  /** 처음 설정을 버립니다. */
  setupCancel(): Promise<void>;
  /** 마스터 비밀번호로 엽니다. 부르기 전에 칸을 비웁니다. */
  unlockPassword(password: string): Promise<UnlockResult>;
  /** 무거운 KDF를 확인했습니다. Rust가 들고 있는 비밀번호로 엽니다. */
  unlockConfirmKdf(): Promise<UnlockResult>;
  /** 확인을 기다리는 비밀번호와 확인한 복구 키를 버립니다. */
  unlockCancel(): Promise<void>;
  /** 24단어(공백으로 이음)가 이 볼트의 복구 키인지 봅니다. 부르기 전에 칸을 비웁니다. */
  recoverCheck(words: string): Promise<UnlockResult>;
  /** 확인한 복구 키로 새 비밀번호를 정하고 엽니다. 부르기 전에 두 칸을 비웁니다. */
  recoverReset(password: string, confirm: string): Promise<UnlockResult>;
  /** 잠급니다. Rust가 창을 새로 만들므로 이 Promise는 보통 끝나지 않습니다. */
  lock(): Promise<void>;
  /** 사용자가 앱을 썼습니다(자동 잠금 시계를 되돌림). */
  noteActivity(): Promise<void>;
  /** 목록(공개 정보만)과 자동 잠금 시간을 받습니다. */
  vaultList(): Promise<VaultList>;
  /** 공개 정보에서 찾은 항목 ID를 받습니다. query는 MAX_QUERY 코드 포인트 이하입니다. */
  vaultSearch(query: string): Promise<{ ids: string[] }>;
  /** 항목 하나의 상세를 받습니다. 비밀 칸의 값은 담지 않습니다. */
  vaultEntry(id: string): Promise<EntryDetail>;
  /** "보기"를 누른 비밀 칸 하나의 값을 받습니다. 받은 값은 다시 가릴 때 버립니다. */
  vaultReveal(id: string, path: string[]): Promise<{ value: string }>;
  /** 앱 밖에서 바뀐 볼트 파일을 다룬 마지막 결과(알림)입니다. 열린 동안 몇 초마다, 저장한 뒤에 부릅니다. */
  vaultFileChange(): Promise<FileChange | null>;
  /** 칸 하나(공개·비밀)를 Rust가 클립보드에 넣습니다. 값은 받지 않습니다. */
  vaultCopy(id: string, path: string[]): Promise<Copied>;
  /** 환경변수 항목 전체를 .env 형식으로 Rust가 클립보드에 넣습니다. */
  vaultCopyEnv(id: string): Promise<Copied>;
  /** 우리가 넣은 값이 클립보드에 남아 있으면 비울 때까지 남은 초를 받습니다. */
  clipboardStatus(): Promise<ClipboardStatus>;
  /** 항목 하나를 만들거나 고쳐 저장합니다. 저장한 항목의 ID를 받습니다. */
  vaultSaveEntry(edit: EntryEdit): Promise<SaveResult>;
  /** 항목을 지우고 저장합니다. */
  vaultDeleteEntry(id: string): Promise<WriteResult>;
  /** 충돌한 칸에서 고른 값(설치 ID, 카운터)을 새 도트로 써서 저장합니다. */
  vaultResolve(id: string, path: string[], install: string, counter: number): Promise<WriteResult>;
  /** Rust가 파일 열기 대화상자를 열고 고른 파일을 읽어 둡니다. 닫으면 null입니다. */
  vaultPickFile(): Promise<PickedFile | null>;
  /** 읽어 둔 첨부를 버립니다(편집 취소). */
  vaultUnpickFile(): Promise<void>;
  /** Rust가 저장 대화상자를 열고 첨부를 내보냅니다. 동기화 폴더·다운로드 폴더면 confirm으로 묻습니다. */
  vaultExportFile(id: string): Promise<ExportResult>;
  /** 묻던 내보내기를 씁니다(save 참, "여기에 저장") 또는 버립니다. */
  vaultExportConfirm(save: boolean): Promise<ExportResult>;
  /** Rust가 파일 열기 대화상자를 열고 고른 텍스트 파일을 읽어 둡니다. 파일 이름과 미리보기 줄을 받습니다. 닫으면 null입니다. */
  importOpenFile(): Promise<ImportFile | null>;
  /** 칸의 글을 나눈 미리보기 줄을 받습니다. text는 칸에서 그 자리에서 읽은 값입니다. */
  importPreview(text: string): Promise<{ rows: ImportRow[] }>;
  /** 같은 글(text, 파일에서 연 글이면 null)을 Rust가 다시 나눠 고른 줄을 항목으로 만들고 한 번에 저장합니다. total은 미리보기의 줄 수입니다. */
  importSave(text: string | null, picks: ImportPick[], total: number): Promise<ImportSaved>;
  /** 파일 열기로 읽어 둔 글을 버립니다(칸에 입력하거나 화면을 떠남). */
  importCloseFile(): Promise<void>;
  /** 설정 화면의 값을 받습니다. */
  settingsGet(): Promise<SettingsView>;
  /**
   * 보안 설정 하나를 바꿉니다. 시간 키는 초, 확장 키는 켜짐 여부입니다. 약하게 바꾸면(시간을 길게, 연결 켜기, 확인
   * 끄기) password가 있어야 합니다.
   */
  settingsSet<K extends SettingKey | ExtensionKey>(
    key: K,
    value: K extends ExtensionKey ? boolean : number,
    password: string | null,
  ): Promise<SettingsView>;
  /** 마스터 비밀번호를 바꿉니다(키는 그대로). 부르기 전에 세 칸을 비웁니다. */
  passwordChange(current: string, password: string, confirm: string): Promise<void>;
  /** 키 교체를 시작합니다. password·confirm이 null이면 복구 키 재발급입니다. 디스크에는 아직 쓰지 않습니다. */
  rotateBegin(current: string, password: string | null, confirm: string | null): Promise<void>;
  /** 새 복구 키의 24단어와 물을 번호를 한 번만 받습니다. */
  rotateRecoveryWords(): Promise<RecoveryWordsResult>;
  /** 새 복구 키의 position번 단어가 word인지 묻습니다. */
  rotateCheckWord(position: number, word: string): Promise<WordCheck>;
  /** 세 단어를 확인했으면 키 교체를 저장하고 첨부를 옮깁니다. */
  rotateFinish(): Promise<RotateResult>;
  /** 확인을 기다리는 키 교체를 버립니다. */
  rotateCancel(): Promise<void>;
  /** Rust가 저장 대화상자를 열고 백업을 만듭니다. 동기화 폴더·다운로드 폴더면 confirm으로 묻습니다. */
  backupExport(): Promise<BackupExportResult>;
  /** 묻던 백업을 씁니다(save 참, "여기에 저장") 또는 버립니다. */
  backupExportConfirm(save: boolean): Promise<BackupExportResult>;
  /** 마지막으로 저장한 백업 파일을 Finder·탐색기에서 보여 줍니다. */
  backupReveal(): Promise<null>;
  /** 백업·복원이 첨부를 센 진행입니다. 일하는 대화상자가 떠 있는 동안 불러 숫자를 갱신합니다. */
  backupProgress(): Promise<BackupProgress>;
  /** Rust가 파일 열기 대화상자를 열고 백업을 읽습니다. 통째 복원인지 가져오기인지는 Rust가 정합니다. */
  restoreOpen(): Promise<RestoreStep>;
  /** 이전 볼트의 스냅샷을 지우고 복원하기로 했습니다. */
  restoreRemnants(): Promise<RestoreStep>;
  /** 무거운 설정을 확인했습니다. */
  restoreConfirmKdf(): Promise<RestoreStep>;
  /** 백업의 마스터 비밀번호로 엽니다. 부르기 전에 칸을 비웁니다. */
  restorePassword(password: string): Promise<RestoreStep>;
  /** 복구 키 24단어(공백으로 이음)로 엽니다. 부르기 전에 칸을 비웁니다. */
  restoreRecovery(words: string): Promise<RestoreStep>;
  /** 통째 복원의 새 마스터 비밀번호입니다. 부르기 전에 두 칸을 비웁니다. */
  restoreNewPassword(password: string, confirm: string): Promise<RestoreStep>;
  /** 연 백업을 검증합니다(첨부를 하나씩 열어 봄). */
  restoreVerify(): Promise<RestoreStep>;
  /** 열 수 없는 첨부를 빼고 계속합니다. */
  restoreContinue(): Promise<RestoreStep>;
  /** 같은 볼트 백업을 합칠지(pick 거짓) 골라서 가져올지(참) 정했습니다. */
  restoreMode(pick: boolean): Promise<RestoreStep>;
  /** 합칠 수 없다는 Notice의 "골라서 가져오기"입니다. 남겨 둔 복원을 고르기 목록으로 잇습니다. */
  restorePick(): Promise<RestoreStep>;
  /** 고른 항목을 가져옵니다. ids는 고르기 목록의 id입니다. */
  restoreImport(ids: string[]): Promise<RestoreDone>;
  /** 볼트 폴더에 남긴 사본(앱 밖 변경으로 거부한 파일)에서 골라서 가져오기를 시작합니다. 경로는 Rust가 들고 있습니다. */
  restoreOpenCopy(): Promise<RestoreStep>;
  /** 쓰기를 시작합니다(통째 복원이나 합치기). */
  restoreFinish(): Promise<RestoreDone>;
  /** 복원·가져오기를 버립니다. */
  restoreCancel(): Promise<null>;
  /** 열려 있는 확장 복사 확인 요청입니다. 이벤트를 놓쳤거나 창을 새로 만든 뒤 묻습니다. */
  extConfirmGet(): Promise<ConfirmView | null>;
  /** 확인 대화상자의 답입니다. copy가 참이면 넣은 뒤 남은 초, 취소면 null입니다. */
  extConfirmAnswer(request: number, copy: boolean): Promise<Copied | null>;
  /** "다시 등록"(설정 묶음의 등록 줄). */
  extReregister(): Promise<Reregistered>;
  /** 시스템 설정의 알림 화면을 엽니다("시스템 설정 열기"). */
  extOpenNotificationSettings(): Promise<void>;
  /** 시스템 폴더의 남은 매니페스트를 Finder에서 보여 줍니다("폴더 열기"). 경로는 오지 않습니다. */
  extRevealSystemManifest(): Promise<void>;
}

/** 화면이 듣는 Rust 이벤트. 명령이 아니라 Backend와 따로 둡니다. App만 씁니다. */
export interface ExtensionEvents {
  /** 확인 대화상자를 띄우라는 이벤트(ext-confirm)를 듣습니다. 돌려준 함수로 그만 듣습니다. */
  onExtConfirm(handler: (view: ConfirmView) => void): Promise<() => void>;
  /** 창이 앞에 있을 때 확장 요청으로 넣었다는 이벤트(ext-copied)를 듣습니다. */
  onExtCopied(handler: (copied: ExtensionCopied) => void): Promise<() => void>;
}

/** 돌려주는 값이 없는(null) 명령의 Promise입니다. */
const unit = (sent: Promise<unknown>): Promise<void> => sent.then(() => undefined);

export const tauriBackend: Backend & ExtensionEvents = {
  appStatus: () => invoke<AppStatus>('app_status' satisfies CommandName),
  setupPasswordStrength: (password) =>
    invoke<PasswordStrength>('setup_password_strength' satisfies CommandName, { password }),
  setupBegin: (password, confirm) =>
    unit(invoke('setup_begin' satisfies CommandName, { password, confirm })),
  setupRecoveryWords: () =>
    invoke<RecoveryWordsResult>('setup_recovery_words' satisfies CommandName),
  setupCheckWord: (position, word) =>
    invoke<WordCheck>('setup_check_word' satisfies CommandName, { position, word }),
  setupFinish: () => invoke<AppStatus>('setup_finish' satisfies CommandName),
  setupCancel: () => unit(invoke('setup_cancel' satisfies CommandName)),
  unlockPassword: (password) =>
    invoke<UnlockResult>('unlock_password' satisfies CommandName, { password }),
  unlockConfirmKdf: () => invoke<UnlockResult>('unlock_confirm_kdf' satisfies CommandName),
  unlockCancel: () => unit(invoke('unlock_cancel' satisfies CommandName)),
  recoverCheck: (words) => invoke<UnlockResult>('recover_check' satisfies CommandName, { words }),
  recoverReset: (password, confirm) =>
    invoke<UnlockResult>('recover_reset' satisfies CommandName, { password, confirm }),
  lock: () => unit(invoke('lock' satisfies CommandName)),
  noteActivity: () => unit(invoke('note_activity' satisfies CommandName)),
  vaultList: () => invoke<VaultList>('vault_list' satisfies CommandName),
  vaultSearch: (query) =>
    invoke<{ ids: string[] }>('vault_search' satisfies CommandName, { query }),
  vaultEntry: (id) => invoke<EntryDetail>('vault_entry' satisfies CommandName, { id }),
  vaultReveal: (id, path) =>
    invoke<{ value: string }>('vault_reveal' satisfies CommandName, { id, path }),
  vaultFileChange: () => invoke<FileChange | null>('vault_file_change' satisfies CommandName),
  vaultCopy: (id, path) => invoke<Copied>('vault_copy' satisfies CommandName, { id, path }),
  vaultCopyEnv: (id) => invoke<Copied>('vault_copy_env' satisfies CommandName, { id }),
  clipboardStatus: () => invoke<ClipboardStatus>('clipboard_status' satisfies CommandName),
  vaultSaveEntry: (edit) => invoke<SaveResult>('vault_save_entry' satisfies CommandName, { edit }),
  vaultDeleteEntry: (id) => invoke<WriteResult>('vault_delete_entry' satisfies CommandName, { id }),
  vaultResolve: (id, path, install, counter) =>
    invoke<WriteResult>('vault_resolve' satisfies CommandName, { id, path, install, counter }),
  vaultPickFile: () => invoke<PickedFile | null>('vault_pick_file' satisfies CommandName),
  vaultUnpickFile: () => unit(invoke('vault_unpick_file' satisfies CommandName)),
  vaultExportFile: (id) => invoke<ExportResult>('vault_export_file' satisfies CommandName, { id }),
  vaultExportConfirm: (save) =>
    invoke<ExportResult>('vault_export_confirm' satisfies CommandName, { save }),
  importOpenFile: () => invoke<ImportFile | null>('import_open_file' satisfies CommandName),
  importPreview: (text) =>
    invoke<{ rows: ImportRow[] }>('import_preview' satisfies CommandName, { text }),
  importSave: (text, picks, total) =>
    invoke<ImportSaved>('import_save' satisfies CommandName, { text, picks, total }),
  importCloseFile: () => unit(invoke('import_close_file' satisfies CommandName)),
  settingsGet: () => invoke<SettingsView>('settings_get' satisfies CommandName),
  settingsSet: (key, value, password) =>
    invoke<SettingsView>(
      'settings_set' satisfies CommandName,
      typeof value === 'boolean'
        ? { key, enabled: value, password }
        : { key, seconds: value, password },
    ),
  passwordChange: (current, password, confirm) =>
    unit(invoke('password_change' satisfies CommandName, { current, password, confirm })),
  rotateBegin: (current, password, confirm) =>
    unit(invoke('rotate_begin' satisfies CommandName, { current, password, confirm })),
  rotateRecoveryWords: () =>
    invoke<RecoveryWordsResult>('rotate_recovery_words' satisfies CommandName),
  rotateCheckWord: (position, word) =>
    invoke<WordCheck>('rotate_check_word' satisfies CommandName, { position, word }),
  rotateFinish: () => invoke<RotateResult>('rotate_finish' satisfies CommandName),
  rotateCancel: () => unit(invoke('rotate_cancel' satisfies CommandName)),
  backupExport: () => invoke<BackupExportResult>('backup_export' satisfies CommandName),
  backupExportConfirm: (save) =>
    invoke<BackupExportResult>('backup_export_confirm' satisfies CommandName, { save }),
  backupReveal: () => invoke<null>('backup_reveal' satisfies CommandName),
  backupProgress: () => invoke<BackupProgress>('backup_progress' satisfies CommandName),
  restoreOpen: () => invoke<RestoreStep>('restore_open' satisfies CommandName),
  restoreRemnants: () => invoke<RestoreStep>('restore_remnants' satisfies CommandName),
  restoreConfirmKdf: () => invoke<RestoreStep>('restore_confirm_kdf' satisfies CommandName),
  restorePassword: (password) =>
    invoke<RestoreStep>('restore_password' satisfies CommandName, { password }),
  restoreRecovery: (words) =>
    invoke<RestoreStep>('restore_recovery' satisfies CommandName, { words }),
  restoreNewPassword: (password, confirm) =>
    invoke<RestoreStep>('restore_new_password' satisfies CommandName, { password, confirm }),
  restoreVerify: () => invoke<RestoreStep>('restore_verify' satisfies CommandName),
  restoreContinue: () => invoke<RestoreStep>('restore_continue' satisfies CommandName),
  restoreMode: (pick) => invoke<RestoreStep>('restore_mode' satisfies CommandName, { pick }),
  restorePick: () => invoke<RestoreStep>('restore_pick' satisfies CommandName),
  restoreImport: (ids) => invoke<RestoreDone>('restore_import' satisfies CommandName, { ids }),
  restoreOpenCopy: () => invoke<RestoreStep>('restore_open_copy' satisfies CommandName),
  restoreFinish: () => invoke<RestoreDone>('restore_finish' satisfies CommandName),
  restoreCancel: () => invoke<null>('restore_cancel' satisfies CommandName),
  extConfirmGet: () => invoke<ConfirmView | null>('ext_confirm_get' satisfies CommandName),
  extConfirmAnswer: (request, copy) =>
    invoke<Copied | null>('ext_confirm_answer' satisfies CommandName, { request, copy }),
  extReregister: () => invoke<Reregistered>('ext_reregister' satisfies CommandName),
  extOpenNotificationSettings: () =>
    unit(invoke('ext_open_notification_settings' satisfies CommandName)),
  extRevealSystemManifest: () => unit(invoke('ext_reveal_system_manifest' satisfies CommandName)),
  onExtConfirm: (handler) => listen<ConfirmView>('ext-confirm', (event) => handler(event.payload)),
  onExtCopied: (handler) =>
    listen<ExtensionCopied>('ext-copied', (event) => handler(event.payload)),
};
