// 실제 App 루트에 가짜 백엔드를 끼워 띄웁니다(테스트 전용, 앱 번들 밖).
// main.ts와 같은 순서입니다: 테마(시스템 설정 → Playwright colorScheme), 언어(navigator.languages → Playwright locale).
// 가짜 백엔드의 응답은 주소의 ?vault=none|locked|pending|vault_folder_*로 고릅니다. 기본은 pending(스플래시)입니다.
// 처음 설정의 실패는 ?begin=<오류 코드>, ?finish=<오류 코드>로 고릅니다(기본 ok).
// 잠금 해제는 ?unlock=ok|confirm_kdf|confirm_kdf_default|app_too_old|settings_rejected|from_backup|<오류 코드>, 복구 키 확인은
// ?recover=ok|app_too_old|<오류 코드>로 고릅니다(기본 ok).
// 열린 볼트의 항목은 ?items=sample|empty|revived(기본 sample, fakeVault.ts)로 고릅니다. 수정 시각의 "지금"은 FAKE_NOW로
// 고정하고, 자동 잠금 남은 시간의 시계도 멈춥니다. ?toast=DATABASE_URL|password는 복사 알림(27초)을 띄웁니다.
// 편집: ?export=icloud|downloads|…는 첨부 내보내기에서 고른 폴더, ?write=<오류 코드>는 쓰기 명령의 실패입니다.
// 백업: ?backup=saved|partial|hold|cancel|<동기화 폴더>|<오류 코드>는 백업 내보내기의 결과, ?progress=4/12는 센 첨부(없으면 일하는 중이고 센 첨부 없음),
// ?restore=heavy,blobs,password,hold-verify,hold-finish,cancel,before-baseline,cannot-merge,nothing-new는 복원·가져오기의
// 흐름(뒤 셋은 합치기를 골랐을 때의 결과), ?restoreError=<오류 코드>,
// ?restoreErrorAt=open|password|verify|finish는 그 단계의 실패입니다(fakeBackend.ts).
// 설정: ?blocked=sync|attachments는 옛 키 4개(키 교체 막힘)의 까닭, ?settingsWrite=<오류 코드>는 설정·비밀번호 변경·키 교체 저장의 실패입니다.
import '@passvault/ui/base.css';
import { messages, startTheme } from '@passvault/ui';
import { mount } from 'svelte';
import App from '../../src/App.svelte';
import { preferredLocale } from '../../src/lib/locale';
import { FILE_CHANGE_OUTCOMES } from '../../src/lib/ipc';
import type { FileChangeOutcome, SyncFolder } from '../../src/lib/ipc';
import { FAKE_NOW, isVaultScenario } from '../support/fakeVault';
import {
  createFakeBackend,
  fakeConfirmView,
  type BackupExportScenario,
  type FakeRestoreOptions,
  isAppStatusScenario,
  isRecoverScenario,
  isSetupOutcome,
  isUnlockScenario,
} from '../support/fakeBackend';

const target = document.getElementById('app');
if (target === null) throw new Error('app root missing');

const params = new URLSearchParams(location.search);
const vault = params.get('vault') ?? 'pending';
if (!isAppStatusScenario(vault)) throw new Error(`알 수 없는 vault 값: ${vault}`);

startTheme('system');
const locale = preferredLocale(navigator.languages);
document.documentElement.lang = locale;

function outcome(name: 'begin' | 'finish') {
  const value = params.get(name) ?? 'ok';
  if (!isSetupOutcome(value)) throw new Error(`알 수 없는 ${name} 값: ${value}`);
  return value;
}

const unlock = params.get('unlock') ?? 'ok';
if (!isUnlockScenario(unlock)) throw new Error(`알 수 없는 unlock 값: ${unlock}`);
const recover = params.get('recover') ?? 'ok';
if (!isRecoverScenario(recover)) throw new Error(`알 수 없는 recover 값: ${recover}`);

const items = params.get('items') ?? 'sample';
if (!isVaultScenario(items)) throw new Error(`알 수 없는 items 값: ${items}`);

const write = params.get('write') ?? 'ok';
if (!isSetupOutcome(write)) throw new Error(`알 수 없는 write 값: ${write}`);
const exportFolder = (params.get('export') ?? 'plain') as SyncFolder | 'plain';
const importError = params.get('importError');
if (importError !== null && !isSetupOutcome(importError))
  throw new Error(`알 수 없는 importError 값: ${importError}`);
const settingsWrite = params.get('settingsWrite') ?? 'ok';
if (!isSetupOutcome(settingsWrite))
  throw new Error(`알 수 없는 settingsWrite 값: ${settingsWrite}`);

const backupExport = (params.get('backup') ?? 'saved') as BackupExportScenario;
const progress = /^(\d+)\/(\d+)$/.exec(params.get('progress') ?? '');
const restoreFlags = (params.get('restore') ?? '').split(',');
const restoreErrorAt = params.get('restoreErrorAt');
const restoreError = params.get('restoreError');
if (restoreError !== null && !isSetupOutcome(restoreError))
  throw new Error(`알 수 없는 restoreError 값: ${restoreError}`);
const restore: FakeRestoreOptions = {
  heavy: restoreFlags.includes('heavy'),
  blobs: restoreFlags.includes('blobs'),
  password: restoreFlags.includes('password'),
  cancel: restoreFlags.includes('cancel'),
  ...(restoreFlags.includes('before-baseline') ? { merge: 'before_baseline' as const } : {}),
  ...(restoreFlags.includes('cannot-merge') ? { merge: 'backup_cannot_merge' as const } : {}),
  ...(restoreFlags.includes('nothing-new') ? { merge: 'backup_nothing_new' as const } : {}),
  ...(restoreFlags.includes('hold-verify') ? { hold: 'verify' as const } : {}),
  ...(restoreFlags.includes('hold-finish') ? { hold: 'finish' as const } : {}),
  ...(restoreError === null || restoreError === 'ok' ? {} : { error: restoreError }),
  ...(restoreErrorAt === 'open' ||
  restoreErrorAt === 'password' ||
  restoreErrorAt === 'verify' ||
  restoreErrorAt === 'finish'
    ? { errorAt: restoreErrorAt }
    : {}),
};

// 흔적 정리 안내의 메모장 탭 줄(Windows만)이 보이게 사용자 에이전트를 Windows로 둡니다(lib/platform.ts).
if (params.get('platform') === 'windows') {
  Object.defineProperty(navigator, 'userAgent', {
    value: `${navigator.userAgent} (Windows NT 10.0; Win64; x64)`,
  });
}

// 앱 밖 변경 알림(desktop-file-changed, -merged): ?file=merged 등 vault_file_change의 결과입니다.
const fileChange = params.get('file');
const isFileChange = (value: string | null): value is FileChangeOutcome =>
  FILE_CHANGE_OUTCOMES.includes(value as FileChangeOutcome);
if (fileChange !== null && !isFileChange(fileChange))
  throw new Error(`알 수 없는 file 값: ${fileChange}`);

// 브라우저 확장: ?ext=changed(연결 켜짐, 등록이 바뀜, desktop-settings), notify(연결 켜짐, 알림 꺼짐,
// desktop-settings-ext-notify). ?reregister=로 "다시 등록"의 결과를, ?extConfirm=mismatch|match로 열 때 기다리던 확인
// 요청(desktop-ext-confirm, -match)을 고릅니다.
const ext = params.get('ext');
if (ext !== null && ext !== 'changed' && ext !== 'notify')
  throw new Error(`알 수 없는 ext 값: ${ext}`);
const reregister = params.get('reregister');
if (reregister !== null && reregister !== 'remains' && reregister !== 'failed')
  throw new Error(`알 수 없는 reregister 값: ${reregister}`);
const extConfirm = params.get('extConfirm');
if (extConfirm !== null && extConfirm !== 'mismatch' && extConfirm !== 'match')
  throw new Error(`알 수 없는 extConfirm 값: ${extConfirm}`);

const backend = createFakeBackend({
  backupExport,
  backupProgress:
    progress === null
      ? { done: 0, total: 0 }
      : { done: Number(progress[1]), total: Number(progress[2]) },
  restore,
  appStatus: vault,
  setupBegin: outcome('begin'),
  setupFinish: outcome('finish'),
  unlock,
  recover,
  vault: items,
  locale,
  write,
  exportFolder,
  settings: {
    rotateBlocked:
      params.get('blocked') === 'sync' || params.get('blocked') === 'attachments'
        ? (params.get('blocked') as 'sync' | 'attachments')
        : null,
    ...(ext === null
      ? {}
      : {
          extensionConnection: true,
          extensionRegistration: ext === 'changed' ? ('changed' as const) : ('ok' as const),
          extensionNotifications: ext !== 'notify',
        }),
  },
  ...(reregister === null ? {} : { reregister }),
  ...(extConfirm === null ? {} : { extConfirm: fakeConfirmView(extConfirm === 'match') }),
  settingsWrite,
  ...(isFileChange(fileChange) ? { fileChange } : {}),
  ...(importError === null || importError === 'ok' ? {} : { importPreview: importError }),
});

// 화면 목록(screens.ts)의 Toast 문구: desktop-main·wide-main·medium-main·medium-nav는 DATABASE_URL, medium-detail은 비밀번호입니다.
const toastName = params.get('toast');
const toast =
  toastName === null
    ? undefined
    : {
        name: toastName === 'password' ? messages[locale].main.field.password : toastName,
        seconds: 27,
      };

// 자동 잠금 남은 시간이 흐르지 않게 단조 시계도 고정합니다.
export default mount(App, {
  target,
  props: {
    backend,
    locale,
    clock: () => FAKE_NOW,
    monotonic: () => 0,
    toast,
  },
});
