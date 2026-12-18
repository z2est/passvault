// 백업 내보내기·복원·가져오기가 아무것도 쓰지 못하고 끝났을 때의 Notice 문구와 보조 버튼을 고릅니다.
// 시작한 화면(설정 맨 위, 시작 화면의 제목과 시작 방법 사이)이 이 결과로 Notice 하나를 그립니다.
import type { Messages } from '@passvault/ui';
import type { CommandError } from './ipc';

export type BackupErrorCode = CommandError['code'] | 'unknown';

/** 어느 흐름의 오류인지입니다. 같은 코드도 문구가 다릅니다(vault_changed). */
export type BackupFlow = 'export' | 'restore';

/**
 * Notice 아래의 보조 버튼입니다. retry는 같은 일을 다시, choose는 다른 폴더를 골라 다시, update는 업데이트 방법,
 * pick은 Rust가 남겨 둔 복원으로 골라서 가져오기입니다.
 */
export type BackupAction = 'retry' | 'choose' | 'update' | 'pick';

/** Rust가 복원을 남겨 두고 Notice의 "골라서 가져오기"로 이어 가는 오류인지(Rust `backup::keeps_restore`의 그 둘). */
export function offersPick(code: BackupErrorCode): boolean {
  return code === 'backup_cannot_merge' || code === 'backup_nothing_new';
}

/** 화면이 그 보조 버튼에 줄 처리입니다. 처리를 주지 않은 동작은 버튼을 두지 않습니다. */
export type BackupActionHandlers = Partial<Record<BackupAction, () => void>>;

/** Notice의 보조 버튼(이름표와 처리)입니다. 설정 맨 위와 시작 화면이 함께 씁니다. */
export function backupActionButton(
  t: Messages,
  action: BackupAction | undefined,
  on: BackupActionHandlers,
): { label: string; onclick: () => void } | undefined {
  const onclick = action === undefined ? undefined : on[action];
  if (action === undefined || onclick === undefined) return undefined;
  const label = {
    retry: t.backup.retry,
    choose: t.saveWarning.chooseOther,
    update: t.unlock.howToUpdate,
    pick: t.backup.notice.pick,
  }[action];
  return { label, onclick };
}

export interface BackupNotice {
  text: string;
  action: BackupAction | undefined;
}

/**
 * 오류 코드에 맞는 Notice입니다. "기기 동기화" 버튼은 동기화가 생기는 4단계부터라 두지 않습니다.
 * 합칠 수 없음과 새로 더할 것 없음은 "골라서 가져오기" 버튼을 둡니다.
 * 복원에서 쓰기에 실패한 코드(save_failed, limit_exceeded, vault_folder_unsafe, file_failed)는 설정의 저장 실패 문구입니다.
 */
export function backupNotice(t: Messages, code: BackupErrorCode, flow: BackupFlow): BackupNotice {
  const n = t.backup.notice;
  const plain = (text: string, action?: BackupAction): BackupNotice => ({ text, action });
  switch (code) {
    case 'backup_in_vault_folder':
      return plain(n.inVaultFolder, 'choose');
    case 'backup_too_large':
      return plain(n.tooLarge);
    case 'backup_invalid':
      return plain(n.invalid);
    case 'backup_app_too_old':
      return plain(n.appTooOld, 'update');
    case 'backup_kdf_out_of_range':
      return plain(n.kdfOutOfRange);
    case 'backup_changed':
      return plain(n.changed, 'retry');
    case 'backup_key_unknown':
      return plain(n.keyUnknown);
    case 'backup_nothing_new':
      return plain(n.nothingNew, 'pick');
    case 'backup_cannot_merge':
      return plain(n.cannotMerge, 'pick');
    case 'vault_changed':
      return flow === 'export' ? plain(n.exportChanged, 'retry') : plain(t.settings.vaultChanged);
    default:
      return flow === 'export' ? plain(n.saveFailed, 'retry') : plain(t.settings.vaultSaveFailed);
  }
}
