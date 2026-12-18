// 잠금 해제·복구 명령의 오류를 칸 아래 문구로 바꿉니다. 화면마다 다른 문구(틀린 비밀번호, 다른 볼트의 복구 키 등)는
// overrides로 주고, 볼트 파일 오류와 그 밖의 실패는 여기서 함께 정합니다(Lock, Recover).
import type { Messages } from '@passvault/ui';
import type { CommandError } from './ipc';

export type UnlockFailure = CommandError['code'] | 'unknown';

export function unlockMessage(
  t: Messages,
  code: UnlockFailure,
  overrides: Partial<Record<UnlockFailure, string>> = {},
): string {
  return (
    overrides[code] ??
    (code === 'vault_unreadable'
      ? t.unlock.unreadable
      : code === 'vault_missing'
        ? t.unlock.missing
        : t.unlock.failed)
  );
}
