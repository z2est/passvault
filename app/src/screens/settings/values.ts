// 설정의 시간 값: 고르는 목록, 기본값, 화면 말("10분", "30초", "1시간").
import type { Messages } from '@passvault/ui';
import {
  AUTO_LOCK_CHOICES,
  CLIPBOARD_CHOICES,
  DEFAULT_AUTO_LOCK,
  DEFAULT_CLIPBOARD_CLEAR,
  type SettingKey,
  type SettingsView,
} from '../../lib/ipc';

/** 보안 설정마다 고르는 값(초, 오름차순), 기본값, 지금 값을 꺼내는 법입니다. */
export const SETTING_VALUES: Record<
  SettingKey,
  { choices: readonly number[]; fallback: number; pick: (view: SettingsView) => number }
> = {
  auto_lock: {
    choices: AUTO_LOCK_CHOICES,
    fallback: DEFAULT_AUTO_LOCK,
    pick: (view) => view.autoLockSecs,
  },
  clipboard_clear: {
    choices: CLIPBOARD_CHOICES,
    fallback: DEFAULT_CLIPBOARD_CLEAR,
    pick: (view) => view.clipboardClearSecs,
  },
};

/**
 * `seconds`를 시간·분·초 가운데 나누어떨어지는 가장 큰 단위로 적습니다. `long`이면 English 대화상자 제목처럼 단위를
 * 풀어 씁니다("30 minutes"). 한국어는 같습니다.
 */
export function durationText(t: Messages, seconds: number, long = false): string {
  if (seconds % 3600 === 0) return t.settings.hours(seconds / 3600);
  if (seconds % 60 === 0) {
    return long ? t.settings.minutesLong(seconds / 60) : t.settings.minutes(seconds / 60);
  }
  return long ? t.settings.secondsLong(seconds) : t.settings.seconds(seconds);
}
