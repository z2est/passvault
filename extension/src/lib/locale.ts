import { messages, type Locale } from '@passvault/ui';

/**
 * 브라우저 언어 태그로 문구 언어를 고릅니다. 문구가 있는 언어(`messages`의 키)면 그 언어, 아니면
 * English입니다(앱의 preferredLocale과 같은 규칙).
 * 실제 팝업은 `chrome.i18n.getUILanguage()`, 시험 화면은 `navigator.language`를 넘깁니다.
 */
export function localeFor(tag: string): Locale {
  const base = tag.toLowerCase().split('-')[0] ?? '';
  return Object.hasOwn(messages, base) ? (base as Locale) : 'en';
}
