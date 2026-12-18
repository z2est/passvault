import { messages, type Locale } from '@passvault/ui';

/** 문구가 있는 언어(`messages`의 키)인지 봅니다. */
export function isLocale(value: unknown): value is Locale {
  return typeof value === 'string' && Object.hasOwn(messages, value);
}

/**
 * OS의 언어 목록(`navigator.languages`)에서 처음 맞는 언어를 고릅니다. 맞는 언어가 없으면 영어입니다.
 */
export function preferredLocale(languages: readonly string[]): Locale {
  for (const tag of languages) {
    const base = tag.toLowerCase().split('-')[0];
    if (isLocale(base)) return base;
  }
  return 'en';
}
