// 컴포넌트가 지금 언어의 문구를 읽는 통로입니다. 앱(또는 확장)의 루트 컴포넌트가 setLocale을 한 번 부릅니다.
// 언어를 함수로 넘기므로 설정에서 언어를 바꾸면 컴포넌트 문구도 바로 바뀝니다.
import { getContext, hasContext, setContext } from 'svelte';
import { messages, type Locale, type Messages } from './index';

/** 테스트가 컴포넌트에 언어를 넘길 때만 씁니다. 진입 파일에서 내보내지 않습니다. */
export const LOCALE_KEY = Symbol('passvault.locale');

export function setLocale(locale: () => Locale): void {
  setContext(LOCALE_KEY, locale);
}

/** 컴포넌트 초기화 중에 부릅니다. setLocale이 없으면 실패합니다(문구가 조용히 한국어로 바뀌지 않게). */
export function useMessages(): () => Messages {
  if (!hasContext(LOCALE_KEY)) throw new Error('루트 컴포넌트에서 setLocale을 먼저 부르십시오');
  const locale = getContext<() => Locale>(LOCALE_KEY);
  return () => messages[locale()];
}
