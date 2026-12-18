import { LOCALE_KEY } from '../../i18n/context';
import type { Locale } from '../../i18n/index';

/** 루트의 setLocale 대신 테스트에서 render의 context로 언어를 넘깁니다. */
export const locale = (value: Locale = 'ko') => new Map([[LOCALE_KEY, () => value]]);
