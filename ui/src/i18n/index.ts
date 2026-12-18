import { en } from './en';
import { ko, type Messages } from './ko';

export type { Messages };
export type Locale = 'ko' | 'en';

export const messages: Readonly<Record<Locale, Messages>> = { ko, en };
