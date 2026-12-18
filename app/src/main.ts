import '@passvault/ui/base.css';
import { startTheme, type Locale, type ThemePreference } from '@passvault/ui';
import { mount } from 'svelte';
import App from './App.svelte';
import { tauriBackend } from './lib/ipc';
import { isLocale, preferredLocale } from './lib/locale';

const target = document.getElementById('app');
if (target === null) {
  throw new Error('app root missing');
}

// 개발 빌드(pnpm tauri dev)에서만 네 조합(다크·라이트, 한국어·English)을 확인하려고 테마와 언어를
// 고정할 수 있습니다. 예: VITE_PASSVAULT_THEME=light VITE_PASSVAULT_LOCALE=en pnpm tauri dev
// 릴리스 빌드에서는 import.meta.env.DEV가 false라 이 값을 읽지 않습니다.
const devTheme = import.meta.env.DEV ? import.meta.env['VITE_PASSVAULT_THEME'] : undefined;
const devLocale = import.meta.env.DEV ? import.meta.env['VITE_PASSVAULT_LOCALE'] : undefined;

// 그리기 전에 data-theme를 정합니다. 설정에서 고른 값은 설정 화면을 만들 때 setPreference로 넘깁니다.
startTheme(devTheme === 'dark' || devTheme === 'light' ? (devTheme as ThemePreference) : 'system');

// 언어는 OS의 언어 설정을 따릅니다. 설정에서 고르는 것은 설정 화면에서 더합니다.
const locale: Locale = isLocale(devLocale) ? devLocale : preferredLocale(navigator.languages);
document.documentElement.lang = locale;

export default mount(App, { target, props: { backend: tauriBackend, locale } });
