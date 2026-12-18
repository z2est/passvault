// 팝업을 띄웁니다. 실제 팝업(popup.ts)과 시험 화면(tests/harness/popup.ts)이 통로만 바꿔 함께 씁니다.
// 테마는 OS 설정을 따르고(앱과 같음), 언어는 브라우저 언어를 따릅니다.
import '@passvault/ui/base.css';
import { startTheme } from '@passvault/ui';
import { mount } from 'svelte';
import { HostClient, type Transport } from './lib/host';
import { localeFor } from './lib/locale';
import { Popup as PopupState, type Clock } from './lib/popup.svelte';
import type { Tabs } from './lib/tab';
import Popup from './Popup.svelte';

export function mountPopup(
  transport: Transport,
  tabs: Tabs,
  uiLanguage: string,
  clock?: Clock,
): void {
  const target = document.getElementById('popup');
  if (target === null) throw new Error('popup root missing');
  startTheme('system');
  const locale = localeFor(uiLanguage);
  document.documentElement.lang = locale;
  const popup = new PopupState(new HostClient(transport), tabs, clock);
  mount(Popup, { target, props: { popup, locale } });
}
