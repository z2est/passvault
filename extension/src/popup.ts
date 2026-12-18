// 팝업 진입 파일입니다(popup.html). 실제 Native Messaging 포트와 탭으로 팝업을 띄웁니다.
import { nativeTransport } from './lib/host';
import { chromeTabs } from './lib/tab';
import { mountPopup } from './mount';

mountPopup(nativeTransport(), chromeTabs, chrome.i18n.getUILanguage());
