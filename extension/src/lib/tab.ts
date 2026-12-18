// 현재 탭의 출처를 읽습니다.
// - 권한은 activeTab뿐입니다. 툴바 버튼으로 팝업을 열면 그 탭의 URL을 잠시 읽을 수 있고, 다른 사이트로 가면 사라집니다.
// - 출처(스킴·호스트·포트)만 만듭니다. 경로, 쿼리, 조각, 사용자 정보는 어디에도 보내지 않습니다.
// - http·https가 아니거나 URL을 읽을 수 없으면 출처는 null입니다(맞출 수 없는 페이지).

import { MAX_ID } from '../protocol.gen';

export interface TabInfo {
  tabId: number;
  origin: string | null;
}

/** 탭을 읽는 통로입니다. 실제는 `chromeTabs`, 시험은 가짜를 줍니다. */
export interface Tabs {
  /** 팝업을 연 창의 활성 탭입니다. 없으면 null입니다. */
  current(): Promise<TabInfo | null>;
  /** 복사 순간 같은 탭의 출처를 다시 읽습니다. 탭이 닫혔거나 권한이 사라졌으면 null입니다. */
  reread(tabId: number): Promise<string | null>;
}

/** 탭 URL에서 출처를 만듭니다. http·https가 아니거나 해석하지 못하면 null입니다. */
function originOf(url: string | undefined): string | null {
  if (url === undefined) return null;
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:' ? parsed.origin : null;
  } catch {
    return null;
  }
}

/** 탭 ID가 프로토콜 범위(0 ~ `MAX_ID`) 안인지 봅니다. */
function validTabId(id: number | undefined): id is number {
  return id !== undefined && Number.isInteger(id) && id >= 0 && id <= MAX_ID;
}

export const chromeTabs: Tabs = {
  async current() {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab === undefined || !validTabId(tab.id)) return null;
    return { tabId: tab.id, origin: originOf(tab.url) };
  },
  async reread(tabId) {
    try {
      return originOf((await chrome.tabs.get(tabId)).url);
    } catch {
      return null;
    }
  },
};
