// 시각 테스트가 다루는 확장 화면의 목록입니다. 깨짐 검사(breakage.pw.ts)가 씁니다. 크기는 팝업 360×520
// 하나입니다.
import type { Page } from '@playwright/test';
import { openScreen } from '../../../app/tests/support/compare';

export interface ExtScreen {
  /** 화면 ID입니다. */
  id: string;
  /** 가짜 호스트의 경우입니다(fakeHost.ts CASES). 기본은 id입니다. */
  case?: string;
  /** 주소만으로 닿지 않는 상태(검색어, 누름)에 닿는 조작입니다. */
  prepare?: (page: Page) => Promise<void>;
}

export const POPUP_SIZE = { width: 360, height: 520 };

async function search(page: Page, query: string): Promise<void> {
  await page.getByRole('searchbox').fill(query);
  // 검색은 입력을 150ms 멈춘 뒤 보냅니다. 제목이 "검색 결과"로 바뀔 때까지 기다립니다.
  await page
    .locator('h2')
    .filter({ hasText: /검색 결과|Results/ })
    .waitFor();
  // 입력을 마친 뒤 초점을 뺍니다. 초점 링과 지우기 단추가 보이지 않습니다.
  await page.getByRole('searchbox').blur();
}

const searchExam = (page: Page) => search(page, 'exam');

export const SCREENS: ExtScreen[] = [
  {
    id: 'ext-popup',
    prepare: async (page) => {
      await page.getByRole('button', { name: /GitHub 비밀번호 복사|Copy GitHub password/ }).click();
      await page.getByRole('status').filter({ hasText: /27/ }).waitFor();
    },
  },
  { id: 'ext-search', prepare: searchExam },
  {
    id: 'ext-confirm',
    case: 'ext-search',
    prepare: async (page) => {
      await searchExam(page);
      await page
        .getByRole('button', { name: /Example 비밀번호 복사|copy Example password/ })
        .click();
      await page
        .getByRole('status')
        .filter({ hasText: /PassVault/ })
        .waitFor();
    },
  },
  { id: 'ext-empty' },
  { id: 'ext-locked' },
  { id: 'ext-offline' },
  { id: 'ext-disabled' },
  { id: 'ext-no-host' },
  { id: 'ext-version' },
  { id: 'ext-unsupported' },
  { id: 'ext-search-empty', prepare: (page) => search(page, 'xyz') },
  { id: 'ext-search-scheme', prepare: searchExam },
  { id: 'ext-search-no-address', prepare: searchExam },
  { id: 'ext-search-unsupported', prepare: searchExam },
];

export const THEMES = ['dark', 'light'] as const;
export const LANGS = [
  { lang: 'ko', locale: 'ko-KR' },
  { lang: 'en', locale: 'en-US' },
] as const;

function screenUrl(screen: ExtScreen): string {
  return `/tests/harness/popup.html?case=${screen.case ?? screen.id}`;
}

/** 시험 화면을 열고 준비 조작까지 마칩니다. 깨짐 검사가 씁니다. */
export function openPopup(page: Page, screen: ExtScreen): Promise<void> {
  return openScreen(page, {
    id: screen.id,
    url: screenUrl(screen),
    viewport: POPUP_SIZE,
    compare: true,
    ...(screen.prepare === undefined ? {} : { prepare: screen.prepare }),
  });
}
