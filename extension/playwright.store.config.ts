// 크롬 웹 스토어 스크린샷 만들기(tests/store)의 설정입니다. 개발 서버, 네트워크 막기, 포트는 시각 테스트 설정을 그대로
// 쓰고 찾을 폴더만 바꿉니다.
import { defineConfig } from '@playwright/test';
import visual from './playwright.config';

export default defineConfig({
  ...visual,
  testDir: './tests/store',
});
