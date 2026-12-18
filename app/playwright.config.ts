// Playwright 설정입니다. Vite 개발 서버로 앱 화면을 Chromium에서 찍습니다.
// Chromium은 이 Mac의 Playwright 캐시(chromium-1228)를 씁니다. `playwright install`을 돌리지 않습니다.
// 결과물(기준 이미지, 구현 이미지, 차이 이미지, 차이 비율 기록)은 커밋하지 않고 OUT 폴더에 둡니다.
import { defineConfig } from '@playwright/test';
import { VISUAL_OUT } from './tests/support/paths';

// 개발 서버 포트입니다. 같은 Mac에서 테스트를 동시에 돌릴 때 PASSVAULT_VISUAL_PORT로 바꿉니다.
const PORT = Number(process.env['PASSVAULT_VISUAL_PORT'] ?? 1431);

export default defineConfig({
  testDir: './tests/visual',
  testMatch: '**/*.pw.ts',
  outputDir: `${VISUAL_OUT}/playwright`,
  // 파일 하나 안의 테스트도 병렬로 돌려도 됩니다.
  fullyParallel: true,
  workers: 4,
  reporter: [['list']],
  // 기준 이미지의 위치입니다. 커밋하지 않습니다.
  snapshotPathTemplate: `${VISUAL_OUT}/baseline/{arg}{ext}`,
  expect: {
    toHaveScreenshot: { animations: 'disabled', caret: 'hide', scale: 'css' },
  },
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    serviceWorkers: 'block',
    contextOptions: { reducedMotion: 'reduce' },
    // 2차 방어: 로컬(127.0.0.1) 밖의 이름 풀이를 거부합니다. route가 보지 못하는 길(WebRTC 등)도 이름 풀이
    // 단계에서 막힙니다. Google Fonts는 route가 접속 전에 가로채므로 영향이 없습니다.
    launchOptions: { args: ['--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1'] },
    // 구현 화면의 테마와 언어는 테스트마다 colorScheme·locale로 정합니다.
  },
  projects: [{ name: 'chromium', use: { browserName: 'chromium' } }],
  webServer: {
    // 앱과 같은 Vite 설정에 포트만 바꿉니다(Tauri 개발 서버 1420과 겹치지 않게).
    command: `pnpm exec vite --port ${PORT} --strictPort`,
    url: `http://127.0.0.1:${PORT}/tests/harness/app.html`,
    reuseExistingServer: false,
    timeout: 60_000,
  },
});
