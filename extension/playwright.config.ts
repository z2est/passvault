// 확장 팝업의 시각 테스트입니다. Vite 개발 서버의 시험 화면
// (tests/harness/popup.html, 가짜 호스트)을 Chromium에서 360×520으로 찍습니다. 비교·네트워크 지킴이·깨짐 검사는
// 앱의 시각 테스트 지원 코드(app/tests/support)를 그대로 씁니다. 결과물은 커밋하지 않습니다.
import { fileURLToPath } from 'node:url';
import { defineConfig } from '@playwright/test';

// 결과 폴더입니다(기본 extension/test-results/visual). 앱의 비교 코드도 이 환경 변수를 읽으므로, 워커를 띄우기 전에
// 여기서 정해 두 곳이 같은 폴더에 씁니다.
process.env['PASSVAULT_VISUAL_OUT'] ??= fileURLToPath(
  new URL('./test-results/visual', import.meta.url),
);
const VISUAL_OUT = process.env['PASSVAULT_VISUAL_OUT'];

const PORT = Number(process.env['PASSVAULT_EXT_VISUAL_PORT'] ?? 1433);

export default defineConfig({
  testDir: './tests/visual',
  testMatch: '**/*.pw.ts',
  outputDir: `${VISUAL_OUT}/playwright`,
  fullyParallel: true,
  workers: 4,
  reporter: [['list']],
  snapshotPathTemplate: `${VISUAL_OUT}/baseline/{arg}{ext}`,
  expect: {
    toHaveScreenshot: { animations: 'disabled', caret: 'hide', scale: 'css' },
  },
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    serviceWorkers: 'block',
    contextOptions: { reducedMotion: 'reduce' },
    // 로컬(127.0.0.1) 밖의 이름 풀이를 거부합니다(앱 시각 테스트와 같음).
    launchOptions: { args: ['--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1'] },
  },
  projects: [{ name: 'chromium', use: { browserName: 'chromium' } }],
  webServer: {
    command: `pnpm exec vite --port ${PORT} --strictPort`,
    url: `http://127.0.0.1:${PORT}/tests/harness/popup.html`,
    reuseExistingServer: false,
    timeout: 60_000,
  },
});
