// 테스트는 네트워크를 쓰지 않습니다.
// - 기준 화면 HTML이 부르는 Google Fonts는 가로채 번들 글꼴(ui의 @fontsource 파일)로 돌려줍니다.
//   CSS는 ui/src/fonts.css의 @font-face를 그대로 써서 앱과 기준 화면이 같은 글꼴 파일을 씁니다.
// - 그 밖에 로컬(테스트 서버, file:, data:, blob:) 밖으로 나가는 요청은 모두 막고 기록합니다.
//   기록이 남으면 테스트가 끝날 때 실패합니다(fixtures.ts).
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { BrowserContext } from '@playwright/test';
import { FONT_PACKAGES_DIR, FONTS_CSS } from './paths';

const FONT_CSS_HOST = 'fonts.googleapis.com';
const FONT_FILE_HOST = 'fonts.gstatic.com';
const FONT_FILE_PREFIX = `https://${FONT_FILE_HOST}/passvault-test/`;

/** ui/src/fonts.css의 글꼴 파일 경로(@fontsource/<패키지>/files/<파일>)를 테스트용 주소로 바꿉니다. */
function buildGoogleFontsCss(): string {
  return readFileSync(FONTS_CSS, 'utf8').replace(
    /url\('@fontsource\/([\w-]+)\/files\/([\w.-]+)'\)/g,
    (_match, pkg: string, file: string) => `url('${FONT_FILE_PREFIX}${pkg}/${file}')`,
  );
}

// 워커마다 한 번만 읽습니다. 테스트마다 같은 CSS와 글꼴 파일을 다시 읽지 않습니다.
let cachedCss: string | undefined;
const fontCache = new Map<string, Buffer | undefined>();

function googleFontsCss(): string {
  cachedCss ??= buildGoogleFontsCss();
  return cachedCss;
}

function fontFile(pathname: string): Buffer | undefined {
  if (!fontCache.has(pathname)) {
    const match = /^\/passvault-test\/([\w-]+)\/([\w.-]+\.woff2)$/.exec(pathname);
    let body: Buffer | undefined;
    if (match !== null) {
      try {
        body = readFileSync(join(FONT_PACKAGES_DIR, match[1] ?? '', 'files', match[2] ?? ''));
      } catch {
        body = undefined;
      }
    }
    fontCache.set(pathname, body);
  }
  return fontCache.get(pathname);
}

export interface NetworkGuard {
  /** 막은 외부 요청의 주소입니다. 비어 있어야 테스트가 통과합니다. */
  blocked: string[];
  /** 글꼴을 가로채 돌려준 횟수입니다. */
  fontsServed: number;
}

function isLocal(url: URL, origin: string): boolean {
  if (['file:', 'data:', 'blob:', 'about:'].includes(url.protocol)) return true;
  return url.origin === origin || url.origin === origin.replace('http:', 'ws:');
}

/** 컨텍스트의 모든 요청을 지킵니다. 나중에 등록한 길이 먼저 맞으므로 막는 길을 먼저 둡니다. */
export async function guardNetwork(context: BrowserContext, origin: string): Promise<NetworkGuard> {
  const guard: NetworkGuard = { blocked: [], fontsServed: 0 };
  const css = googleFontsCss();

  await context.route('**/*', async (route) => {
    const url = new URL(route.request().url());
    if (isLocal(url, origin)) return route.continue();
    guard.blocked.push(route.request().url());
    return route.abort('blockedbyclient');
  });

  await context.routeWebSocket(
    (url) => !isLocal(url, origin),
    (ws) => {
      guard.blocked.push(ws.url());
      return ws.close();
    },
  );

  await context.route(`https://${FONT_CSS_HOST}/**`, async (route) => {
    guard.fontsServed += 1;
    await route.fulfill({
      contentType: 'text/css; charset=utf-8',
      headers: { 'access-control-allow-origin': '*' },
      body: css,
    });
  });

  await context.route(`${FONT_FILE_PREFIX}**`, async (route) => {
    const body = fontFile(new URL(route.request().url()).pathname);
    if (body === undefined) {
      guard.blocked.push(route.request().url());
      return route.abort('blockedbyclient');
    }
    guard.fontsServed += 1;
    return route.fulfill({
      contentType: 'font/woff2',
      headers: { 'access-control-allow-origin': '*' },
      body,
    });
  });

  return guard;
}
