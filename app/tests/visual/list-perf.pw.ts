// 큰 볼트의 목록 성능(목록 가상화): 항목 2천·2만 개에서 첫 목록이 뜰 때까지의 시간, DOM 수, JS 힙,
// 스크롤 중 프레임, 검색어를 넣고 지울 때의 시간을 잽니다(가짜 백엔드라 IPC·Rust 시간은 빠집니다).
// - 시간은 기기에 따라 달라 실패 기준으로 쓰지 않습니다. 실패로 만드는 것은 DOM 수(보이는 줄만 그리는지)뿐입니다.
// - 측정값은 PASSVAULT_VISUAL_OUT/perf/list-<개수>.json에 쓰고 콘솔에도 찍습니다. 비교할 때는 같은 기기에서
//   PASSVAULT_PERF_LABEL=before|after로 구분해 돌립니다(기본 after).
import { mkdirSync, writeFileSync } from 'node:fs';
import type { CDPSession, Page } from '@playwright/test';
import { settle } from '../support/compare';
import { fakeVault } from '../support/fakeVault';
import { expect, test } from '../support/fixtures';
import { VISUAL_OUT } from '../support/paths';

const LABEL = process.env['PASSVAULT_PERF_LABEL'] ?? 'after';
/** 보이는 줄만 그리면 화면 높이 900px에서 줄 수십 개로 끝납니다. 넉넉한 상한입니다. */
const MAX_ROWS = 80;

async function heapMb(cdp: CDPSession): Promise<number> {
  await cdp.send('HeapProfiler.collectGarbage');
  const { metrics } = await cdp.send('Performance.getMetrics');
  const used = metrics.find((metric) => metric.name === 'JSHeapUsedSize')?.value ?? 0;
  return Math.round((used / 1024 / 1024) * 10) / 10;
}

const domCount = (page: Page) => page.evaluate(() => document.querySelectorAll('*').length);
const rowCount = (page: Page) => page.locator('.rows button').count();

/** 두 프레임을 기다려 그림이 그려진 뒤의 시각을 읽습니다. */
const painted = (page: Page) =>
  page.evaluate(
    () =>
      new Promise<number>((resolve) => {
        requestAnimationFrame(() => requestAnimationFrame(() => resolve(performance.now())));
      }),
  );

/** 목록을 프레임마다 조금씩 내려 프레임 간격을 잽니다. */
async function scrollFrames(page: Page, frames: number, step: number) {
  return page.evaluate(
    ({ frames, step }) =>
      new Promise<{ avg: number; p95: number; max: number; slow: number; scrolled: number }>(
        (resolve) => {
          const scroller = document.querySelector('.list-col') as HTMLElement;
          const gaps: number[] = [];
          let last = performance.now();
          let left = frames;
          const tick = (now: number) => {
            gaps.push(now - last);
            last = now;
            scroller.scrollTop += step;
            if (--left > 0) requestAnimationFrame(tick);
            else {
              const sorted = [...gaps].sort((a, b) => a - b);
              const round = (n: number) => Math.round(n * 10) / 10;
              resolve({
                avg: round(gaps.reduce((a, b) => a + b, 0) / gaps.length),
                p95: round(sorted[Math.floor(sorted.length * 0.95)] ?? 0),
                max: round(sorted[sorted.length - 1] ?? 0),
                slow: gaps.filter((gap) => gap > 50).length,
                scrolled: scroller.scrollTop,
              });
            }
          };
          requestAnimationFrame(tick);
        },
      ),
    { frames, step },
  );
}

test.use({ locale: 'ko', colorScheme: 'dark' });

for (const count of [2000, 20000]) {
  test(`항목 ${count}개: 첫 목록, DOM, 힙, 스크롤, 검색`, async ({ page }) => {
    test.setTimeout(180_000);
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.addInitScript(() => {
      const watch = new MutationObserver(() => {
        if (document.querySelector('.rows button') !== null) {
          (window as unknown as { __firstRow: number }).__firstRow = performance.now();
          watch.disconnect();
        }
      });
      watch.observe(document, { childList: true, subtree: true });
    });
    const cdp = await page.context().newCDPSession(page);
    await cdp.send('Performance.enable');

    // IPC 응답 크기: vault_list가 돌려주는 목록(공개 정보)을 JSON으로 만든 크기와 읽는 시간입니다(Rust 쪽 시간은 따로).
    const json = JSON.stringify(fakeVault(`large-${count}`, 'ko').map((entry) => entry.item));
    const parsed = performance.now();
    JSON.parse(json);
    const ipc = { ipcBytes: json.length, ipcParseMs: Math.round(performance.now() - parsed) };

    await page.goto(`/tests/harness/app.html?vault=unlocked&items=large-${count}`);
    await page.locator('.rows button').first().waitFor({ timeout: 120_000 });
    const firstPaint = await painted(page);
    const firstRow = await page.evaluate(
      () => (window as unknown as { __firstRow: number }).__firstRow,
    );
    await settle(page);
    const result: Record<string, unknown> = {
      label: LABEL,
      count,
      ...ipc,
      firstRowMs: Math.round(firstRow),
      firstPaintMs: Math.round(firstPaint),
      dom: await domCount(page),
      rows: await rowCount(page),
      heapMb: await heapMb(cdp),
    };

    result['scroll'] = await scrollFrames(page, 120, 240);
    result['domAfterScroll'] = await domCount(page);

    // 검색어를 넣었다가 지워 전체 목록으로 돌아오는 시간입니다.
    const box = page.getByRole('searchbox', { name: '볼트 검색' });
    const typed = await page.evaluate(() => performance.now());
    await box.fill('01999');
    // 검색 결과는 그 항목 하나뿐입니다(전체 목록의 줄이 남아 있는 동안은 기다립니다).
    await expect(page.locator('.rows button')).toHaveCount(1, { timeout: 120_000 });
    result['searchMs'] = Math.round((await painted(page)) - typed);
    const cleared = await page.evaluate(() => performance.now());
    await box.fill('');
    await expect(page.locator('.rows button', { hasText: 'item 00000' })).toHaveCount(1, {
      timeout: 120_000,
    });
    result['clearMs'] = Math.round((await painted(page)) - cleared);
    result['heapAfterMb'] = await heapMb(cdp);

    mkdirSync(`${VISUAL_OUT}/perf`, { recursive: true });
    writeFileSync(
      `${VISUAL_OUT}/perf/list-${count}-${LABEL}.json`,
      `${JSON.stringify(result, null, 2)}\n`,
    );
    console.log(JSON.stringify(result));

    expect(result['rows'] as number, '보이는 줄만 그려야 합니다').toBeLessThanOrEqual(
      LABEL === 'before' ? count : MAX_ROWS,
    );
  });
}
