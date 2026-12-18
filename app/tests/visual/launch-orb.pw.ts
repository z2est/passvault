// 넓음 구간의 오브 위치: 1280×900에서는 오브를 오른쪽으로 140px 넘겨 두지만,
// 창이 좁아져 content 열(왼쪽 여백 + 400px)과 겹치면 오른쪽으로 밀어 글자 밑에 깔지 않습니다.
// 1280 이상에서는 기본 위치 그대로입니다. 화면을 비교하지 않고 위치를 잽니다.
import type { Page } from '@playwright/test';
import { settle } from '../support/compare';
import { expect, test } from '../support/fixtures';

async function geometry(page: Page) {
  return page.evaluate(() => {
    const rect = (selector: string) => {
      const box = document.querySelector(selector)?.getBoundingClientRect();
      if (box === undefined) throw new Error(`${selector}가 없습니다`);
      return { left: box.left, right: box.right, top: box.top, width: box.width };
    };
    return { orb: rect('.orb'), content: rect('.content'), launch: rect('.launch') };
  });
}

const CASES = [
  // [너비, 높이, 오브 왼쪽 끝] 기본 위치(너비 − 640)가 열 오른쪽 + space-6보다 오른쪽이면 그 위치입니다.
  { width: 1280, height: 900, orbLeft: 640 },
  { width: 1920, height: 1080, orbLeft: 1280 },
  { width: 2560, height: 1440, orbLeft: 1920 },
  // 기본 창 960×640: 기본 위치(320)는 열(56~456)과 겹쳐 열 오른쪽 + space-6(480)으로 밉니다.
  { width: 960, height: 640, orbLeft: 480 },
  { width: 1000, height: 700, orbLeft: 480 },
] as const;

test.describe('넓음 구간의 오브 위치', () => {
  for (const { width, height, orbLeft } of CASES) {
    test(`${width}×${height}: 오브 왼쪽 끝 ${orbLeft}px, 열과 겹치지 않음`, async ({ page }) => {
      await page.setViewportSize({ width, height });
      await page.goto('/tests/harness/app.html?vault=pending');
      await settle(page);
      const g = await geometry(page);
      expect(g.orb.left).toBeCloseTo(orbLeft, 0);
      expect(g.orb.left).toBeGreaterThanOrEqual(g.content.right);
      // 오른쪽 가장자리에 걸칩니다: 오브의 오른쪽 끝은 창보다 오른쪽에 있습니다.
      expect(g.orb.right).toBeGreaterThan(g.launch.right);
    });
  }

  for (const [width, height] of [
    [720, 480],
    [844, 390],
  ] as const) {
    test(`${width}×${height} 낮은 창: 오브가 열과 겹치지 않고 창 높이만큼입니다`, async ({
      page,
    }) => {
      await page.setViewportSize({ width, height });
      await page.goto('/tests/harness/app.html?vault=pending');
      await settle(page);
      const g = await geometry(page);
      expect(g.orb.left).toBeGreaterThanOrEqual(g.content.right);
      expect(g.orb.width).toBe(height);
      expect(g.orb.top).toBe(0);
    });
  }
});
