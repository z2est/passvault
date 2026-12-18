// 보이는 줄만 그리는 목록을 실제 레이아웃에서 봅니다. 큰 볼트(가짜 백엔드 large-<개수>)에서
// - 그린 줄이 수십 개이고, 전체 높이는 줄을 모두 그린 것과 같고(줄 60px, 마지막 줄 뒤 여백 포함),
// - 끝까지 스크롤하면 마지막 줄이 보이고, 키보드(↑↓·Home·End)가 초점과 스크롤을 옮기고,
// - 빠른 검색으로 먼 항목을 열면 그 줄이 보이고, 줄 높이가 제각각이어도(제목이 두 줄) 끝에 닿고 위치가 튀지 않는지 봅니다.
import type { Page } from '@playwright/test';
import { settle } from '../support/compare';
import { expect, test } from '../support/fixtures';

test.use({ locale: 'ko', colorScheme: 'dark' });

const COUNT = 20000;
const URL = `/tests/harness/app.html?vault=unlocked&items=large-${COUNT}`;

async function open(page: Page, width = 1280, height = 900) {
  await page.setViewportSize({ width, height });
  await page.goto(URL);
  await page.locator('.rows button').first().waitFor();
  await settle(page);
}

/** 목록 열의 스크롤 상태와 그린 줄 수입니다. */
const state = (page: Page) =>
  page.evaluate(() => {
    const col = document.querySelector('.list-col') as HTMLElement;
    const rows = document.querySelector('.rows') as HTMLElement;
    return {
      scrollTop: col.scrollTop,
      scrollHeight: col.scrollHeight,
      clientHeight: col.clientHeight,
      listTop: rows.getBoundingClientRect().top - col.getBoundingClientRect().top + col.scrollTop,
      rendered: rows.querySelectorAll('[role=listitem]').length,
    };
  });

const frames = (page: Page) =>
  page.evaluate(
    () => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))),
  );

/**
 * 맨 아래로 스크롤합니다. 그리지 않은 줄은 어림 높이라 줄을 그려 재면 전체 높이가 조금 달라집니다. 사용자가 스크롤을 한 번
 * 더 하는 것처럼 끝에 닿을 때까지 되풀이합니다.
 */
async function scrollToEnd(page: Page) {
  for (let round = 0; round < 10; round += 1) {
    await page.evaluate(() => {
      const col = document.querySelector('.list-col') as HTMLElement;
      col.scrollTop = col.scrollHeight;
    });
    await frames(page);
    if (await fullyVisible(page, 'item 19999')) return;
  }
}

/** 줄 하나가 목록 열 안에 다 들어와 보이는지 봅니다. */
const fullyVisible = (page: Page, title: string) =>
  page.evaluate((text) => {
    const col = (document.querySelector('.list-col') as HTMLElement).getBoundingClientRect();
    const row = [...document.querySelectorAll('.rows [role=listitem]')].find((node) =>
      node.querySelector('.title')?.textContent?.trim().startsWith(text),
    );
    if (row === undefined) return false;
    const box = row.getBoundingClientRect();
    return box.top >= col.top - 0.5 && box.bottom <= col.bottom + 0.5;
  }, title);

test.describe('목록 가상화(2만 개)', () => {
  test('수십 줄만 그리고, 전체 높이는 모두 그린 것과 같습니다', async ({ page }) => {
    await open(page);
    const s = await state(page);
    expect(s.rendered).toBeLessThan(60);
    // 줄 높이(58.x + 사이 2px)의 평균 × 개수 − 마지막 줄 뒤 2px + 아래 여백 16px(space-4)입니다. 줄을 다 그렸을 때의 높이와
    // 같아야 하므로, 그린 줄의 평균 높이로 센 값과 0.5% 안에서 맞는지 봅니다.
    const slot = await page.evaluate(() => {
      const heights = [...document.querySelectorAll('.rows [role=listitem]')].map(
        (node) => node.getBoundingClientRect().height,
      );
      return heights.reduce((a, b) => a + b, 0) / heights.length;
    });
    expect(slot).toBeGreaterThan(60);
    expect(slot).toBeLessThan(61);
    const expected = COUNT * slot - 2 + 16;
    expect(Math.abs(s.scrollHeight - s.listTop - expected) / expected).toBeLessThan(0.005);
    const first = page.locator('.rows [role=listitem]').first();
    await expect(first).toHaveAttribute('aria-setsize', String(COUNT));
    await expect(first).toHaveAttribute('aria-posinset', '1');
    await expect(page.getByRole('list')).toBeVisible();
  });

  test('끝까지 내리면 마지막 줄이 보이고, 맨 위로 돌아옵니다', async ({ page }) => {
    await open(page);
    await scrollToEnd(page);
    expect(await fullyVisible(page, 'item 19999')).toBe(true);
    const end = await state(page);
    expect(end.scrollTop + end.clientHeight).toBeGreaterThanOrEqual(end.scrollHeight - 1);
    expect(end.rendered).toBeLessThan(60);
    await expect(page.locator('.rows [role=listitem]').last()).toHaveAttribute(
      'aria-posinset',
      String(COUNT),
    );
    await page.evaluate(() => {
      (document.querySelector('.list-col') as HTMLElement).scrollTop = 0;
    });
    await expect.poll(() => fullyVisible(page, 'item 00000')).toBe(true);
  });

  test('위·아래·Home·End 키가 초점과 스크롤을 옮기고, Enter로 상세를 엽니다', async ({ page }) => {
    await open(page);
    const buttons = page.locator('.rows button');
    // 첫 줄이 열려 있고 탭 정지는 한 줄뿐입니다.
    await expect(page.locator('.rows button[tabindex="0"]')).toHaveCount(1);
    await buttons.first().focus();
    await page.keyboard.press('ArrowDown');
    await page.keyboard.press('ArrowDown');
    await expect(page.locator('.rows button:focus')).toContainText('item 00002');
    await page.keyboard.press('ArrowUp');
    await expect(page.locator('.rows button:focus')).toContainText('item 00001');
    // 초점만 옮겼으므로 열린 항목은 그대로입니다.
    await expect(page.locator('.rows button[aria-current="true"]')).toContainText('item 00000');

    await page.keyboard.press('End');
    await expect(page.locator('.rows button:focus')).toContainText('item 19999');
    await expect.poll(() => fullyVisible(page, 'item 19999')).toBe(true);
    await expect(page.locator('.rows button[tabindex="0"]')).toHaveCount(1);
    expect((await state(page)).rendered).toBeLessThan(60);

    // 끝에서 위로 몇 줄 옮기면 영역 맨 아래에서부터 보입니다.
    for (let i = 0; i < 40; i += 1) await page.keyboard.press('ArrowUp');
    await expect(page.locator('.rows button:focus')).toContainText('item 19959');
    await expect.poll(() => fullyVisible(page, 'item 19959')).toBe(true);

    await page.keyboard.press('Home');
    await expect(page.locator('.rows button:focus')).toContainText('item 00000');
    await expect.poll(() => fullyVisible(page, 'item 00000')).toBe(true);

    await page.keyboard.press('PageDown');
    await expect(page.locator('.rows button:focus')).toContainText('item 00014');
    await page.keyboard.press('Enter');
    await expect(page.locator('.rows button[aria-current="true"]')).toContainText('item 00014');
    await expect(page.getByRole('heading', { name: 'item 00014' })).toBeVisible();
  });

  test('빠른 검색으로 먼 항목을 열면 그 줄이 보입니다', async ({ page }) => {
    await open(page);
    await page.keyboard.press('Control+k');
    await page.getByRole('dialog').locator('input').fill('15002');
    // 15002는 파일 항목이라 Enter가 복사하지 않고 상세를 엽니다.
    await expect(page.getByRole('option').first()).toContainText('item 15002');
    await page.keyboard.press('Enter');
    await expect(page.getByRole('heading', { name: 'item 15002' })).toBeVisible();
    await expect.poll(() => fullyVisible(page, 'item 15002')).toBe(true);
    await expect(page.locator('.rows button[aria-current="true"]')).toContainText('item 15002');
    expect((await state(page)).rendered).toBeLessThan(60);
  });

  test('줄 높이가 제각각이어도(제목이 두 줄) 끝에 닿고 스크롤 위치가 튀지 않습니다', async ({
    page,
  }) => {
    await open(page);
    // 제목 글자를 키워 줄이 두 줄이 되게 합니다(줄 높이가 어림값 60px과 달라짐).
    await page.addStyleTag({ content: '.rows .name { font-size: 26px !important; }' });
    await expect
      .poll(
        async () =>
          (await page.locator('.rows [role=listitem]').first().boundingBox())?.height ?? 0,
      )
      .toBeGreaterThan(70);
    for (let i = 0; i < 5; i += 1) await frames(page);

    // 조금씩 내리며 맨 위 줄 순서가 거꾸로 가거나 크게 건너뛰지 않는지 봅니다.
    const topIndex = () =>
      page.evaluate(() => {
        const col = (document.querySelector('.list-col') as HTMLElement).getBoundingClientRect();
        const row = [...document.querySelectorAll('.rows [role=listitem]')].find(
          (node) => node.getBoundingClientRect().bottom > col.top + 1,
        );
        return Number(row?.getAttribute('data-index') ?? -1);
      });
    let last = await topIndex();
    for (let step = 0; step < 60; step += 1) {
      await page.evaluate(() => {
        (document.querySelector('.list-col') as HTMLElement).scrollTop += 150;
      });
      await frames(page);
      const now = await topIndex();
      expect(now, `${step}번째 스크롤에서 줄 순서가 거꾸로 갔습니다`).toBeGreaterThanOrEqual(last);
      expect(now - last, `${step}번째 스크롤에서 줄을 건너뛰었습니다`).toBeLessThanOrEqual(3);
      last = now;
    }
    // 위로도 같습니다.
    for (let step = 0; step < 30; step += 1) {
      await page.evaluate(() => {
        (document.querySelector('.list-col') as HTMLElement).scrollTop -= 150;
      });
      await frames(page);
      const now = await topIndex();
      expect(now, `${step}번째 위로 스크롤에서 줄 순서가 앞으로 갔습니다`).toBeLessThanOrEqual(
        last,
      );
      expect(last - now, `${step}번째 위로 스크롤에서 줄을 건너뛰었습니다`).toBeLessThanOrEqual(3);
      last = now;
    }

    // 끝까지 내려 보면 마지막 줄에 닿습니다(어림 높이가 잰 높이로 바뀌며 전체 높이가 달라져도).
    await scrollToEnd(page);
    expect(await fullyVisible(page, 'item 19999')).toBe(true);
  });
});
