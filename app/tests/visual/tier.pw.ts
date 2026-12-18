// 구간 전환 테스트: 창 너비를 바꿔 구간(좁음·중간·넓음)이 넘어가도 상태가 남는지 봅니다.
// - 입력 값, 선택, 열린 대화상자(와 그 안의 입력 값), 초점이 그대로여야 합니다.
// - 요소가 새로 만들어지지 않아야 합니다(같은 DOM 노드). 새로 만들면 입력 중이던 값과 초점을 잃습니다.
import type { Page } from '@playwright/test';
import { tierOfWidth } from '../support/breakage';
import { settle } from '../support/compare';
import { expect, test } from '../support/fixtures';

/** 넓음 → 중간 → 좁음 → 낮은 창 → 다시 넓음으로 오가며, 경계 양쪽(599/600, 959/960)도 지납니다. */
const WIDTHS = [
  { width: 1280, height: 900 },
  { width: 960, height: 700 },
  { width: 959, height: 700 },
  { width: 600, height: 700 },
  { width: 599, height: 700 },
  { width: 390, height: 844 },
  { width: 720, height: 480 },
  { width: 320, height: 568 },
  { width: 1280, height: 900 },
] as const;

type Marked = { __mark?: string };

/** 요소가 새로 만들어졌는지 보려고 표시를 달아 두고, 나중에 같은 표시가 남았는지 읽습니다. */
async function markNodes(page: Page, selectors: string[]): Promise<void> {
  await page.evaluate((list) => {
    for (const selector of list) {
      (document.querySelector(selector) as unknown as Marked).__mark = selector;
    }
  }, selectors);
}

async function readMarks(page: Page, selectors: string[]): Promise<(string | undefined)[]> {
  return page.evaluate(
    (list) =>
      list.map((selector) => (document.querySelector(selector) as unknown as Marked).__mark),
    selectors,
  );
}

async function resize(page: Page, size: { width: number; height: number }): Promise<void> {
  await page.setViewportSize(size);
  await expect(page.locator('[data-tier]')).toHaveAttribute('data-tier', tierOfWidth(size.width));
  await settle(page);
}

test.describe('구간 전환', () => {
  test('입력 값, 선택, 열린 대화상자, 초점이 구간을 넘어도 남습니다', async ({ page }) => {
    await page.setViewportSize(WIDTHS[0]);
    await page.goto('/tests/harness/tier.html');
    await settle(page);

    await page.getByLabel('항목 이름').fill('dev@example.com');
    await page.getByRole('radio', { name: /나중에/ }).check();
    await page.getByRole('button', { name: '카드', exact: true }).click();
    await page.getByRole('checkbox', { name: /GitHub/ }).check();
    await page.getByRole('switch', { name: '자동 잠금' }).click();
    await page.getByRole('button', { name: '대화상자 열기' }).click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();
    await dialog.getByLabel('비밀번호').fill('test-secret-0001');

    const marked = ['#item-name', '#dialog-input', '[role="dialog"]'];
    await markNodes(page, marked);

    for (const size of WIDTHS) {
      await resize(page, size);
      const label = `${size.width}×${size.height}`;

      await expect(page.getByLabel('항목 이름'), label).toHaveValue('dev@example.com');
      await expect(page.getByRole('radio', { name: /나중에/ }), label).toBeChecked();
      await expect(page.getByRole('button', { name: '카드', exact: true }), label).toHaveAttribute(
        'aria-pressed',
        'true',
      );
      await expect(page.getByRole('checkbox', { name: /GitHub/ }), label).toBeChecked();
      await expect(page.getByRole('switch', { name: '자동 잠금' }), label).toBeChecked();
      await expect(dialog, label).toBeVisible();
      await expect(dialog.getByLabel('비밀번호'), label).toHaveValue('test-secret-0001');
      await expect(
        dialog.getByLabel('비밀번호'),
        `${label}: 초점이 대화상자 입력 칸에 남음`,
      ).toBeFocused();

      expect(await readMarks(page, marked), `${label}: 요소가 새로 만들어졌습니다`).toEqual(marked);
    }
  });

  for (const vault of ['pending', 'none', 'locked'] as const) {
    test(`앱 시작 화면(${vault})의 요소가 구간을 넘어도 그대로입니다`, async ({ page }) => {
      await page.setViewportSize(WIDTHS[0]);
      await page.goto(`/tests/harness/app.html?vault=${vault}`);
      await settle(page);
      const selectors = ['.launch', '.brand', '.content', ...(vault === 'pending' ? [] : ['h1'])];
      if (vault !== 'pending') await expect(page.locator('h1')).toBeVisible();
      await markNodes(page, selectors);

      for (const size of WIDTHS) {
        await page.setViewportSize(size);
        await settle(page);
        expect(
          await readMarks(page, selectors),
          `${size.width}×${size.height}: 요소가 새로 만들어졌습니다`,
        ).toEqual(selectors);
      }
    });
  }
});
