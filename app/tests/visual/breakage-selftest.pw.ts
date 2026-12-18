// 깨짐 검사가 실제로 잡는지 봅니다. 일부러 깨뜨린 화면(harness/broken.html)에서 검사가 찾아야 하고,
// 깨뜨리지 않은 대조군에서는 아무것도 찾지 않아야 합니다. 앱 화면(루트가 overflow: hidden)에 깨짐을 넣은 경우도 봅니다.
import type { Page } from '@playwright/test';
import {
  defaultOptions,
  findProblems,
  scanPage,
  type Exemption,
  type FindingKind,
} from '../support/breakage';
import { settle } from '../support/compare';
import { expect, test } from '../support/fixtures';

test.use({ viewport: { width: 390, height: 844 } });
const options = defaultOptions(390);

async function open(page: Page, name: string): Promise<void> {
  await page.goto(`/tests/harness/broken.html?case=${name}`);
  await settle(page);
}

test('깨지지 않은 화면에서는 아무것도 찾지 않습니다', async ({ page }) => {
  await open(page, 'clean');
  expect(await scanPage(page, options)).toEqual([]);
});

test('스크롤 영역 안의 큰 내용은 넘침이 아닙니다', async ({ page }) => {
  await open(page, 'scroll-y');
  expect(await scanPage(page, options)).toEqual([]);
});

// 깨뜨린 화면 이름(harness/broken.ts의 case)과 찾아야 할 종류입니다.
const BROKEN: [string, FindingKind][] = [
  ['overflow', 'overflow'],
  ['clipped', 'clipped'],
  ['small-font', 'small-font'],
  ['small-target', 'small-target'],
  ['hidden-root', 'overflow'],
  ['clipped-icon-button', 'overflow'],
  ['small-input', 'small-font'],
  ['small-placeholder', 'small-font'],
  ['scroll-x', 'overflow'],
  ['blurry-image', 'blurry-image'],
];

for (const [name, kind] of BROKEN) {
  test(`${name}에서 ${kind}을 찾습니다`, async ({ page }) => {
    await open(page, name);
    const found = await scanPage(page, options);
    expect(found.map((f) => f.kind)).toContain(kind);
  });
}

test('2배 화면에서는 원본이 그려진 크기의 2배인지 봅니다', async ({ browser }) => {
  const context = await browser.newContext({
    viewport: { width: 390, height: 844 },
    deviceScaleFactor: 2,
  });
  try {
    const page = await context.newPage();
    // 1배에서는 300px로 그린 10px 원본이 흐립니다. 원본이 충분한 이미지는 2배에서도 걸리지 않아야 하므로
    // 아래에서 원본을 키워 다시 확인합니다.
    await open(page, 'blurry-image');
    await page.evaluate(() => {
      const img = document.getElementById('blurry') as HTMLImageElement;
      img.style.width = '5px';
      img.style.height = '5px';
    });
    expect((await scanPage(page, options)).filter((f) => f.kind === 'blurry-image')).toEqual([]);
    await page.evaluate(() => {
      const img = document.getElementById('blurry') as HTMLImageElement;
      img.style.width = '6px';
      img.style.height = '6px';
    });
    // 10px 원본을 6px로 그리면 2배 화면에서 12화소가 필요해 흐립니다.
    expect((await scanPage(page, options)).map((f) => f.kind)).toContain('blurry-image');
  } finally {
    await context.close();
  }
});

// 실제 앱 화면(루트 .launch가 overflow: hidden)에서 문서 폭으로는 보이지 않는 깨짐을 찾아야 합니다.
test.describe('앱 화면 안의 깨짐', () => {
  async function openApp(page: Page): Promise<void> {
    await page.goto('/tests/harness/app.html?vault=none');
    await settle(page);
    await expect(page.locator('h1')).toBeVisible();
  }

  test('글자 없는 700px 상자(문서는 넘치지 않음)를 찾습니다', async ({ page }) => {
    await openApp(page);
    await page.locator('.content').evaluate((el) => {
      const box = document.createElement('div');
      box.style.cssText = 'width: 700px; height: 20px';
      el.append(box);
    });
    const scrollWidth = await page.evaluate(() => document.documentElement.scrollWidth);
    expect(scrollWidth).toBe(390);
    expect((await scanPage(page, options)).map((f) => f.kind)).toContain('overflow');
  });

  test('10px 입력 칸을 찾습니다', async ({ page }) => {
    await openApp(page);
    await page.locator('.content').evaluate((el) => {
      const input = document.createElement('input');
      input.setAttribute('aria-label', '시험');
      input.value = 'x';
      input.style.cssText = 'font-size: 10px; min-height: 44px';
      el.append(input);
    });
    expect((await scanPage(page, options)).map((f) => f.kind)).toContain('small-font');
  });
});

// 예외: 선택자와 적용되는 변형이 맞아야 걸러내고, 쓰이지 않은 예외는 실패로 만듭니다.
test.describe('예외', () => {
  const exemption = (overrides: Partial<Exemption> = {}): Exemption => ({
    kind: 'small-font',
    selector: 'p',
    when: ['390x844'],
    reason: '시험',
    ...overrides,
  });
  const run = (page: Page, exemptions: Exemption[], variantKey = '390x844') =>
    findProblems(page, { width: 390, variantKey, exemptions });

  test('걸린 예외는 걸러냅니다', async ({ page }) => {
    await open(page, 'small-font');
    expect(await run(page, [exemption()])).toEqual([]);
  });

  test('종류나 선택자가 맞지 않으면 걸러내지 않고 쓰이지 않은 예외로 실패합니다', async ({
    page,
  }) => {
    await open(page, 'small-font');
    const wrongKind = await run(page, [exemption({ kind: 'overflow' })]);
    expect(wrongKind.map((f) => f.kind).sort()).toEqual(['small-font', 'unused-exemption']);
    const wrongSelector = await run(page, [exemption({ selector: 'section' })]);
    expect(wrongSelector.map((f) => f.kind).sort()).toEqual(['small-font', 'unused-exemption']);
  });

  test('적용되지 않는 변형에서는 예외가 없는 것과 같습니다', async ({ page }) => {
    await open(page, 'small-font');
    const found = await run(page, [exemption()], '1280x900');
    expect(found.map((f) => f.kind)).toEqual(['small-font']);
  });

  test('쓰이지 않은 예외는 실패로 만듭니다', async ({ page }) => {
    await open(page, 'clean');
    const found = await run(page, [exemption()]);
    expect(found.map((f) => f.kind)).toEqual(['unused-exemption']);
  });
});
