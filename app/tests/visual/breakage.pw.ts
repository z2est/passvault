// 깨짐 검사: 화면 ID마다 10개 크기와 네 조합에서 구현 화면을 열어
// 가로 넘침, 잘린 문구, 44px 미만 누름 영역(좁음·중간), 12px 미만 글자를 찾습니다. 하나라도 있으면 실패합니다.
// 390×844와 1280×900은 deviceScaleFactor 2와 글자 배율 2로도 봅니다.
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import type { Page } from '@playwright/test';
import { applyTextScale, findProblems, SIZES, type Finding } from '../support/breakage';
import { openScreen, settle } from '../support/compare';
import { expect, test } from '../support/fixtures';
import { VISUAL_OUT } from '../support/paths';
import { LANGS, SCREENS, THEMES, type ScreenCase } from '../support/screens';

const DOUBLE_SIZES = SIZES.filter((s) => s.width === 390 || s.width === 1280);

async function shot(page: Page, name: string, scale: 'css' | 'device'): Promise<void> {
  const dir = join(VISUAL_OUT, 'break');
  mkdirSync(dir, { recursive: true });
  await page.screenshot({ path: join(dir, `${name}.png`), scale });
}

function format(findings: Finding[]): string {
  return findings.map((f) => `[${f.kind}] ${f.where}: ${f.detail}`).join('\n');
}

/**
 * 화면을 열어 찾은 것(예외에 걸리지 않은 것과 쓰이지 않은 예외)을 스크린샷과 함께 확인합니다. variant는 크기
 * `1280x900`에 `-2x`·`-text2x`를 붙인 변형 이름이고, 스크린샷 이름과 예외의 when이 이 이름을 씁니다.
 * 2배 화면은 `scale: 'device'`로 저장해 파일의 화소가 실제 2배입니다(흐림을 눈으로 봅니다).
 */
async function check(
  page: Page,
  screen: ScreenCase,
  size: { width: number; height: number },
  variant: string,
  shotName: string,
  textScale?: number,
): Promise<void> {
  await openScreen(page, screen, size);
  if (textScale !== undefined) {
    await applyTextScale(page, textScale);
    await settle(page);
  }
  const findings = await findProblems(page, {
    width: size.width,
    variantKey: variant,
    exemptions: screen.exemptions ?? [],
    // 글자를 키운 뒤에는 12px 미만 검사가 뜻이 없습니다.
    ...(textScale === undefined ? {} : { minFont: 0 }),
  });
  await shot(page, shotName, variant.endsWith('-2x') ? 'device' : 'css');
  expect(findings, format(findings)).toEqual([]);
}

for (const screen of SCREENS.filter((s) => s.breakage !== false)) {
  for (const theme of THEMES) {
    for (const { lang, locale } of LANGS) {
      const base = (label: string) => `${screen.id}-${label}-${theme}-${lang}`;

      test.describe(`깨짐 검사 ${screen.id}-${theme}-${lang}`, () => {
        test.use({ colorScheme: theme, locale });

        for (const size of SIZES) {
          const label = `${size.width}x${size.height}`;
          test(`${label} ${size.name}`, ({ page }) =>
            check(page, screen, size, label, base(label)));
        }

        for (const size of DOUBLE_SIZES) {
          const label = `${size.width}x${size.height}`;
          test.describe(`${label} 2배 화면`, () => {
            test.use({ deviceScaleFactor: 2 });
            test('2배 화면', ({ page }) =>
              check(page, screen, size, `${label}-2x`, `${base(label)}-2x`));
          });
          test(`${label} 글자 배율 2`, ({ page }) =>
            check(page, screen, size, `${label}-text2x`, `${base(label)}-text2x`, 2));
        }
      });
    }
  }
}
