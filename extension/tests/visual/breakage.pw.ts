// 확장 팝업의 깨짐 검사입니다. 팝업은 360×520 고정이라 화면 크기 구간 규칙 밖이고
// 이 한 크기를 1배·2배 화면과 글자 배율 2로 봅니다. 찾으면 실패입니다.
// - 가로 넘침, 잘린 문구, 12px 미만 글자, 흐린 이미지를 찾습니다(app/tests/support/breakage.ts).
// - 44px 누름 영역은 보지 않습니다. 팝업은 데스크톱 Chrome에서 마우스로 쓰고, 작은 버튼은 34px입니다
//   (control-desk, 앱의 넓음 구간과 같은 기준).
import {
  applyTextScale,
  defaultOptions,
  scanPage,
  type Finding,
} from '../../../app/tests/support/breakage';
import { settle } from '../../../app/tests/support/compare';
import { expect, test } from '../../../app/tests/support/fixtures';
import { LANGS, openPopup, POPUP_SIZE, SCREENS, THEMES } from '../support/screens';

// 글자 크기 기준은 앱과 같고(defaultOptions), 누름 영역 검사만 끕니다.
const OPTIONS = { ...defaultOptions(POPUP_SIZE.width), checkTargets: false };

function format(findings: Finding[]): string {
  return findings.map((f) => `[${f.kind}] ${f.where}: ${f.detail}`).join('\n');
}

for (const screen of SCREENS) {
  for (const theme of THEMES) {
    for (const { lang, locale } of LANGS) {
      test.describe(`깨짐 검사 ${screen.id}-${theme}-${lang}`, () => {
        test.use({ colorScheme: theme, locale, viewport: POPUP_SIZE });

        test('360x520', async ({ page }) => {
          await openPopup(page, screen);
          const findings = await scanPage(page, OPTIONS);
          expect(findings, format(findings)).toEqual([]);
        });

        test('글자 배율 2', async ({ page }) => {
          await openPopup(page, screen);
          await applyTextScale(page, 2);
          await settle(page);
          const findings = await scanPage(page, { ...OPTIONS, minFont: 0 });
          expect(findings, format(findings)).toEqual([]);
        });

        test.describe('2배 화면', () => {
          test.use({ deviceScaleFactor: 2 });
          test('360x520-2x', async ({ page }) => {
            await openPopup(page, screen);
            const findings = await scanPage(page, OPTIONS);
            expect(findings, format(findings)).toEqual([]);
          });
        });
      });
    }
  }
}
