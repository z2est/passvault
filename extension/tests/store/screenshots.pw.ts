// 크롬 웹 스토어 스크린샷을 만듭니다. 테스트가 아니라 만들기 도구입니다. 시각 테스트와
// 같은 시험 화면(가짜 호스트, 가짜 데이터)을 열고, 팝업을 1280×800 가운데에 놓아 PNG로 씁니다.
// - 팝업을 화면 배율 1.25로 찍어 그대로 (415, 75)에 놓고(늘린 그림이 아님), 바탕은 --panel 한 색, 테두리는
//   --line-3 1px, 모서리는 --radius-xl입니다. 그림자와 설명 문구는 넣지 않습니다.
// - 결과: PASSVAULT_STORE_OUT(기본 target/store-screenshots)/<언어>/<순서>-<화면 ID>-<테마>.png. 커밋하지 않습니다.
// 실행: pnpm --filter @passvault/extension store:screenshots
import { mkdirSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { test } from '../../../app/tests/support/fixtures';
import { LANGS, openPopup, POPUP_SIZE, SCREENS, THEMES } from '../support/screens';

/** 웹 스토어 스크린샷 크기입니다(1280×800 권장, 640×400도 받음). */
const STORE_SIZE = { width: 1280, height: 800 };
/** 팝업(360×520)을 찍는 화면 배율입니다. 450×650이 되어 1280×800 가운데 (415, 75)에 놓입니다. */
const STORE_SCALE = 1.25;
/** 올릴 화면과 순서입니다. 이 사이트 항목(복사 뒤), 맞지 않는 사이트의 검색 경고, 앱 확인 안내, 잠김. */
const STORE_SCREENS = ['ext-popup', 'ext-search', 'ext-confirm', 'ext-locked'];

const OUT =
  process.env['PASSVAULT_STORE_OUT'] ??
  fileURLToPath(new URL('../../../target/store-screenshots', import.meta.url));

STORE_SCREENS.forEach((id, index) => {
  const screen = SCREENS.find((s) => s.id === id);
  if (screen === undefined) throw new Error(`unknown screen: ${id}`);
  for (const theme of THEMES) {
    for (const { lang, locale } of LANGS) {
      const name = `${index + 1}-${id}-${theme}`;
      test(`${lang}/${name}`, async ({ browser }) => {
        const popupContext = await browser.newContext({
          colorScheme: theme,
          locale,
          viewport: POPUP_SIZE,
          deviceScaleFactor: STORE_SCALE,
          reducedMotion: 'reduce',
        });
        const page = await popupContext.newPage();
        await openPopup(page, screen);
        const popup = await page.screenshot({
          scale: 'device',
          animations: 'disabled',
          caret: 'hide',
        });
        const [panel, line, radius] = await page.evaluate(() => {
          const style = getComputedStyle(document.documentElement);
          return ['--panel', '--line-3', '--radius-xl'].map((name) => style.getPropertyValue(name));
        });
        await popupContext.close();

        const stageContext = await browser.newContext({
          viewport: STORE_SIZE,
          deviceScaleFactor: 1,
        });
        const stage = await stageContext.newPage();
        const width = POPUP_SIZE.width * STORE_SCALE;
        const height = POPUP_SIZE.height * STORE_SCALE;
        const left = (STORE_SIZE.width - width) / 2;
        const top = (STORE_SIZE.height - height) / 2;
        // 찍은 팝업을 data: 주소로 붙입니다(외부 요청 없음). 테두리는 팝업 안쪽 1px에 그립니다.
        await stage.setContent(
          `<body style="margin:0;background:${panel}">` +
            `<div style="position:absolute;left:${left}px;top:${top}px;width:${width}px;height:${height}px;` +
            `overflow:hidden;border-radius:${radius};outline:1px solid ${line};outline-offset:-1px">` +
            `<img width="${width}" height="${height}" style="display:block" ` +
            `src="data:image/png;base64,${popup.toString('base64')}"></div></body>`,
        );
        await stage.locator('img').evaluate((img: HTMLImageElement) => img.decode());
        const shot = await stage.screenshot({ type: 'png' });
        await stageContext.close();

        mkdirSync(`${OUT}/${lang}`, { recursive: true });
        writeFileSync(`${OUT}/${lang}/${name}.png`, shot);
      });
    }
  }
});
