// 테스트가 쓰는 경로입니다. Playwright 설정과 테스트가 함께 읽으므로 Node 모듈만 씁니다.
import { fileURLToPath } from 'node:url';

const here = (relative: string): string => fileURLToPath(new URL(relative, import.meta.url));

export const DESIGN_DIR = here('../../../design');
export const FONT_PACKAGES_DIR = here('../../../ui/node_modules/@fontsource');
export const FONTS_CSS = here('../../../ui/src/fonts.css');

/**
 * 대조 결과가 쌓이는 폴더입니다(커밋하지 않습니다). PASSVAULT_VISUAL_OUT으로 바꿉니다.
 * 기준 이미지는 baseline/, 구현은 impl/, 차이는 diff/, 차이 비율 기록은 records/에 둡니다.
 */
export const VISUAL_OUT =
  process.env['PASSVAULT_VISUAL_OUT'] ??
  fileURLToPath(new URL('../../test-results/visual', import.meta.url));
