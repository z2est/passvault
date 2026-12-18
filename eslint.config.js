import js from '@eslint/js';
import svelte from 'eslint-plugin-svelte';
import globals from 'globals';
import ts from 'typescript-eslint';

export default ts.config(
  {
    ignores: ['**/dist/', 'target/', 'app/src-tauri/gen/', 'design/'],
  },
  js.configs.recommended,
  ...ts.configs.strict,
  ...svelte.configs.recommended,
  {
    languageOptions: { globals: { ...globals.browser } },
  },
  {
    files: ['**/*.svelte', '**/*.svelte.ts'],
    languageOptions: { parserOptions: { parser: ts.parser } },
  },
  {
    files: ['scripts/**/*.mjs'],
    languageOptions: { globals: { ...globals.node } },
  },
  {
    // Playwright 설정과 시각 테스트의 지원 코드는 Node에서 돕니다(파일을 읽고 경로를 만듭니다).
    files: [
      'app/playwright.config.ts',
      'app/tests/support/**/*.ts',
      'app/tests/visual/**/*.{ts,mjs}',
    ],
    languageOptions: { globals: { ...globals.node } },
  },
);
