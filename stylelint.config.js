// 토큰 밖 값을 막습니다. 색은 var(--토큰)만 씁니다.
// ui/src와 app/src의 .css와 .svelte의 <style>을 검사합니다(.svelte는 postcss-html로 읽습니다).

import { readFileSync } from 'node:fs';

// 글자 크기는 design/tokens.json의 글자 스타일에 있는 값만 받습니다.
// tokens.json이 유일한 출처이므로 목록을 여기에 옮겨 적지 않고 읽어 옵니다.
const tokens = JSON.parse(readFileSync(new URL('design/tokens.json', import.meta.url), 'utf8'));
const fontSizes = [
  ...new Set(tokens.type.groups.flatMap((group) => group.styles.map((style) => style.fontSize))),
];
if (fontSizes.length === 0 || !fontSizes.every((size) => /^\d+px$/.test(size))) {
  throw new Error('design/tokens.json에서 글자 크기를 읽지 못했습니다');
}

/** @type {import('stylelint').Config} */
export default {
  overrides: [{ files: ['**/*.svelte'], customSyntax: 'postcss-html' }],
  rules: {
    // 색: 16진, 이름 있는 색, 색 함수
    'color-no-hex': true,
    'color-named': 'never',
    'function-disallowed-list': [
      'rgb',
      'rgba',
      'hsl',
      'hsla',
      'hwb',
      'lab',
      'lch',
      'oklab',
      'oklch',
      'color',
      'color-mix',
      // 그라데이션과 그림자: 브랜드는 오브 하나이고 그림자를 쓰지 않습니다
      'linear-gradient',
      'radial-gradient',
      'conic-gradient',
      'repeating-linear-gradient',
      'repeating-radial-gradient',
      'repeating-conic-gradient',
      'drop-shadow',
    ],
    'declaration-property-value-allowed-list': {
      // 그림자 토큰이 없으므로 none과 토큰만 받습니다.
      '/^(box|text)-shadow$/': ['none', /^var\(--[a-z0-9-]+\)$/],
      'font-size': ['inherit', ...fontSizes],
      // font 줄임 속성으로는 크기 검사를 피할 수 있어 inherit만 받습니다. 크기는 font-size로 적습니다.
      font: ['inherit'],
    },
  },
};
