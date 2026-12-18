#!/usr/bin/env node
// 문구 검사.
// ui/src/i18n/의 TypeScript 파일에서 문자열만 꺼내 해요체 어미와 금지 기호를 찾습니다.
// 하나라도 찾으면 위치와 함께 적고 1로 끝납니다. 사용: node scripts/check-copy.mjs
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const root = fileURLToPath(new URL('..', import.meta.url));
const dir = join(root, 'ui/src/i18n');

// 느낌표, 이모지, 문자 기호(+, 화살표, 체크 표시). 기호가 필요하면 Icon을 씁니다.
const SYMBOLS = [
  [/!/u, '느낌표'],
  [/\p{Extended_Pictographic}/u, '이모지'],
  [/\+/u, '+ 기호'],
  [/[←-⇿⟰-⟿⤀-⥿]/u, '화살표 기호'],
  [/[✓-✘]/u, '체크 기호'],
];

// 해요체 어미: 낱말 끝의 "요", "죠". 낱말 자체가 "요"로 끝나는 명사는 뺍니다.
const NOUNS_ENDING_IN_YO = ['필요', '중요', '주요', '개요', '수요', '강요', '소요'];
const HANGUL_WORD = /[가-힣]+/g;

function haeyoEndings(text) {
  return [...text.matchAll(HANGUL_WORD)]
    .map(([word]) => word)
    .filter((word) => /[요죠]$/.test(word))
    .filter((word) => !NOUNS_ENDING_IN_YO.some((noun) => word.endsWith(noun)));
}

function* strings(file) {
  const source = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest);
  const visit = function* (node) {
    if (
      ts.isStringLiteral(node) ||
      ts.isNoSubstitutionTemplateLiteral(node) ||
      ts.isTemplateHead(node) ||
      ts.isTemplateMiddle(node) ||
      ts.isTemplateTail(node)
    ) {
      const { line } = source.getLineAndCharacterOfPosition(node.getStart(source));
      yield { line: line + 1, text: node.text };
    }
    for (const child of node.getChildren(source)) yield* visit(child);
  };
  yield* visit(source);
}

const files = readdirSync(dir)
  .filter((name) => name.endsWith('.ts') && !name.endsWith('.test.ts'))
  .map((name) => join(dir, name));

let problems = 0;
for (const file of files) {
  for (const { line, text } of strings(file)) {
    const where = `${relative(root, file)}:${line}`;
    for (const [pattern, what] of SYMBOLS) {
      if (pattern.test(text)) {
        console.error(`${where}: ${what}를 쓰지 않습니다: ${JSON.stringify(text)}`);
        problems += 1;
      }
    }
    for (const word of haeyoEndings(text)) {
      console.error(`${where}: 해요체 "${word}" 대신 합니다체로 씁니다: ${JSON.stringify(text)}`);
      problems += 1;
    }
  }
}

if (problems > 0) {
  console.error(`문구 검사: ${problems}건`);
  process.exit(1);
}
console.log(`문구 검사: ${files.length}개 파일, 문제 없음`);
