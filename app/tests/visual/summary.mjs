// 화면 비교 결과(records/*.json)를 차이 비율 순으로 표로 찍습니다. 2%를 넘는 조합에는 표시를 답니다.
// 사용: pnpm --filter @passvault/app test:visual:summary   (PASSVAULT_VISUAL_OUT으로 폴더를 바꿉니다)
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const out =
  process.env.PASSVAULT_VISUAL_OUT ??
  fileURLToPath(new URL('../../test-results/visual', import.meta.url));
const dir = join(out, 'records');
const records = readdirSync(dir)
  .filter((file) => file.endsWith('.json'))
  .map((file) => JSON.parse(readFileSync(join(dir, file), 'utf8')))
  .sort((a, b) => b.ratio - a.ratio);

console.log('| 이름 | 종류 | 크기 | 차이 비율 | 다른 화소 | |');
console.log('|---|---|---|---|---|---|');
for (const r of records) {
  const flag = r.sizeMismatch ? '크기 다름' : r.ratio > 0.02 ? '2% 초과' : '';
  console.log(
    `| ${r.name} | ${r.kind} | ${r.width}×${r.height} | ${(r.ratio * 100).toFixed(2)}% | ${r.diffPixels} | ${flag} |`,
  );
}
