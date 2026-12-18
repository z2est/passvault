// 화면 비교의 화소 비교가 토큰 색 차이를 세는지 봅니다. 토큰 하나로 칠한 두 화면을 같은 방법으로
// 비교해, 색이 다르면 0%가 아니고(차이 이미지도 생김) 같으면 0%여야 합니다. 허용치(PIXEL_THRESHOLD)가 느슨해져
// 토큰을 잘못 고른 구현이 0%로 기록되는 일을 막습니다. 비교는 records/에 쓰지 않습니다.
import { measureDiff } from '../support/compare';
import { expect, test } from '../support/fixtures';

const PAIRS = [
  { theme: 'dark', a: '--bg', b: '--panel' },
  { theme: 'dark', a: '--text', b: '--text-2' },
  { theme: 'dark', a: '--line', b: '--line-2' },
  { theme: 'light', a: '--text', b: '--text-2' },
  { theme: 'light', a: '--bg', b: '--panel' },
  { theme: 'light', a: '--warn', b: '--danger' },
] as const;

test.use({ viewport: { width: 200, height: 100 } });

for (const { theme, a, b } of PAIRS) {
  test.describe(`${theme} ${a} ↔ ${b}`, () => {
    test.use({ colorScheme: theme });

    test('색이 다르면 0%가 아닙니다', async ({ page, context }, testInfo) => {
      const other = await context.newPage();
      await Promise.all([
        other.goto(`/tests/harness/solid.html?token=${a}`),
        page.goto(`/tests/harness/solid.html?token=${b}`),
      ]);
      const name = `selftest-${theme}${a}${b}`;
      const record = await measureDiff({
        kind: 'component',
        name,
        designPage: other,
        implPage: page,
        testInfo,
      });
      expect(record.ratio).toBe(1);
    });
  });
}

test('같은 토큰은 0%입니다', async ({ page, context }, testInfo) => {
  const other = await context.newPage();
  await Promise.all([
    other.goto('/tests/harness/solid.html?token=--bg'),
    page.goto('/tests/harness/solid.html?token=--bg'),
  ]);
  const record = await measureDiff({
    kind: 'component',
    name: 'selftest-same',
    designPage: other,
    implPage: page,
    testInfo,
  });
  expect(record.ratio).toBe(0);
});
