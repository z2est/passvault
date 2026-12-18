// 테스트는 네트워크를 쓰지 않습니다. 외부 요청은 막아 기록하고, 기록이 남으면 test 픽스처가 테스트를
// 실패로 만듭니다.
import { expect, test } from '../support/fixtures';

test('가로채지 못한 외부 요청은 막고 기록합니다', async ({ page, network }) => {
  await page.goto('/tests/harness/broken.html?case=network');
  await expect.poll(() => network.blocked.length).toBe(1);
  expect(network.blocked[0]).toBe('https://example.com/passvault-network-probe');
  // 이 시험에서는 막은 것이 맞으므로 비웁니다. 비우지 않으면 test 픽스처가 이 테스트를 실패로 만듭니다.
  network.blocked.length = 0;
});

test('가로채지 못한 WebSocket도 막고 기록합니다', async ({ page, network }) => {
  await page.goto('/tests/harness/broken.html?case=websocket');
  await expect.poll(() => network.blocked.length).toBe(1);
  expect(network.blocked[0]).toContain('ws-probe.invalid');
  network.blocked.length = 0;
});

test('개발 서버의 HMR WebSocket은 막지 않습니다', async ({ page, network }) => {
  const opened = page.waitForEvent('websocket');
  await page.goto('/tests/harness/broken.html?case=clean');
  expect((await opened).url()).toContain('127.0.0.1');
  expect(network.blocked).toEqual([]);
});
