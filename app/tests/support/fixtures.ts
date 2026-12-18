// 모든 시각 테스트가 쓰는 test입니다. 네트워크 지킴이를 자동으로 켜고, 막은 요청이 있으면 테스트를 실패로 만듭니다.
import { expect, test as base } from '@playwright/test';
import { guardNetwork, type NetworkGuard } from './network';

export const test = base.extend<{ network: NetworkGuard }>({
  network: [
    async ({ context, baseURL }, use) => {
      const guard = await guardNetwork(context, new URL(baseURL ?? 'http://127.0.0.1').origin);
      await use(guard);
      expect(guard.blocked, '가로채지 못한 외부 요청이 있습니다').toEqual([]);
    },
    { auto: true },
  ],
});

export { expect };
