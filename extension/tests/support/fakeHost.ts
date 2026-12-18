// 가짜 호스트입니다. Native Messaging 포트 대신 HostClient에 끼워 팝업의 모든 상태를 띄웁니다.
// 메시지 수준(Request → Response)에서 답하므로 HostClient의 응답 검증도 함께 지납니다.
// 예시 데이터에는 비밀값이 없습니다.
import type { LostReason, Transport } from '../../src/lib/host';
import type { Tabs } from '../../src/lib/tab';
import type {
  CopyField,
  CopyOk,
  ErrorBody,
  Item,
  OkBody,
  Request,
  Response,
  SearchOk,
  SiteOk,
  StatusOk,
} from '../../src/protocol.gen';

/** 가짜 호스트가 답할 내용입니다. 없는 칸은 그 요청에 `internal`로 답합니다. */
export interface Scenario {
  /** 이 값이 있으면 포트가 곧바로 끊깁니다(호스트를 찾지 못함 등). */
  lost?: LostReason;
  status?: StatusOk | ErrorBody;
  site?: SiteOk | ErrorBody;
  search?: (query: string) => SearchOk | ErrorBody;
  copy?: (id: string, field: CopyField) => CopyOk | ErrorBody;
  openApp?: ErrorBody;
}

/** 가짜 호스트가 받은 요청입니다(시험이 확인합니다). */
export type Received = Request['req'];

export function fakeTransport(scenario: Scenario, received: Received[] = []): Transport {
  let onMessage: ((message: unknown) => void) | undefined;
  let onDisconnect: ((reason: LostReason) => void) | undefined;

  const reply = (id: number, body: OkBody | ErrorBody): void => {
    const response: Response = 'code' in body ? { v: 1, id, err: body } : { v: 1, id, ok: body };
    // 응답은 다음 마이크로태스크에 보냅니다(실제 포트처럼 나중에 오되, 시험의 가짜 타이머와 무관하게).
    void Promise.resolve().then(() => onMessage?.(response));
  };

  const answer = (req: Request['req']): OkBody | ErrorBody | undefined => {
    switch (req.type) {
      case 'status':
        return scenario.status;
      case 'site':
        return scenario.site;
      case 'search':
        return scenario.search?.(req.query);
      case 'copy':
        return scenario.copy?.(req.id, req.field);
      case 'open_app':
        return scenario.openApp ?? { opened: true };
    }
  };

  return {
    post(message) {
      received.push(message.req);
      if (scenario.lost !== undefined) {
        const reason = scenario.lost;
        void Promise.resolve().then(() => onDisconnect?.(reason));
        return;
      }
      reply(message.id, answer(message.req) ?? { code: 'internal' });
    },
    onMessage(listener) {
      onMessage = listener;
    },
    onDisconnect(listener) {
      onDisconnect = listener;
    },
  };
}

export function fakeTabs(origin: string | null, reread: () => string | null = () => origin): Tabs {
  return {
    current: () => Promise.resolve({ tabId: 7, origin }),
    reread: () => Promise.resolve(reread()),
  };
}

// ---- 예시 데이터 --------------------------------------------------------------------------------------------

const id = (n: number) => n.toString(16).padStart(32, '0');
const BOTH = { username: true, password: true };

function login(
  n: number,
  title: string,
  username: string,
  saved: Item['saved'],
  match: Item['match'] = 'match',
  reason: Item['reason'] = null,
): Item {
  return { id: id(n), title, username, saved, match, reason, copy: BOTH };
}

const https = (host: string, registrable: string | null = host) =>
  ({ scheme: 'https', host, registrable, port: null }) as const;
const http = (host: string, registrable: string | null = host) =>
  ({ scheme: 'http', host, registrable, port: null }) as const;

const GITHUB = [
  login(1, 'GitHub', 'dev@example.com', https('github.com')),
  login(2, 'GitHub', 'ops@example.com', https('github.com')),
];

const example = (reason: Item['reason'], saved: Item['saved'] = https('example.com')) => [
  login(3, 'Example', 'dev@example.com', saved, 'mismatch', reason),
  login(
    4,
    'Example staging',
    'ops@example.com',
    https('staging.example.com', 'example.com'),
    'mismatch',
    reason,
  ),
];

const unlocked: StatusOk = { state: 'unlocked' };
const results = (items: Item[]) => () => ({ items, more: false });

/** 화면 ID마다 가짜 호스트와 탭입니다. 시험 화면은 ?case=<화면 ID>로 고릅니다. */
export const CASES: Record<string, { scenario: Scenario; origin: string | null }> = {
  'ext-popup': {
    origin: 'https://github.com',
    scenario: {
      status: unlocked,
      site: { site: https('github.com'), items: GITHUB, more: false },
      copy: () => ({ result: 'copied', seconds: 27 }),
    },
  },
  'ext-search': {
    origin: 'https://examp1e.com',
    scenario: {
      status: unlocked,
      site: { site: https('examp1e.com'), items: [], more: false },
      search: results(example('site')),
      copy: () => ({ result: 'confirm_in_app' }),
    },
  },
  'ext-empty': {
    origin: 'https://xn--exmple-cua.com',
    scenario: {
      status: unlocked,
      site: { site: https('xn--exmple-cua.com'), items: [], more: false },
    },
  },
  'ext-unsupported': {
    origin: null,
    scenario: { status: unlocked, site: { site: null, items: [], more: false } },
  },
  'ext-search-empty': {
    origin: 'https://github.com',
    scenario: {
      status: unlocked,
      site: { site: https('github.com'), items: GITHUB, more: false },
      search: results([]),
    },
  },
  'ext-search-scheme': {
    origin: 'http://example.com',
    scenario: {
      status: unlocked,
      site: { site: http('example.com'), items: [], more: false },
      search: results(example('scheme')),
    },
  },
  'ext-search-no-address': {
    origin: 'https://example.com',
    scenario: {
      status: unlocked,
      site: { site: https('example.com'), items: [], more: false },
      search: results([
        login(3, 'Example', 'dev@example.com', null, 'mismatch', 'no_address'),
        ...example('site').slice(1),
      ]),
    },
  },
  'ext-search-unsupported': {
    origin: null,
    scenario: {
      status: unlocked,
      site: { site: null, items: [], more: false },
      search: results(example('site')),
    },
  },
  'ext-locked': { origin: 'https://github.com', scenario: { status: { state: 'locked' } } },
  'ext-offline': { origin: 'https://github.com', scenario: { status: { code: 'app_offline' } } },
  'ext-disabled': { origin: 'https://github.com', scenario: { status: { state: 'disabled' } } },
  'ext-no-host': { origin: 'https://github.com', scenario: { lost: 'no_host' } },
  'ext-version': {
    origin: 'https://github.com',
    scenario: { status: { code: 'version_mismatch' } },
  },
};
