// 가짜 백엔드의 예시 볼트입니다(메인 화면).
// - 24개 항목: 로그인 11, 환경변수 6, 파일 4, 메모 3. 충돌 항목 하나(api-server / production의 API_KEY).
// - 목록의 시각("어제", "3일 전", "지난주", "11월 28일")은 FAKE_NOW(2026-12-10 목요일 10시, 기기 시간대) 기준입니다.
//   시각 테스트는 하네스가 화면의 시계를 FAKE_NOW로 고정합니다.
// - 예시 데이터에 실제 계정·비밀값을 쓰지 않습니다. 이메일은 dev@example.com, 비밀값은 test-secret-…처럼 누가 봐도
//   가짜인 값입니다. 충돌 값의 끝 네 글자는 4f2a, 9c71입니다.
// - 검색과 순위는 Rust(vault_view.rs)와 같은 규칙입니다(NFKC, 소문자, 제목 낱말 우선).
import type { EntryDetail, EntryKind, FieldView, ListItem } from '../../src/lib/ipc';

/** 화면 시계를 고정할 때 쓰는 "지금"입니다(밀리초). */
export const FAKE_NOW = new Date(2026, 11, 10, 10, 0, 0).getTime();

/** 자동 잠금 남은 시간 9:42에 맞춘 자동 잠금 시간(초)입니다. */
export const FAKE_AUTO_LOCK_SECS = 9 * 60 + 42;

/**
 * 예시 볼트의 종류입니다. sample은 예시 24개, empty는 빈 볼트, revived는 제목 없이 살아난 항목을 더한 볼트,
 * text-conflict는 아이디가 두 기기에서 따로 고쳐진 로그인(공개 칸 충돌)을 맨 앞에 더한 볼트입니다.
 */
export type VaultScenario = 'sample' | 'empty' | 'revived' | 'text-conflict' | `large-${number}`;
export const VAULT_SCENARIOS: readonly VaultScenario[] = [
  'sample',
  'empty',
  'revived',
  'text-conflict',
];

/** large-<개수>(예: large-20000)는 예시 항목 대신 로그인·환경변수·파일·메모를 돌려 가며 만든 큰 볼트입니다(목록 가상화 측정). */
const LARGE = /^large-([1-9][0-9]{0,5})$/;

export function isVaultScenario(value: unknown): value is VaultScenario {
  return VAULT_SCENARIOS.includes(value as VaultScenario) || LARGE.test(String(value));
}

/** 충돌 값의 끝 네 글자를 보이는 최소 길이(Rust vault_view::TAIL_MIN_CHARS)입니다. */
const TAIL_MIN_CHARS = 8;

const at = (month: number, day: number, hour = 15) =>
  Math.floor(new Date(2026, month - 1, day, hour).getTime() / 1000);

/** 기기 두 대의 설치 ID입니다(충돌 값). */
const MACBOOK = 'a1'.repeat(16);
const IPHONE = 'b2'.repeat(16);

interface Sample {
  kind: EntryKind;
  title: string | { ko: string; en: string } | null;
  updatedAt: number;
  username?: string;
  url?: string;
  fileName?: string;
  fileSize?: string;
  tags?: string[];
  /** 로그인 비밀번호입니다. */
  password?: string;
  /** 로그인 메모, 메모 항목의 본문입니다. */
  notes?: string;
  /** 공개 칸 충돌(칸 이름 → 기기별 값)입니다. 상세의 "이 값 사용" 줄을 봅니다. */
  textConflict?: [string, { install: string; counter: number; value: string; updatedAt: number }[]];
  /** 환경변수(이름 순서대로)입니다. 값이 배열이면 충돌입니다. */
  env?: [
    string,
    string | { install: string; counter: number; value: string; updatedAt: number }[],
  ][];
}

const envVars = (names: string[]) =>
  names.map(
    (name, n) => [name, `test-secret-${String(n + 1).padStart(4, '0')}`] as [string, string],
  );

/** 목록의 순서(최근 수정순)입니다. */
const SAMPLES: Sample[] = [
  {
    kind: 'env',
    title: 'api-server / production',
    updatedAt: at(12, 9),
    tags: ['infra', 'work'],
    env: [
      ['DATABASE_URL', 'test-secret-0001'],
      [
        'API_KEY',
        [
          { install: MACBOOK, counter: 41, value: 'test-api-key-4f2a', updatedAt: at(12, 8) },
          { install: IPHONE, counter: 17, value: 'test-api-key-9c71', updatedAt: at(12, 9) },
        ],
      ],
      ['REDIS_URL', 'test-secret-0003'],
      ['JWT_SECRET', 'test-secret-0004'],
      ['SENTRY_DSN', 'test-secret-0005'],
      ['STRIPE_WEBHOOK_SECRET', 'test-secret-0006'],
    ],
  },
  {
    kind: 'login',
    title: 'GitHub',
    updatedAt: at(12, 7),
    username: 'dev@example.com',
    url: 'github.com',
    tags: ['infra', 'work'],
    password: 'test-secret-0001',
    notes: 'test-note-0001',
  },
  {
    kind: 'file',
    title: 'gcp-service-account.json',
    updatedAt: at(12, 2),
    fileName: 'gcp-service-account.json',
    fileSize: '2355',
    tags: ['infra'],
  },
  {
    kind: 'login',
    title: 'Vercel',
    updatedAt: at(12, 1),
    username: 'team-admin',
    password: 'test-secret-0002',
  },
  {
    kind: 'env',
    title: 'web / staging',
    updatedAt: at(11, 28),
    tags: ['work'],
    env: envVars([
      'DATABASE_URL',
      'REDIS_URL',
      'JWT_SECRET',
      'SENTRY_DSN',
      'SESSION_SECRET',
      'SMTP_PASSWORD',
      'S3_BUCKET',
      'S3_ACCESS_KEY',
      'S3_SECRET_KEY',
      'COOKIE_DOMAIN',
      'LOG_LEVEL',
    ]),
  },
  {
    kind: 'note',
    title: { ko: '공유기 관리자', en: 'Router admin' },
    updatedAt: at(11, 20),
    tags: ['personal'],
    notes: 'test-note-0002',
  },
  {
    kind: 'login',
    title: 'Supabase',
    updatedAt: at(11, 12),
    username: 'dev@example.com',
    password: 'test-secret-0003',
  },
  {
    kind: 'file',
    title: 'apple-distribution.p12',
    updatedAt: at(10, 30),
    fileName: 'apple-distribution.p12',
    fileSize: '3174',
  },
  // 목록 아래(스크롤)의 항목입니다. 빠른 검색의 "api" 결과(Stripe API, api-server, openapi-spec.json)
  // 밖에서는 공개 정보에 "api"가 들어가지 않게 둡니다.
  {
    kind: 'login',
    title: 'Stripe API',
    updatedAt: at(10, 21),
    username: 'dev@example.com',
    password: 'test-secret-0004',
    tags: ['work'],
  },
  {
    kind: 'login',
    title: 'Cloudflare',
    updatedAt: at(10, 14),
    username: 'dev@example.com',
    password: 'test-secret-0005',
  },
  {
    kind: 'login',
    title: 'Docker Hub',
    updatedAt: at(10, 3),
    username: 'dev',
    password: 'test-secret-0006',
  },
  {
    kind: 'login',
    title: 'npm',
    updatedAt: at(9, 25),
    username: 'dev',
    password: 'test-secret-0007',
  },
  {
    kind: 'file',
    title: 'openapi-spec.json',
    updatedAt: at(9, 18),
    fileName: 'openapi-spec.json',
    fileSize: '14336',
    tags: ['work'],
  },
  {
    kind: 'login',
    title: 'Figma',
    updatedAt: at(9, 9),
    username: 'dev@example.com',
    password: 'test-secret-0008',
  },
  {
    kind: 'env',
    title: 'worker / production',
    updatedAt: at(8, 30),
    env: envVars(['QUEUE_URL', 'WORKER_TOKEN']),
  },
  {
    kind: 'login',
    title: 'Linear',
    updatedAt: at(8, 21),
    username: 'dev@example.com',
    password: 'test-secret-0009',
  },
  {
    kind: 'env',
    title: 'worker / staging',
    updatedAt: at(8, 12),
    env: envVars(['QUEUE_URL', 'WORKER_TOKEN']),
  },
  {
    kind: 'note',
    title: { ko: '손님용 Wi-Fi', en: 'Guest Wi-Fi' },
    updatedAt: at(7, 30),
    tags: ['personal'],
    notes: 'test-note-0003',
  },
  {
    kind: 'login',
    title: 'Notion',
    updatedAt: at(7, 18),
    username: 'dev@example.com',
    password: 'test-secret-0010',
  },
  { kind: 'env', title: 'local / dev', updatedAt: at(7, 2), env: envVars(['DATABASE_URL']) },
  {
    kind: 'file',
    title: 'id_ed25519.pub',
    updatedAt: at(6, 20),
    fileName: 'id_ed25519.pub',
    fileSize: '96',
  },
  {
    kind: 'login',
    title: 'Sentry',
    updatedAt: at(6, 3),
    username: 'dev@example.com',
    password: 'test-secret-0011',
  },
  { kind: 'env', title: 'ci / runner', updatedAt: at(5, 15), env: envVars(['DEPLOY_TOKEN']) },
  {
    kind: 'note',
    title: { ko: '서버 메모', en: 'Server notes' },
    updatedAt: at(4, 2),
    notes: 'test-note-0004',
  },
];

/** 두 기기에서 아이디를 따로 고친 로그인입니다(공개 칸 충돌). */
const TEXT_CONFLICT: Sample = {
  kind: 'login',
  title: 'Netlify',
  updatedAt: at(12, 10, 9),
  url: 'netlify.com',
  password: 'test-secret-0007',
  textConflict: [
    'username',
    [
      { install: MACBOOK, counter: 12, value: 'dev@example.com', updatedAt: at(12, 8) },
      { install: IPHONE, counter: 9, value: 'ops@example.com', updatedAt: at(12, 9) },
    ],
  ],
};

/** 삭제와 동시에 아이디를 고쳐 제목 없이 살아난 로그인입니다. */
const REVIVED: Sample = {
  kind: 'login',
  title: null,
  updatedAt: at(12, 10, 9),
  username: 'team-admin',
};

export interface FakeEntry {
  item: ListItem;
  detail: EntryDetail;
  /** 칸 경로(`/`로 이음) → 비밀값입니다. 충돌하지 않은 비밀 칸만 있습니다. */
  secrets: Map<string, string>;
}

export function hexId(n: number): string {
  return n.toString(16).padStart(32, '0');
}

function build(sample: Sample, n: number, locale: 'ko' | 'en'): FakeEntry {
  const title =
    sample.title === null || typeof sample.title === 'string' ? sample.title : sample.title[locale];
  const id = hexId(n + 1);
  const fields: FieldView[] = [];
  const secrets = new Map<string, string>();
  const text = (name: string, value: string | undefined) => {
    if (value !== undefined) {
      fields.push({ class: 'text', path: [name], values: [value], conflict: null });
    }
  };
  const secret = (path: string[], value: string | undefined) => {
    if (value === undefined) return;
    fields.push({ class: 'secret', path, conflict: null });
    secrets.set(path.join('/'), value);
  };
  // Rust는 칸을 경로 순(env < file < file_name < … < username)으로 돌려줍니다.
  for (const [name, value] of [...(sample.env ?? [])].sort(([a], [b]) => (a < b ? -1 : 1))) {
    if (typeof value === 'string') {
      secret(['env', name], value);
    } else {
      fields.push({
        class: 'secret',
        path: ['env', name],
        conflict: value.map(({ install, counter, value: full, updatedAt }) => ({
          install,
          counter,
          tail: [...full].length < TAIL_MIN_CHARS ? '' : [...full].slice(-4).join(''),
          updatedAt,
        })),
      });
    }
  }
  if (sample.kind === 'file') fields.push({ class: 'file', path: ['file'], unreadable: false });
  text('file_name', sample.fileName);
  text('file_size', sample.fileSize);
  secret(['notes'], sample.notes);
  secret(['password'], sample.password);
  text('title', title ?? undefined);
  text('url', sample.url);
  text('username', sample.username);
  if (sample.textConflict !== undefined) {
    const [name, values] = sample.textConflict;
    fields.push({
      class: 'text',
      path: [name],
      values: values.map((v) => v.value),
      conflict: values,
    });
    fields.sort((a, b) => (a.path.join('/') < b.path.join('/') ? -1 : 1));
  }
  const tags = [...(sample.tags ?? [])].sort();
  const conflict =
    (sample.env ?? []).some(([, value]) => typeof value !== 'string') ||
    sample.textConflict !== undefined;
  return {
    item: {
      id,
      kind: sample.kind,
      title,
      username: sample.username ?? sample.textConflict?.[1][0]?.value ?? null,
      url: sample.url ?? null,
      fileName: sample.fileName ?? null,
      fileSize: sample.fileSize ?? null,
      envCount: sample.env?.length ?? 0,
      tags,
      updatedAt: sample.updatedAt,
      conflict,
    },
    detail: {
      id,
      kind: sample.kind,
      title,
      fileName: sample.fileName ?? null,
      updatedAt: sample.updatedAt,
      tags,
      conflict,
      fields,
    },
    secrets,
  };
}

/** 큰 볼트의 항목입니다. 수정 시각은 한 시간씩 거슬러 올라가 목록이 최근 수정순입니다. 비밀값은 test-secret-…입니다. */
function largeSamples(count: number): Sample[] {
  const kinds: EntryKind[] = ['login', 'env', 'file', 'note'];
  const top = at(12, 9);
  return Array.from({ length: count }, (_, n) => {
    const kind = kinds[n % kinds.length] ?? 'login';
    const title = `item ${String(n).padStart(5, '0')}`;
    const updatedAt = top - n * 3600;
    switch (kind) {
      case 'login':
        return {
          kind,
          title,
          updatedAt,
          username: 'dev@example.com',
          url: 'https://example.com',
          password: 'test-secret-0001',
          tags: ['work'],
        };
      case 'env':
        return {
          kind,
          title,
          updatedAt,
          env: envVars(['DATABASE_URL', 'API_KEY']),
          tags: ['infra'],
        };
      case 'file':
        return { kind, title, updatedAt, fileName: `${title}.json`, fileSize: '2.3 KB' };
      default:
        return { kind, title, updatedAt, notes: 'test-secret-0001' };
    }
  });
}

/** 예시 볼트를 만듭니다. 목록은 최근 수정순입니다. */
export function fakeVault(scenario: VaultScenario, locale: 'ko' | 'en'): FakeEntry[] {
  if (scenario === 'empty') return [];
  const large = LARGE.exec(scenario);
  if (large !== null)
    return largeSamples(Number(large[1])).map((sample, n) => build(sample, n, locale));
  const samples =
    scenario === 'revived'
      ? [REVIVED, ...SAMPLES]
      : scenario === 'text-conflict'
        ? [TEXT_CONFLICT, ...SAMPLES]
        : SAMPLES;
  return samples.map((sample, n) => build(sample, n, locale));
}

const normalize = (text: string) => text.normalize('NFKC').toLowerCase();

/** Rust vault_view::rank와 같은 순위입니다. 맞지 않으면 undefined입니다. */
function rank(entry: FakeEntry, needle: string): number | undefined {
  const { item, detail } = entry;
  if (item.title !== null) {
    const title = normalize(item.title);
    const words = title.split(/\s+/).filter((word) => word !== '');
    if (words.includes(needle)) return 0;
    if (words.some((word) => word.startsWith(needle))) return 1;
    if (title.includes(needle)) return 2;
  }
  const publicTexts = [
    ...item.tags,
    ...detail.fields.flatMap((field) =>
      field.class === 'text' ? field.values : field.path[0] === 'env' ? [field.path[1] ?? ''] : [],
    ),
  ];
  return publicTexts.some((value) => normalize(value).includes(needle)) ? 3 : undefined;
}

/** 공개 정보에서 찾습니다(Rust vault_view::search와 같은 규칙). */
export function fakeSearch(entries: FakeEntry[], query: string): string[] {
  const needle = normalize(query.trim());
  if (needle === '') return entries.map((entry) => entry.item.id);
  return entries
    .map((entry) => ({ id: entry.item.id, rank: rank(entry, needle) }))
    .filter((hit): hit is { id: string; rank: number } => hit.rank !== undefined)
    .sort((a, b) => a.rank - b.rank)
    .map((hit) => hit.id);
}
