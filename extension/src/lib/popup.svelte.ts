// 팝업의 상태와 흐름입니다. 화면 컴포넌트는 이 상태만 그리고,
// 판단(매칭, 복사 확인)은 앱이 합니다. 팝업이 닫히면 이 객체도 버려지고 아무것도 남지 않습니다.
import type { Messages } from '@passvault/ui';
import {
  MAX_QUERY_CHARS,
  type CopyField,
  type ErrorBody,
  type Item,
  type Site,
} from '../protocol.gen';
import type { HostClient, LostReason, Reply } from './host';
import type { TabInfo, Tabs } from './tab';

/** 볼트를 읽을 수 없는 상태의 오브 화면입니다. */
export type OrbKind = 'locked' | 'offline' | 'disabled' | 'noHost' | 'version';

/** 초가 들어가지 않는 상태 줄입니다. 이름이 문구 키(`ext.status.*`)와 같습니다. */
export type PlainStatus = Exclude<
  keyof Messages['ext']['status'],
  'copiedUsername' | 'copiedPassword' | 'rateLimited'
>;

/** 맨 아래 상태 줄입니다. 초가 들어가는 둘은 마감 시각(ms)을 담고 화면이 남은 초를 셉니다. */
export type StatusLine =
  | { kind: 'copied'; field: CopyField; until: number }
  | { kind: 'rateLimited'; until: number }
  | { kind: PlainStatus };

/** 시각입니다. 시험 화면은 고정한 시각을 넘겨 남은 초가 바뀌지 않게 합니다. */
export interface Clock {
  now(): number;
}

/** 검색어 입력을 멈춘 뒤 검색을 보내기까지의 시간입니다. */
export const SEARCH_DELAY_MS = 150;
/** "앱 열기" 뒤 상태를 다시 묻는 간격과 상한입니다. */
const OPEN_POLL_MS = 2_000;
const OPEN_POLL_LIMIT_MS = 30_000;
/** 검색어 길이 상한입니다(Rust `MAX_QUERY_CHARS`). 입력 칸이 더 받지 않습니다. */
export const MAX_QUERY = MAX_QUERY_CHARS;

// 이 오류가 오면 상태 줄이 아니라 오브 화면으로 바꿉니다.
const ORB_FOR_ERROR: Partial<Record<ErrorBody['code'], OrbKind>> = {
  locked: 'locked',
  disabled: 'disabled',
  app_offline: 'offline',
  app_untrusted: 'offline',
  version_mismatch: 'version',
};

const ORB_FOR_LOST: Record<LostReason, OrbKind> = { no_host: 'noHost', disconnected: 'offline' };

// 상태 줄로 알리는 오류입니다. 나머지(오브로 가는 것 밖)는 "처리하지 못했습니다"입니다.
const STATUS_FOR_ERROR: Partial<Record<ErrorBody['code'], PlainStatus>> = {
  clipboard_failed: 'clipboardFailed',
  conflict: 'conflict',
  field_empty: 'fieldEmpty',
  confirm_pending: 'confirmPending',
};

export class Popup {
  screen = $state<'loading' | 'orb' | 'list'>('loading');
  orb = $state<OrbKind>('offline');
  /** 오브 화면에서 "앱 열기"가 실패했습니다(버튼 아래 한 줄). */
  launchFailed = $state(false);
  /** 맨 위 주소입니다. null이면 맞출 수 없는 페이지입니다. */
  site = $state<Site | null>(null);
  siteItems = $state<Item[]>([]);
  query = $state('');
  /** 검색 결과입니다. null이면 이 사이트의 항목을 보입니다. */
  results = $state<Item[] | null>(null);
  selected = $state(0);
  /** "앱에서 확인 후 복사"를 누른 항목입니다. 그 버튼을 비활성으로 둡니다. */
  confirming = $state<string | null>(null);
  status = $state<StatusLine | null>(null);
  /** 남은 초를 다시 세게 하는 값입니다. 초가 들어간 상태 줄이 있는 동안 1초마다 바뀝니다. */
  now = $state(0);

  #host: HostClient;
  #tabs: Tabs;
  #clock: Clock;
  #tab: TabInfo = { tabId: 0, origin: null };
  #searchTimer: ReturnType<typeof setTimeout> | undefined;
  #searchSeq = 0;
  #ticker: ReturnType<typeof setInterval> | undefined;
  #polling: ReturnType<typeof setTimeout> | undefined;

  constructor(host: HostClient, tabs: Tabs, clock: Clock = Date) {
    this.#host = host;
    this.#tabs = tabs;
    this.#clock = clock;
    this.now = clock.now();
  }

  /** 지금 보이는 목록(검색 결과 또는 이 사이트의 항목)입니다. */
  get items(): Item[] {
    return this.results ?? this.siteItems;
  }

  /** 요청이 너무 많아 복사를 막는 동안입니다. */
  get blocked(): boolean {
    return this.status?.kind === 'rateLimited' && this.status.until > this.now;
  }

  /** 상태 줄의 남은 초입니다(올림). */
  secondsLeft(until: number): number {
    return Math.max(0, Math.ceil((until - this.now) / 1000));
  }

  async start(): Promise<void> {
    try {
      // 탭 읽기와 상태 묻기는 서로 기다릴 일이 없어 함께 합니다. 탭을 읽지 못하면 맞출 수 없는 페이지로 봅니다.
      const [tab, status] = await Promise.all([
        this.#tabs.current().catch(() => null),
        this.#host.status(),
      ]);
      this.#tab = tab ?? { tabId: 0, origin: null };
      await this.#applyStatus(status);
    } catch {
      // 그 밖에 시작하다 던지면 "불러오는 중"에 멈추지 않고 앱이 꺼진 화면(승인된 오브 화면)을 그립니다.
      this.#showOrb('offline');
    }
  }

  /** 팝업을 닫을 때 부릅니다. 타이머를 멈춥니다. */
  stop(): void {
    clearInterval(this.#ticker);
    clearTimeout(this.#polling);
    clearTimeout(this.#searchTimer);
  }

  setQuery(query: string): void {
    // 상한은 글자(코드 포인트) 수입니다.
    this.query = [...query].slice(0, MAX_QUERY).join('');
    clearTimeout(this.#searchTimer);
    if (this.query.trim() === '') {
      this.#searchSeq += 1;
      this.#showSiteItems();
      return;
    }
    this.#searchTimer = setTimeout(() => void this.#search(), SEARCH_DELAY_MS);
  }

  select(index: number): void {
    if (index >= 0 && index < this.items.length) this.selected = index;
  }

  /** 위아래 화살표로 고른 줄을 옮깁니다. 끝에서 멈춥니다. */
  move(delta: number): void {
    this.select(Math.min(Math.max(this.selected + delta, 0), this.items.length - 1));
  }

  /** Enter: 이 사이트와 맞는 항목에서만 비밀번호를 복사합니다. */
  async enter(): Promise<void> {
    const item = this.items[this.selected];
    if (item?.match === 'match') await this.copy(item, 'password');
  }

  async copy(item: Item, field: CopyField): Promise<void> {
    if (this.blocked || this.confirming === item.id) return;
    // 누른 순간 탭을 다시 읽습니다. 출처가 바뀌었으면 보내지 않고 목록부터 다시 합니다.
    const origin = await this.#tabs.reread(this.#tab.tabId);
    if (origin !== this.#tab.origin) {
      this.#tab = { ...this.#tab, origin };
      if (await this.#reload()) this.#setStatus({ kind: 'siteChanged' });
      return;
    }
    const reply = await this.#host.copy(this.#tab.tabId, origin, item.id, field);
    if ('ok' in reply) {
      if (reply.ok.result === 'copied') {
        this.#setStatus({
          kind: 'copied',
          field,
          until: this.#clock.now() + reply.ok.seconds * 1000,
        });
      } else {
        this.confirming = item.id;
        this.#setStatus({ kind: 'confirmInApp' });
      }
      return;
    }
    if ('lost' in reply) {
      this.#showOrb(ORB_FOR_LOST[reply.lost]);
      return;
    }
    if (reply.err.code === 'not_found') {
      // 그사이 지워졌거나 목록에 없는 항목입니다. 목록을 새로 받습니다.
      if (await this.#reload()) this.#setStatus({ kind: 'notFound' });
      return;
    }
    this.#listError(reply.err);
  }

  async openApp(): Promise<void> {
    const reply = await this.#host.openApp();
    if ('ok' in reply) {
      this.launchFailed = false;
      if (this.screen === 'orb') this.#pollAfterOpen();
      return;
    }
    if ('lost' in reply) {
      this.#showOrb(ORB_FOR_LOST[reply.lost]);
      return;
    }
    if (this.screen === 'orb') this.launchFailed = true;
    else this.#setStatus({ kind: 'launchFailed' });
  }

  // ---- 안쪽 ----------------------------------------------------------------------------------------------------

  /** 상태 줄을 바꿉니다. 초가 들어간 줄이면 1초마다 남은 초를 세고, 아니면 세지 않습니다. */
  #setStatus(line: StatusLine | null): void {
    this.status = line;
    this.now = this.#clock.now();
    clearInterval(this.#ticker);
    this.#ticker = undefined;
    if (line !== null && 'until' in line) this.#ticker = setInterval(() => this.#tick(), 1000);
  }

  #tick(): void {
    this.now = this.#clock.now();
    if (this.status !== null && 'until' in this.status && this.status.until <= this.now) {
      this.#setStatus(null);
    }
  }

  /** "앱 열기" 뒤 2초마다 상태를 묻다가 잠금이 풀리면 목록으로 갑니다. 앞의 물음이 끝난 뒤 다음을 묻고, 30초까지만 묻습니다. */
  #pollAfterOpen(): void {
    clearTimeout(this.#polling);
    const startedAt = this.#clock.now();
    const next = () => {
      this.#polling = setTimeout(async () => {
        if (this.screen !== 'orb' || this.#clock.now() - startedAt >= OPEN_POLL_LIMIT_MS) return;
        await this.#applyStatus(await this.#host.status());
        next();
      }, OPEN_POLL_MS);
    };
    next();
  }

  async #applyStatus(reply: Reply<{ state: 'unlocked' | 'locked' | 'disabled' }>): Promise<void> {
    if ('lost' in reply) return this.#showOrb(ORB_FOR_LOST[reply.lost]);
    if ('err' in reply) return this.#showOrb(ORB_FOR_ERROR[reply.err.code] ?? 'offline');
    if (reply.ok.state === 'unlocked') {
      await this.#reload();
      return;
    }
    this.#showOrb(reply.ok.state);
  }

  #showOrb(kind: OrbKind): void {
    // 오브가 바뀌면 앞의 "앱 열기" 실패 줄은 지웁니다.
    if (this.screen !== 'orb' || this.orb !== kind) this.launchFailed = false;
    this.orb = kind;
    this.screen = 'orb';
    this.confirming = null;
    this.#setStatus(null);
  }

  /** 검색 결과를 버리고 이 사이트의 항목의 첫 줄을 고릅니다. */
  #showSiteItems(): void {
    this.results = null;
    this.selected = 0;
  }

  /** 이 사이트의 항목을 다시 받고, 검색어가 있으면 검색도 다시 합니다. 오브로 바뀌었으면 false입니다. */
  async #reload(): Promise<boolean> {
    const reply = await this.#host.site(this.#tab.tabId, this.#tab.origin);
    if (!this.#take(reply)) return false;
    if (!('ok' in reply)) return true;
    this.site = reply.ok.site;
    this.siteItems = reply.ok.items;
    this.confirming = null;
    this.screen = 'list';
    if (this.query.trim() === '') {
      this.#showSiteItems();
      return true;
    }
    return this.#search();
  }

  async #search(): Promise<boolean> {
    this.#searchSeq += 1;
    const seq = this.#searchSeq;
    const reply = await this.#host.search(this.#tab.tabId, this.#tab.origin, this.query.trim());
    // 늦게 온 앞의 검색 결과는 버립니다(마지막 요청의 결과만 그림).
    if (seq !== this.#searchSeq) return this.screen === 'list';
    if (!this.#take(reply)) return false;
    if ('ok' in reply) {
      this.results = reply.ok.items;
      this.selected = 0;
    }
    return true;
  }

  /** 오류면 처리합니다(오브 또는 상태 줄). 오브로 바뀌었으면 false입니다. */
  #take(reply: Reply<unknown>): boolean {
    if ('lost' in reply) {
      this.#showOrb(ORB_FOR_LOST[reply.lost]);
      return false;
    }
    if ('err' in reply) return this.#listError(reply.err);
    return true;
  }

  /** 목록 화면의 오류입니다. 오브로 바뀌었으면 false입니다. */
  #listError(err: ErrorBody): boolean {
    const orb = ORB_FOR_ERROR[err.code];
    if (orb !== undefined) {
      this.#showOrb(orb);
      return false;
    }
    if (this.screen !== 'list') {
      // 목록을 처음 받다가 실패했습니다. 그릴 목록이 없으므로 앱이 꺼진 것과 같이 봅니다.
      this.#showOrb('offline');
      return false;
    }
    if (err.code === 'rate_limited') {
      this.#setStatus({
        kind: 'rateLimited',
        until: this.#clock.now() + (err.retryAfter ?? 1) * 1000,
      });
    } else {
      this.#setStatus({ kind: STATUS_FOR_ERROR[err.code] ?? 'failed' });
    }
    return true;
  }
}
