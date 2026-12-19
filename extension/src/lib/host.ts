// 호스트(passvault-host)와 주고받는 통로입니다.
// - 팝업이 열려 있는 동안 포트 하나(connectNative)만 씁니다. 닫히면 Chrome이 포트와 호스트를 함께 끝냅니다.
// - 요청은 하나씩 보내고 응답의 id로 짝을 맞춥니다. 늦게 온 응답(앞의 검색 등)은 부른 쪽이 버립니다.
// - 받은 응답은 믿지 않고 모양을 다시 봅니다. 맞지 않으면 그 요청은 `internal` 오류로 끝냅니다.
// - 비밀값을 받는 자리가 없습니다. 응답 타입(protocol.gen.ts)에 비밀값 필드가 없습니다.
import type {
  CopyField,
  CopyOk,
  ErrorBody,
  ErrorCode,
  Item,
  OpenAppOk,
  Req,
  Request,
  SavedAddress,
  SearchOk,
  Site,
  SiteOk,
  StatusOk,
} from '../protocol.gen';
// 호스트 이름, 목록 항목 수 상한, 번호·초의 범위는 Rust 상수에서 만든 값입니다.
import {
  CLEAR_SECONDS_MAX,
  CLEAR_SECONDS_MIN,
  HOST_NAME,
  MAX_ID,
  MAX_SEARCH_ITEMS,
  MAX_SITE_ITEMS,
} from '../protocol.gen';

/** 응답을 기다리는 상한입니다. 넘으면 그 요청은 `internal`입니다. 복사 확인도 곧바로 답하므로 길게 두지 않습니다. */
export const REPLY_TIMEOUT_MS = 15_000;

/** 포트가 끊긴 까닭입니다. 호스트를 찾지 못함(등록 없음·허용 안 됨)과 그 밖의 끊김을 나눕니다. */
export type LostReason = 'no_host' | 'disconnected';

/** 요청 하나의 결과입니다. */
export type Reply<T> = { ok: T } | { err: ErrorBody } | { lost: LostReason };

/** 포트를 흉내 낼 수 있게 나눈 통로입니다. 실제는 `nativeTransport`, 시험은 가짜 호스트가 줍니다. */
export interface Transport {
  post(message: Request): void;
  onMessage(listener: (message: unknown) => void): void;
  onDisconnect(listener: (reason: LostReason) => void): void;
}

// Chrome이 connectNative 실패를 알리는 문장입니다. 이 둘은 호스트를 띄우지 못한 것(앱 미설치, 등록이 지워짐, 이
// 확장이 allowed_origins에 없음)이고, 그 밖의 끊김(호스트가 끝남)은 앱이 꺼진 것과 같이 봅니다.
const NO_HOST_MESSAGES = [
  'Specified native messaging host not found.',
  'Access to the specified native messaging host is forbidden.',
];

/**
 * Chrome Native Messaging 포트로 만든 통로입니다. 팝업에서 한 번만 부릅니다. `connectNative`가 곧바로 던지면
 * (권한·정책 문제) 이미 끊긴 통로를 돌려줘 팝업이 "앱을 찾을 수 없음" 화면을 그리게 합니다.
 */
export function nativeTransport(): Transport {
  let port: chrome.runtime.Port;
  try {
    port = chrome.runtime.connectNative(HOST_NAME);
  } catch {
    return lostTransport('no_host');
  }
  return {
    post: (message) => port.postMessage(message),
    onMessage: (listener) => port.onMessage.addListener((message: unknown) => listener(message)),
    onDisconnect: (listener) =>
      port.onDisconnect.addListener(() => {
        const text = chrome.runtime.lastError?.message ?? '';
        listener(NO_HOST_MESSAGES.includes(text) ? 'no_host' : 'disconnected');
      }),
  };
}

/** 처음부터 끊긴 통로입니다. 듣기를 걸면 곧바로 끊김을 알리고, 보내기는 아무것도 하지 않습니다. */
export function lostTransport(reason: LostReason): Transport {
  return {
    post: () => undefined,
    onMessage: () => undefined,
    onDisconnect: (listener) => listener(reason),
  };
}

interface Pending {
  type: Req['type'];
  resolve: (reply: Reply<unknown>) => void;
  timer: ReturnType<typeof setTimeout>;
}

/** 요청을 보내고 응답을 검증해 돌려줍니다. */
export class HostClient {
  #transport: Transport;
  #nextId = 1;
  #pending = new Map<number, Pending>();
  #lost: LostReason | null = null;

  constructor(transport: Transport) {
    this.#transport = transport;
    transport.onMessage((message) => this.#receive(message));
    transport.onDisconnect((reason) => {
      this.#lost ??= reason;
      for (const [id, pending] of this.#pending) {
        clearTimeout(pending.timer);
        pending.resolve({ lost: this.#lost });
        this.#pending.delete(id);
      }
    });
  }

  status(): Promise<Reply<StatusOk>> {
    return this.#send({ type: 'status' });
  }

  site(tabId: number, origin: string | null): Promise<Reply<SiteOk>> {
    return this.#send({ type: 'site', tabId, origin });
  }

  search(tabId: number, origin: string | null, query: string): Promise<Reply<SearchOk>> {
    return this.#send({ type: 'search', tabId, origin, query });
  }

  copy(tabId: number, origin: string | null, id: string, field: CopyField): Promise<Reply<CopyOk>> {
    return this.#send({ type: 'copy', tabId, origin, id, field });
  }

  openApp(): Promise<Reply<OpenAppOk>> {
    return this.#send({ type: 'open_app' });
  }

  /** 요청을 보냅니다. ok의 모양은 받을 때 요청 종류로 검증하므로(readOk) 여기서 T로 돌려줍니다. */
  #send<T>(req: Req): Promise<Reply<T>> {
    if (this.#lost !== null) return Promise.resolve({ lost: this.#lost });
    const id = this.#nextId;
    this.#nextId += 1;
    const reply = new Promise<Reply<unknown>>((resolve) => {
      const timer = setTimeout(() => {
        this.#pending.delete(id);
        resolve({ err: { code: 'internal' } });
      }, REPLY_TIMEOUT_MS);
      this.#pending.set(id, { type: req.type, resolve, timer });
      try {
        this.#transport.post({ v: 1, id, req });
      } catch {
        // 이미 끊긴 포트에 쓰면 던집니다. 끊김 알림이 곧 오지만 기다리지 않고 끝냅니다.
        clearTimeout(timer);
        this.#pending.delete(id);
        resolve({ lost: this.#lost ?? 'disconnected' });
      }
    });
    return reply as Promise<Reply<T>>;
  }

  #receive(message: unknown): void {
    const envelope = readEnvelope(message);
    if (envelope === null) return;
    const pending = this.#pending.get(envelope.id);
    if (pending === undefined) return;
    this.#pending.delete(envelope.id);
    clearTimeout(pending.timer);
    if (envelope.err !== undefined) {
      pending.resolve({ err: envelope.err });
      return;
    }
    const ok = readOk(pending.type, envelope.ok);
    pending.resolve(ok === null ? { err: { code: 'internal' } } : { ok });
  }
}

// ---- 응답 검증 -------------------------------------------------------------------------------------------------
// 호스트와 앱은 같은 타입으로 만들지만, 팝업은 받은 값을 그대로 화면에 쓰므로 모양을 한 번 더 봅니다.
// 상한보다 큰 목록이나 모르는 값이 오면 그 응답을 버립니다.

const ERROR_CODES: readonly ErrorCode[] = [
  'bad_request',
  'version_mismatch',
  'app_offline',
  'app_untrusted',
  'app_launch_failed',
  'disabled',
  'locked',
  'rate_limited',
  'not_found',
  'field_empty',
  'conflict',
  'confirm_pending',
  'clipboard_failed',
  'internal',
];

/** 클립보드 비우기까지 남은 초의 범위입니다(호스트 `CLEAR_SECONDS`). */
const CLEAR_SECONDS = { min: CLEAR_SECONDS_MIN, max: CLEAR_SECONDS_MAX };
/** retryAfter의 범위입니다(1 이상 올림, 호스트 `ErrorBody` 검사와 같은 1 ~ `MAX_ID`). */
const RETRY_SECONDS = { min: 1, max: MAX_ID };
/** 제목·아이디 상한(200글자, 말줄임 포함)과 호스트 상한(253바이트)을 넉넉히 덮는 문자열 길이 상한입니다. */
const MAX_TEXT = 1024;

type Json = Record<string, unknown>;

function isObject(value: unknown): value is Json {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasOnly(value: Json, keys: readonly string[]): boolean {
  return Object.keys(value).every((key) => keys.includes(key));
}

function isText(value: unknown): value is string {
  return typeof value === 'string' && value.length <= MAX_TEXT;
}

/** 범위 안의 정수 초입니다. */
function isSeconds(value: unknown, range: { min: number; max: number }): value is number {
  return Number.isInteger(value) && Number(value) >= range.min && Number(value) <= range.max;
}

function isPort(value: unknown): value is number | null {
  return (
    value === null || (Number.isInteger(value) && Number(value) >= 1 && Number(value) <= 65535)
  );
}

function readEnvelope(message: unknown): { id: number; ok?: unknown; err?: ErrorBody } | null {
  if (!isObject(message) || !hasOnly(message, ['v', 'id', 'ok', 'err'])) return null;
  if (message['v'] !== 1 || !Number.isInteger(message['id'])) return null;
  const id = Number(message['id']);
  const hasOk = message['ok'] !== undefined;
  const hasErr = message['err'] !== undefined;
  if (hasOk === hasErr) return null;
  if (hasOk) return { id, ok: message['ok'] };
  const err = message['err'];
  if (!isObject(err) || !hasOnly(err, ['code', 'retryAfter'])) return null;
  const code = err['code'];
  if (typeof code !== 'string' || !(ERROR_CODES as readonly string[]).includes(code)) return null;
  // retryAfter는 rate_limited에만, 그때는 꼭 있습니다.
  const retryAfter = err['retryAfter'];
  if ((code === 'rate_limited') !== (retryAfter !== undefined)) return null;
  if (retryAfter === undefined) return { id, err: { code: code as ErrorCode } };
  if (!isSeconds(retryAfter, RETRY_SECONDS)) return null;
  return { id, err: { code: code as ErrorCode, retryAfter } };
}

/** 주소(저장된 주소와 맨 위 출처가 같은 모양)입니다. 아니면 null입니다. */
function readAddress(value: unknown): SavedAddress | null {
  if (!isObject(value) || !hasOnly(value, ['scheme', 'host', 'registrable', 'port'])) return null;
  const { scheme, host, registrable, port } = value;
  if (!isText(scheme) || !isText(host) || host === '') return null;
  if (!(registrable === null || isText(registrable)) || !isPort(port)) return null;
  return { scheme, host, registrable, port };
}

/** 맨 위 출처는 http·https뿐입니다. */
function readSite(value: unknown): Site | null {
  const address = readAddress(value);
  if (address === null || (address.scheme !== 'http' && address.scheme !== 'https')) return null;
  return { ...address, scheme: address.scheme };
}

const ITEM_KEYS = ['id', 'title', 'username', 'saved', 'match', 'reason', 'copy'] as const;

function readItem(value: unknown): Item | null {
  if (!isObject(value) || !hasOnly(value, ITEM_KEYS)) return null;
  const { id, title, username, match, reason, copy } = value;
  if (typeof id !== 'string' || !/^[0-9a-f]{32}$/.test(id)) return null;
  if (!isText(title) || !(username === null || isText(username))) return null;
  const saved = value['saved'] === null ? null : readAddress(value['saved']);
  if (value['saved'] !== null && saved === null) return null;
  if (match !== 'match' && match !== 'mismatch') return null;
  const reasons = ['site', 'scheme', 'no_address'];
  if (match === 'match' ? reason !== null : !reasons.includes(String(reason))) return null;
  if (!isObject(copy) || !hasOnly(copy, ['username', 'password'])) return null;
  if (typeof copy['username'] !== 'boolean' || typeof copy['password'] !== 'boolean') return null;
  return {
    id,
    title,
    username,
    saved,
    match,
    reason: reason as Item['reason'],
    copy: { username: copy['username'], password: copy['password'] },
  };
}

function readItems(value: unknown, max: number): Item[] | null {
  if (!Array.isArray(value) || value.length > max) return null;
  const items = value.map(readItem);
  return items.every((item): item is Item => item !== null) ? items : null;
}

/** 요청 종류에 맞는 ok 모양인지 봅니다. 아니면 null입니다. */
export function readOk(type: Req['type'], ok: unknown): unknown {
  if (!isObject(ok)) return null;
  switch (type) {
    case 'status': {
      const state = ok['state'];
      return hasOnly(ok, ['state']) &&
        (state === 'unlocked' || state === 'locked' || state === 'disabled')
        ? { state }
        : null;
    }
    case 'site': {
      if (!hasOnly(ok, ['site', 'items', 'more']) || typeof ok['more'] !== 'boolean') return null;
      const site = ok['site'] === null ? null : readSite(ok['site']);
      const items = readItems(ok['items'], MAX_SITE_ITEMS);
      if (items === null || (ok['site'] !== null && site === null)) return null;
      return { site, items, more: ok['more'] };
    }
    case 'search': {
      if (!hasOnly(ok, ['items', 'more']) || typeof ok['more'] !== 'boolean') return null;
      const items = readItems(ok['items'], MAX_SEARCH_ITEMS);
      return items === null ? null : { items, more: ok['more'] };
    }
    case 'copy': {
      if (ok['result'] === 'confirm_in_app' && hasOnly(ok, ['result'])) {
        return { result: 'confirm_in_app' };
      }
      const seconds = ok['seconds'];
      return ok['result'] === 'copied' &&
        hasOnly(ok, ['result', 'seconds']) &&
        isSeconds(seconds, CLEAR_SECONDS)
        ? { result: 'copied', seconds }
        : null;
    }
    case 'open_app':
      return hasOnly(ok, ['opened']) && ok['opened'] === true ? { opened: true } : null;
  }
}
