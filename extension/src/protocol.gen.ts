// 만든 파일입니다. 손으로 고치지 않습니다.
// 원본: crates/host/src/protocol.rs
// 다시 만들기: PASSVAULT_WRITE_TS=1 cargo test -p passvault-host ts_export

// prettier-ignore
export type Request = { v: 1, id: number, req: Req, };

// prettier-ignore
export type Req = { "type": "status", } | { "type": "site", tabId: number, origin: string | null, } | { "type": "search", tabId: number, origin: string | null, query: string, } | { "type": "copy", tabId: number, origin: string | null, id: string, field: CopyField, } | { "type": "open_app", };

// prettier-ignore
export type CopyField = "username" | "password";

// prettier-ignore
export type Response = { v: 1, id: number, ok?: OkBody, err?: ErrorBody, };

// prettier-ignore
export type OkBody = StatusOk | SiteOk | SearchOk | CopyOk | OpenAppOk;

// prettier-ignore
export type StatusOk = { state: LinkState, };

// prettier-ignore
export type LinkState = "unlocked" | "locked" | "disabled";

// prettier-ignore
export type SiteOk = { site: Site | null, items: Array<Item>, more: boolean, };

// prettier-ignore
export type SearchOk = { items: Array<Item>, more: boolean, };

// prettier-ignore
export type CopyOk = { "result": "copied", seconds: number, } | { "result": "confirm_in_app", };

// prettier-ignore
export type OpenAppOk = { opened: true, };

// prettier-ignore
export type Site = { scheme: WebScheme, host: string, registrable: string | null, port: number | null, };

// prettier-ignore
export type WebScheme = "http" | "https";

// prettier-ignore
export type Item = { id: string, title: string, username: string | null, saved: SavedAddress | null, match: Matching, reason: MismatchReason | null, copy: CopyFlags, };

// prettier-ignore
export type SavedAddress = { scheme: string, host: string, registrable: string | null, port: number | null, };

// prettier-ignore
export type Matching = "match" | "mismatch";

// prettier-ignore
export type MismatchReason = "site" | "scheme" | "no_address";

// prettier-ignore
export type CopyFlags = { username: boolean, password: boolean, };

// prettier-ignore
export type ErrorBody = { code: ErrorCode, retryAfter?: number, };

// prettier-ignore
export type ErrorCode = "bad_request" | "version_mismatch" | "app_offline" | "app_untrusted" | "app_launch_failed" | "disabled" | "locked" | "rate_limited" | "not_found" | "field_empty" | "conflict" | "confirm_pending" | "clipboard_failed" | "internal";

// prettier-ignore
export const MAX_ID = 2147483647;
// prettier-ignore
export const MAX_QUERY_CHARS = 100;
// prettier-ignore
export const MAX_SITE_ITEMS = 50;
// prettier-ignore
export const MAX_SEARCH_ITEMS = 20;
// prettier-ignore
export const CLEAR_SECONDS_MIN = 10;
// prettier-ignore
export const CLEAR_SECONDS_MAX = 300;
// prettier-ignore
export const HOST_NAME = "com.passvault.host";
