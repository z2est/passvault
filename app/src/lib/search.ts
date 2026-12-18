// 목록 위 검색 칸과 ⌘K 빠른 검색이 함께 쓰는 검색 호출입니다.
// 입력을 잠깐(150ms) 멈추면 Rust에 묻고, 마지막 요청의 결과만 넘깁니다. 검색어는 MAX_QUERY 코드 포인트로 자릅니다.
import { MAX_QUERY, type Backend } from './ipc';

type SearchCall = Backend['vaultSearch'];

/** 찾은 결과입니다. query는 이 결과를 만든 검색어(찾은 글자 표시에 씁니다)입니다. 검색어가 비면 undefined입니다. */
export type SearchHit = { ids: string[]; query: string } | undefined;

export interface Search {
  /** 검색어가 바뀌었습니다. */
  set(query: string): void;
  /** 기다리는 요청을 거둡니다. 화면이 사라질 때 부릅니다. */
  stop(): void;
}

export const SEARCH_DELAY_MS = 150;

/** Rust에 보내는 검색어: 앞의 MAX_QUERY 코드 포인트입니다. 결과의 query도 이 값입니다. */
export function clampQuery(query: string): string {
  return [...query].slice(0, MAX_QUERY).join('');
}

export function createSearch(call: SearchCall, onresult: (hit: SearchHit) => void): Search {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let sent = 0;
  return {
    set(query) {
      clearTimeout(timer);
      const text = clampQuery(query);
      if (text.trim() === '') {
        sent += 1;
        onresult(undefined);
        return;
      }
      timer = setTimeout(() => {
        const mine = ++sent;
        call(text).then(
          (result) => {
            if (mine === sent) onresult({ ids: result.ids, query: text });
          },
          () => undefined,
        );
      }, SEARCH_DELAY_MS);
    },
    stop() {
      clearTimeout(timer);
      sent += 1;
    },
  };
}
