// 이름 뒤에 붙는 목적격 조사(을·를)를 고릅니다. 복사한 대상의 이름("GitHub 비밀번호", "DATABASE_URL")은
// 한글로 끝나기도 하고 영문·숫자로 끝나기도 합니다. 기기 이름 뒤에는 조사를 붙이지 않습니다.

// 읽을 때 받침이 있는 영문자와 숫자입니다(L 엘, M 엠, N 엔, R 알, 0 영, 1 일, 3 삼, 6 육, 7 칠, 8 팔).
const LATIN_WITH_FINAL = new Set('lmnr013678');

function hasFinalConsonant(name: string): boolean {
  const last = [...name.trimEnd()].pop();
  if (last === undefined) return false;
  const code = last.codePointAt(0) ?? 0;
  if (code >= 0xac00 && code <= 0xd7a3) return (code - 0xac00) % 28 !== 0;
  return LATIN_WITH_FINAL.has(last.toLowerCase());
}

/** `name`에 목적격 조사를 붙인 말입니다. 예: "GitHub 비밀번호를", "DATABASE_URL을" */
export function withObjectParticle(name: string): string {
  return `${name}${hasFinalConsonant(name) ? '을' : '를'}`;
}

/**
 * `name`에 공동격 조사(와·과)를 붙인 말입니다. `quote`를 주면 이름 뒤, 조사 앞에 붙입니다.
 * 예: "api'와"(검색 결과 없음), "API_KEY와"
 */
export function withWithParticle(name: string, quote = ''): string {
  return `${name}${quote}${hasFinalConsonant(name) ? '과' : '와'}`;
}
