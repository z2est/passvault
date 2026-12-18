// 찾은 글자를 나눕니다(ListRow의 제목·보조 줄, 빠른 검색 줄). 대소문자를 무시한 부분 문자열이고, 소문자로 바꿀 때
// 길이가 달라지는 글자가 있으면 칠하지 않습니다.
// NFKC로만 같은 글자(전각 등)는 Rust 검색 결과에는 들지만 여기서는 칠하지 않습니다.

export interface Part {
  text: string;
  hit: boolean;
}

export function highlight(text: string, needle: string): Part[] {
  const trimmed = needle.trim();
  if (trimmed === '') return [{ text, hit: false }];
  const out: Part[] = [];
  const lower = text.toLowerCase();
  const target = trimmed.toLowerCase();
  // 소문자로 바꿔 길이가 달라지는 글자(İ 등)가 있으면 칠하지 않습니다(자리가 어긋나지 않게).
  if (lower.length !== text.length) return [{ text, hit: false }];
  let from = 0;
  for (let at = lower.indexOf(target); at !== -1; at = lower.indexOf(target, from)) {
    if (at > from) out.push({ text: text.slice(from, at), hit: false });
    out.push({ text: text.slice(at, at + target.length), hit: true });
    from = at + target.length;
  }
  if (from < text.length) out.push({ text: text.slice(from), hit: false });
  return out;
}
