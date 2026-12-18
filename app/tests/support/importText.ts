// 메모장 가져오기(desktop-import) 왼쪽 칸의 예시 글입니다. 가짜 백엔드(fakeImport.ts)와 시각 테스트(screens.ts, Node에서 돌아 ipc.ts를
// 불러오지 않음)가 함께 씁니다. 그래서 이 파일은 아무것도 불러오지 않습니다. English 글은 끝의 두 예시만
// 영어입니다.
const TAIL: Record<'ko' | 'en', readonly string[]> = {
  ko: ['공유기 관리자', 'admin / example-pass-3', '회의 3시'],
  en: ['Router admin', 'admin / example-pass-3', 'Meeting at 3'],
};

/** 언어별 붙여넣은 글입니다. */
export function fakeImportText(lang: 'ko' | 'en'): string {
  return [
    'GitHub',
    'dev@example.com / example-pass-1',
    '',
    'Vercel',
    'team-admin / example-pass-2',
    '',
    'DATABASE_URL=postgres://localhost/app',
    'API_KEY=sk_test_example',
    'REDIS_URL=redis://localhost:6379',
    '',
    ...TAIL[lang],
  ].join('\n');
}

/** 한국어 글입니다(Vitest 화면 테스트가 씀). */
export const FAKE_IMPORT_TEXT = fakeImportText('ko');
