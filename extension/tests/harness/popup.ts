// 시험 화면입니다(개발 서버에서만 열림, 확장 빌드에 들어가지 않음). 실제 팝업과 같은 mountPopup을 가짜 호스트로 띄웁니다.
// ?case=<화면 ID>로 tests/support/fakeHost.ts의 CASES를 고릅니다. 테마는 prefers-color-scheme, 언어는
// navigator.language(Playwright의 colorScheme·locale)를 따릅니다. 시각은 고정해 상태 줄의 남은 초가 바뀌지 않습니다.
import { mountPopup } from '../../src/mount';
import { CASES, fakeTabs, fakeTransport } from '../support/fakeHost';

const name = new URLSearchParams(location.search).get('case') ?? 'ext-popup';
const chosen = CASES[name];
if (chosen === undefined) throw new Error(`unknown case: ${name}`);

mountPopup(fakeTransport(chosen.scenario), fakeTabs(chosen.origin), navigator.language, {
  now: () => 1_000_000,
});
