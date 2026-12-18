// 시각 테스트가 다루는 화면의 목록입니다. 새 화면은 여기에 줄로 더합니다.
// 화면 대조와 깨짐 검사(breakage.pw.ts)가 같은 목록을 씁니다.
import type { Page } from '@playwright/test';
import { BIP39_ENGLISH } from '../../src/lib/bip39English';
import type { Exemption } from './breakage';
import { fakeImportText } from './importText';

export interface ScreenCase {
  /** 화면 ID입니다. */
  id: string;
  /** 구현 화면의 주소입니다. 하네스(app.html)는 ?vault=로 가짜 백엔드의 응답을 고릅니다. */
  url: string;
  /**
   * 대조할 기준 화면의 ID입니다. 기본은 id입니다. 다른 길로 같은 화면에 닿을 때 그 기준 화면과 대조합니다
   * (기록·깨짐 검사의 이름은 id).
   */
  design?: string;
  /** 창 크기입니다(모바일 390×844). */
  viewport: { width: number; height: number };
  /**
   * 주소만으로 닿지 않는 상태(대화상자 열기, 입력 등)에 닿는 조작입니다. 화면 대조와 깨짐 검사가 같은 조작으로
   * 같은 상태를 봅니다. 글자 배율 2는 조작을 마친 뒤에 겁니다.
   */
  prepare?: (page: Page) => Promise<void>;
  /** false면 기준 화면과 겹쳐 보지 않고 깨짐 검사만 합니다. */
  compare: boolean;
  /** 깨짐 검사의 예외입니다. 이유를 적습니다. 보고에도 적습니다. */
  exemptions?: Exemption[];
  /**
   * false면 깨짐 검사를 하지 않습니다. 편집 화면만 그리는 하네스(760×900, edit.html)에 씁니다. 그 화면의 깨짐
   * 검사는 실제 배치(app.html)의 다른 줄이 합니다.
   */
  breakage?: boolean;
}

/**
 * 스플래시·시작·잠금이 함께 쓰는 배치(LaunchLayout)의 예외입니다. 이 화면에서 오브는 가장자리에 걸쳐
 * 창이나 .launch(overflow: hidden) 밖으로 나가고, 큰 오브 자산(orb-1600)이
 * 없어 orb-720을 780px(넓음)이나 440px(좁음, 2배 화면)로 그립니다. 오브가 있는 변형(크기·배율)만 적습니다:
 * 중간 구간 673×841·744×1133에서는 오브가 가운데에 들어 걸치지 않습니다.
 */
const ORB_BLEED_SIZES = [
  '320x568',
  '390x844',
  '430x932',
  '844x390',
  '720x480',
  '1280x900',
  '1920x1080',
  '2560x1440',
];
const LAUNCH_EXEMPTIONS: Exemption[] = [
  {
    kind: 'overflow',
    selector: '.orb',
    when: [...ORB_BLEED_SIZES, '390x844-2x', '1280x900-2x', '390x844-text2x', '1280x900-text2x'],
    reason: '오브는 가장자리에 걸칩니다',
  },
  {
    kind: 'blurry-image',
    selector: '.orb',
    // 오브 지름 780px(넓음)에 orb-720, 440px(좁음)을 2배로 볼 때 orb-720(880px 필요)
    when: ['1280x900', '1920x1080', '2560x1440', '1280x900-2x', '1280x900-text2x', '390x844-2x'],
    reason: '큰 오브 자산 orb-1600이 없습니다',
  },
];

/**
 * 단계 화면(StepLayout) 넓음 구간의 예외입니다. 오브(720px)는 오른쪽 패널 밖으로 잘리고(패널 760px 안
 * 왼쪽 300px), orb-1600이 없어 2배 화면에서 orb-720을 720px로 그립니다.
 * 1920·2560은 패널이 넓어 걸치지 않고, 2배 화면은 1280에서만 봅니다.
 */
const STEP_EXEMPTIONS: Exemption[] = [
  {
    kind: 'overflow',
    selector: '.panel .orb',
    when: ['1280x900', '1280x900-2x', '1280x900-text2x'],
    reason: '단계 화면의 오브는 오른쪽 패널에 걸쳐 잘립니다',
  },
  {
    kind: 'blurry-image',
    selector: '.panel .orb',
    when: ['1280x900-2x'],
    reason: '큰 오브 자산 orb-1600이 없습니다',
  },
];

/** 좁음·중간 구간의 깨짐 검사 크기와 좁음 2배 화면입니다(누르는 영역 44px 규칙이 걸리는 변형). */
const NARROW_MEDIUM = [
  '320x568',
  '390x844',
  '430x932',
  '844x390',
  '673x841',
  '744x1133',
  '720x480',
  '390x844-2x',
];

/**
 * 데스크톱 크기 칸(TextField·SearchField size="desk")은 상자가 44px이고 테두리 1px 안쪽의 input이 42px입니다(입력 칸
 * 높이는 base.css가 상자를 채우게 합니다). 상자는 44px로 두고, 남는 차이는 테두리를 눌러도 칸에
 * 초점이 가지 않는 것뿐이라 예외로 둡니다. 좁음·중간 구간만 봅니다. 잠금 화면 마스터 비밀번호 칸입니다.
 */
const LOCK_INPUT_EXEMPTION: Exemption = {
  kind: 'small-target',
  selector: '#pv-lock-pw',
  // 데스크톱 칸(14px)은 글자 배율 2에서도 input이 42px라 이 변형도 걸립니다(칸 상자는 44px 이상).
  when: [...NARROW_MEDIUM, '390x844-text2x'],
  reason: 'size="desk" 칸의 input은 44px 상자의 테두리 안쪽이라 42px입니다. 칸 상자는 44px입니다',
};

/** 메인 화면 검색 칸(SearchField size="desk", 중간 구간)도 잠금 칸과 같은 까닭입니다. 좁음 구간은 size="touch"(48px)입니다. */
const SEARCH_INPUT_EXEMPTION: Exemption = {
  ...LOCK_INPUT_EXEMPTION,
  selector: '.head input[type="search"]',
  when: ['844x390', '673x841', '744x1133', '720x480'],
};

/**
 * 좁음 구간의 SecretRow는 변수 이름을 한 줄 말줄임으로 두는데, 글자 배율 2에서 이름이 표 가장자리 밖으로 나갑니다.
 * 컴포넌트(ui/src/components) 범위라 고치지 않고 보고합니다. 데스크톱 최소 창(720)은 좁음 구간이
 * 아니어서 앱에서는 생기지 않습니다.
 */
const NARROW_SECRET_KEY_EXEMPTION: Exemption = {
  kind: 'clipped',
  selector: '.table .key',
  when: ['390x844-text2x'],
  reason:
    'SecretRow 좁음 구간의 변수 이름 말줄임(컴포넌트, 5단계에 넘김). 데스크톱 창은 좁음 구간이 없습니다',
};

/** 메인 화면(검색 칸이 있는 화면)의 예외입니다. */
const MAIN_EXEMPTIONS: Exemption[] = [SEARCH_INPUT_EXEMPTION];

/** 초점 테두리와 마우스 올림이 보이지 않게 초점을 빼고 마우스를 빈 구석으로 옮깁니다. */
async function blur(page: Page): Promise<void> {
  await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
  const size = page.viewportSize() ?? { width: 1280, height: 900 };
  await page.mouse.move(size.width - 1, size.height - 1);
}

/** 예시 비밀번호입니다. 누가 봐도 가짜인 값입니다. */
const EXAMPLE_PASSWORD = 'example-passphrase';

/** 가짜 백엔드의 맞는 마스터 비밀번호입니다(fakeBackend.ts FAKE_PASSWORD). */
const UNLOCK_PASSWORD = 'test-secret-0001';

/** 가짜 백엔드의 복구 키(단어 목록의 처음 24개, fakeBackend.ts FAKE_WORDS)입니다. */
const RECOVERY_WORDS = BIP39_ENGLISH.slice(0, 24);

/** 잠금 화면에서 가짜 백엔드의 맞는 비밀번호로 "열기"를 누릅니다. 결과 화면은 ?unlock=으로 고릅니다. */
async function unlock(page: Page): Promise<void> {
  await page.locator('#pv-lock-pw').fill(UNLOCK_PASSWORD);
  await page.locator('#pv-lock-pw').press('Enter');
}

/** 틀린 비밀번호로 times번 엽니다. 마지막 오류 문구가 보이면 초점을 뺍니다. */
async function failUnlock(page: Page, times: number): Promise<void> {
  const field = page.locator('#pv-lock-pw');
  for (let n = 0; n < times; n += 1) {
    await field.fill('example-wrong');
    await field.press('Enter');
    await page.locator('#pv-lock-pw-message').waitFor();
  }
  if (times > 1) await page.locator('.repeat').waitFor();
  await field.blur();
}

/** 앱 버전이 낮음(desktop-lock-outdated): 잠금을 풀면 안내가 보입니다. */
async function toOutdated(page: Page): Promise<void> {
  await unlock(page);
  await page.locator('.outdated').waitFor();
}

/** 복구 키 화면(desktop-recover): 앞 18단어를 넣고 초점을 뺍니다. */
async function toRecover(page: Page): Promise<void> {
  await page.locator('.content button.link').click();
  const field = page.locator('#pv-recovery');
  await field.fill(RECOVERY_WORDS.slice(0, 18).join(' '));
  await field.blur();
}

/** 복구 키가 맞은 뒤의 새 비밀번호 단계. */
async function toRecoverPassword(page: Page): Promise<void> {
  await page.locator('.content button.link').click();
  await page.locator('#pv-recovery').fill(RECOVERY_WORDS.join(' '));
  await page.locator(STEP_ACTION).click();
  await page.locator('#pv-new-pw').waitFor();
}

/**
 * 메인 화면: 목록과 첫 항목의 상세가 그려질 때까지 기다리고, 초점을 뺍니다. 좁음 구간은
 * 목록만 보이므로 상세를 기다리지 않습니다. openDetail이면 좁음 구간에서 첫 항목을 엽니다.
 */
async function toMain(page: Page, openDetail = false): Promise<void> {
  await page.locator('.list-col .rows button').first().waitFor();
  const narrow = (page.viewportSize()?.width ?? 1280) < 600;
  if (narrow && openDetail) await page.locator('.list-col .rows button').first().click();
  if (!narrow || openDetail) await page.locator('.detail h1').waitFor();
  await blur(page);
}

/** 중간·좁음 구간이면 서랍을 엽니다. 넓음 구간에는 서랍이 없어 사이드바가 늘 보입니다. */
async function openDrawer(page: Page): Promise<void> {
  await toMain(page);
  const nav = page.locator('.nav-button');
  if ((await nav.count()) === 0) return;
  await nav.click();
  await page.locator('#pv-nav').waitFor();
  await blur(page);
}

/** 단계 화면의 맨 아래 주요 버튼입니다(StepLayout). 언어와 상관없이 고릅니다. */
const STEP_ACTION = '.foot button';

/** 시작 화면 → 1/3, 두 칸에 예시 비밀번호를 넣고 강도와 "같음"이 보일 때까지 기다립니다. */
async function toSetupPassword(page: Page): Promise<void> {
  await page.locator('.choices button').first().click();
  await page.locator('#pv-new-pw').fill(EXAMPLE_PASSWORD);
  await page.locator('#pv-new-pw2').fill(EXAMPLE_PASSWORD);
  await page.locator('.meter').waitFor();
  await page.locator('#pv-new-pw2-message').waitFor();
  await page.locator(STEP_ACTION).and(page.locator(':not([aria-disabled])')).waitFor();
  await page.locator('#pv-new-pw2').blur();
}

/** 2/3: "다음"을 눌러 24단어가 보일 때까지 기다립니다. */
async function toSetupRecovery(page: Page): Promise<void> {
  await toSetupPassword(page);
  await page.locator(STEP_ACTION).click();
  await page.locator('ol li').nth(23).waitFor();
}

/**
 * 3/3: 상태(3번 "able" 맞음, 11번 "acces" 목록에 없음, 20번 빈 칸)를 만듭니다. 칸에 값을 넣은 뒤 초점을
 * 주었다 빼서 확인합니다. 값을 넣는 동안 초점이 없으므로 WordSuggest가 후보 하나를 채우지 않습니다.
 */
async function toSetupVerify(page: Page): Promise<void> {
  await toSetupRecovery(page);
  await page.locator(STEP_ACTION).click();
  for (const [position, word] of [
    [3, 'able'],
    [11, 'acces'],
  ] as const) {
    const field = page.locator(`#pv-word-${position}`);
    await field.evaluate((input: HTMLInputElement, value) => {
      input.value = value;
      input.dispatchEvent(new Event('input', { bubbles: true }));
    }, word);
    await field.focus();
    await field.blur();
    await page.locator(`#pv-word-${position}-message`).waitFor();
  }
}

/**
 * 비밀번호 변경의 체크 상자 "유출이 의심됩니다"는 18px이고, 누르는 곳은 체크 상자와 글자를 감싼 label
 * (높이 44px 이상)입니다. 깨짐 검사는 input 자체의 크기를 봅니다. 좁음·중간 구간만 봅니다.
 */
const LEAKED_CHECK_EXEMPTION: Exemption = {
  kind: 'small-target',
  selector: '.check input',
  when: [...NARROW_MEDIUM, '390x844-text2x'],
  reason: '체크 상자를 감싼 label(44px 이상)이 누르는 곳입니다',
};
/**
 * 골라서 가져오기 줄(CheckRow)의 체크 상자와 합치기·골라서 가져오기 고르기(RadioRow)의 라디오는 18px이고,
 * 누르는 곳은 줄 전체 label(44px 이상)입니다. 비밀번호 변경 체크 상자와 같은 까닭입니다.
 */
const PICK_CHECK_EXEMPTION: Exemption = {
  ...LEAKED_CHECK_EXEMPTION,
  selector: '.check-row input',
  reason: '체크 상자를 감싼 줄 전체 label(58px)이 누르는 곳입니다',
};
const RADIO_ROW_EXEMPTION: Exemption = {
  ...LEAKED_CHECK_EXEMPTION,
  selector: '[role="radiogroup"] input',
  reason: '라디오를 감싼 줄 전체 label(44px 이상)이 누르는 곳입니다',
};

/** 본인 확인 대화상자의 칸(size="desk")은 잠금 화면 칸과 같은 까닭의 예외입니다. */
const CONFIRM_INPUT_EXEMPTION: Exemption = {
  ...LOCK_INPUT_EXEMPTION,
  selector: '#pv-confirm-setting',
};

/** 메인 화면의 사이드바(중간·좁음 구간은 서랍)에서 "설정"을 누르고 설정 화면을 기다립니다. */
async function toSettings(page: Page): Promise<void> {
  await openDrawer(page);
  await page.locator('nav .foot button').nth(1).click();
  await page.locator('.groups .row .value').first().filter({ hasText: /\S/ }).waitFor();
  await blur(page);
}

/** 설정 → 자동 잠금(0)·클립보드(1)·비밀번호 변경(2)·재발급(3) 줄을 누릅니다. */
async function openSettingsRow(page: Page, row: 0 | 1 | 2 | 3): Promise<void> {
  await toSettings(page);
  await page.locator('.groups .row').nth(row).click();
}

/** 자동 잠금 목록에서 30분(다섯째 줄)을 골라 본인 확인 대화상자를 열고 예시 비밀번호를 넣습니다. */
async function toConfirmSetting(page: Page): Promise<void> {
  await openSettingsRow(page, 0);
  await page.locator('[role="radio"]').nth(4).click();
  await page.locator('#pv-confirm-setting').fill(EXAMPLE_PASSWORD);
}

/** 새 비밀번호 두 칸에 예시 비밀번호를 넣고 강도와 "같음"이 보일 때까지 기다립니다. */
async function fillNewPassword(page: Page): Promise<void> {
  await page.locator('#pv-chg-pw').fill(EXAMPLE_PASSWORD);
  await page.locator('#pv-chg-pw2').fill(EXAMPLE_PASSWORD);
  await page.locator('.meter').waitFor();
  await page.locator('#pv-chg-pw2-message').waitFor();
  await page.locator('#pv-chg-pw2').blur();
}

/** 비밀번호 변경: 지금 비밀번호와 새 비밀번호 두 칸을 넣습니다. */
async function toChangePassword(page: Page, current = 'example-old-pass'): Promise<void> {
  await openSettingsRow(page, 2);
  await page.locator('#pv-cur-pw').fill(current);
  await fillNewPassword(page);
  await blur(page);
}

/** 복구 키 재발급: 비밀번호를 넣습니다. */
async function toReissue(page: Page, password = EXAMPLE_PASSWORD): Promise<void> {
  await openSettingsRow(page, 3);
  await page.locator('#pv-reissue-pw').fill(password);
  await blur(page);
}

/** 재발급의 새 24단어: 맞는 비밀번호로 시작합니다. */
async function toReissueWords(page: Page): Promise<void> {
  await toReissue(page, UNLOCK_PASSWORD);
  await page.locator(STEP_ACTION).click();
  await page.locator('ol li').nth(23).waitFor();
}

/**
 * 설정의 데이터 묶음 줄을 누릅니다. 줄 번호는 보안 네 줄 다음이라 4가 "백업 내보내기", 5가 "백업에서 가져오기"입니다.
 * 같은 줄이 좁음·중간 구간에서는 서랍으로 들어가 설정을 엽니다(toSettings).
 */
async function openDataRow(page: Page, row: 4 | 5): Promise<void> {
  await toSettings(page);
  await page.locator('.groups .row').nth(row).click();
}

/** 열린 대화상자(role dialog·alertdialog) 하나를 기다리고 초점을 뺍니다. */
async function dialogReady(page: Page, busy = false): Promise<void> {
  await page
    .locator(busy ? '[role="dialog"][aria-busy="true"]' : '[role="dialog"], [role="alertdialog"]')
    .first()
    .waitFor();
  await blur(page);
}

async function toExport(page: Page): Promise<void> {
  await openDataRow(page, 4);
  await dialogReady(page);
}

async function toImport(page: Page): Promise<void> {
  await openDataRow(page, 5);
  await dialogReady(page);
}

/** 대화상자의 오른쪽 아래 버튼(primary)입니다. 왼쪽 버튼은 first, 버튼이 하나뿐이면 같은 버튼입니다. */
const DIALOG_PRIMARY = '[role="dialog"] .actions button, [role="alertdialog"] .actions button';

/** 같은 볼트 백업의 고르기(desktop-restore-mode)에서 합치기(0)나 골라서 가져오기(1)를 골라 "계속"을 누릅니다. */
async function chooseMode(page: Page, option: 0 | 1): Promise<void> {
  await page.locator('[role="radiogroup"] label').nth(option).click();
  await page.locator(DIALOG_PRIMARY).last().click();
}

/** 설정의 "백업에서 가져오기"를 열고 고르기에서 합치기를 고릅니다. */
async function toImportMerge(page: Page): Promise<void> {
  await openDataRow(page, 5);
  await chooseMode(page, 0);
}

/** 고르기 목록(desktop-restore)이 보일 때까지 기다립니다. */
async function pickReady(page: Page): Promise<void> {
  await page.locator('.pick-body [role="group"]').waitFor();
  await blur(page);
}

/** 시작 화면의 "백업 파일에서 복원"(둘째 시작 방법)을 누릅니다. */
async function startRestore(page: Page): Promise<void> {
  await page.locator('.choices button').nth(1).click();
}

/** 시작 화면 복원: 비밀번호 대화상자에 가짜 백엔드의 비밀번호를 넣고 열어 통째 복원 확인까지 갑니다. */
async function toRestoreWhole(page: Page): Promise<void> {
  await startRestore(page);
  await page.locator('#pv-restore-pw').fill(UNLOCK_PASSWORD);
  await page.locator('#pv-restore-pw').press('Enter');
  await page.locator('[role="dialog"] .counts').waitFor();
  await blur(page);
}

/**
 * 골라서 가져오기: 고르기에서 "골라서 가져오기" → 열 수 없는 첨부 "계속" → 목록의 "항목 3개 가져오기"를 눌러 결과
 * 대화상자(첨부 목록 있음)까지 갑니다.
 */
async function toRestoreDone(page: Page): Promise<void> {
  await openDataRow(page, 5);
  await chooseMode(page, 1);
  await page.locator('[role="alertdialog"] .actions button').first().click();
  await page.locator('.pick-body [role="group"]').waitFor();
  await page.locator('.pick header button').last().click();
  await page.locator('[role="dialog"] ul[aria-label]').waitFor();
  await blur(page);
}

/** 합치기: 열 수 없는 첨부 "계속" → 합치기 "합치기"를 눌러 결과 대화상자(첨부 목록 있음)까지 갑니다. */
async function toMergeDone(page: Page): Promise<void> {
  await toImportMerge(page);
  await page.locator('[role="alertdialog"] .actions button').first().click();
  await page.locator('[role="dialog"] .titles').waitFor();
  await page.locator('[role="dialog"] .actions button').last().click();
  await page.locator('[role="dialog"] ul[aria-label]').waitFor();
  await blur(page);
}

/** 가져오기에서 합치기 요약까지 갑니다. */
async function toMerge(page: Page): Promise<void> {
  await toImportMerge(page);
  await page.locator('[role="dialog"] .titles').waitFor();
  await blur(page);
}

/** 가져오기의 비밀번호 대화상자에서 "복구 키로 열기"를 눌러 복구 키 화면까지 갑니다. */
async function toRestoreRecovery(page: Page): Promise<void> {
  await openDataRow(page, 5);
  await page.locator('[role="dialog"] button.link').click();
  await page.locator('#pv-recovery').waitFor();
  await blur(page);
}

/** 설정 맨 위 Notice가 보일 때까지 기다립니다(백업 오류). merge면 고르기에서 합치기를 고른 뒤입니다. */
async function toSettingsNotice(page: Page, row: 4 | 5, merge = false): Promise<void> {
  await openDataRow(page, row);
  if (merge) await chooseMode(page, 0);
  await page.locator('.notice [role="note"]').waitFor();
  await blur(page);
}

/** 백업 대화상자 안의 마스터 비밀번호 칸(size="desk")은 본인 확인 대화상자와 같은 까닭의 예외입니다. */
const RESTORE_INPUT_EXEMPTION: Exemption = {
  ...LOCK_INPUT_EXEMPTION,
  selector: '#pv-restore-pw',
};

export const SCREENS: ScreenCase[] = [
  {
    id: 'desktop-splash',
    url: '/tests/harness/app.html?vault=pending',
    viewport: { width: 1280, height: 900 },
    compare: true,
    exemptions: LAUNCH_EXEMPTIONS,
  },
  {
    id: 'desktop-start',
    url: '/tests/harness/app.html?vault=none',
    viewport: { width: 1280, height: 900 },
    compare: true,
    exemptions: LAUNCH_EXEMPTIONS,
  },
  // 옛 볼트의 흔적이 남은 폴더. 깨짐 검사만 합니다.
  {
    id: 'desktop-start-remnants',
    url: '/tests/harness/app.html?vault=remnants',
    viewport: { width: 1280, height: 900 },
    compare: false,
    exemptions: LAUNCH_EXEMPTIONS,
  },
  {
    id: 'desktop-setup-password',
    url: '/tests/harness/app.html?vault=none',
    viewport: { width: 1280, height: 900 },
    prepare: toSetupPassword,
    compare: true,
    exemptions: STEP_EXEMPTIONS,
  },
  {
    id: 'medium-setup-password',
    url: '/tests/harness/app.html?vault=none',
    viewport: { width: 673, height: 841 },
    prepare: toSetupPassword,
    compare: true,
    exemptions: STEP_EXEMPTIONS,
  },
  {
    id: 'desktop-setup-recovery',
    url: '/tests/harness/app.html?vault=none',
    viewport: { width: 1280, height: 900 },
    prepare: toSetupRecovery,
    compare: true,
    exemptions: STEP_EXEMPTIONS,
  },
  {
    id: 'desktop-setup-verify',
    url: '/tests/harness/app.html?vault=none',
    viewport: { width: 1280, height: 900 },
    prepare: toSetupVerify,
    compare: true,
    exemptions: STEP_EXEMPTIONS,
  },
  {
    id: 'desktop-lock',
    url: '/tests/harness/app.html?vault=locked',
    viewport: { width: 1280, height: 900 },
    compare: true,
    exemptions: [...LAUNCH_EXEMPTIONS, LOCK_INPUT_EXEMPTION],
  },
  {
    id: 'medium-lock',
    url: '/tests/harness/app.html?vault=locked',
    viewport: { width: 673, height: 841 },
    compare: true,
    exemptions: [...LAUNCH_EXEMPTIONS, LOCK_INPUT_EXEMPTION],
  },
  {
    id: 'desktop-lock-outdated',
    url: '/tests/harness/app.html?vault=locked&unlock=app_too_old',
    viewport: { width: 1280, height: 900 },
    prepare: toOutdated,
    compare: true,
    exemptions: LAUNCH_EXEMPTIONS,
  },
  {
    id: 'desktop-recover',
    url: '/tests/harness/app.html?vault=locked',
    viewport: { width: 1280, height: 900 },
    prepare: toRecover,
    compare: true,
    exemptions: STEP_EXEMPTIONS,
  },
  // 틀린 비밀번호(desktop-lock-failed). 구현은 틀린 입력을 칸에서 비웁니다.
  {
    id: 'desktop-lock-failed',
    url: '/tests/harness/app.html?vault=locked',
    viewport: { width: 1280, height: 900 },
    prepare: (page) => failUnlock(page, 1),
    compare: true,
    exemptions: [...LAUNCH_EXEMPTIONS, LOCK_INPUT_EXEMPTION],
  },
  // 연속 두 번째 실패부터 앱 업데이트 안내와 링크(desktop-lock-failed-repeat).
  {
    id: 'desktop-lock-failed-repeat',
    url: '/tests/harness/app.html?vault=locked',
    viewport: { width: 1280, height: 900 },
    prepare: (page) => failUnlock(page, 2),
    compare: true,
    exemptions: [...LAUNCH_EXEMPTIONS, LOCK_INPUT_EXEMPTION],
  },
  // 무거운 볼트 설정(desktop-lock-heavy). 대화상자 뒤는 잠금 화면을 scrim으로 덮습니다.
  {
    id: 'desktop-lock-heavy',
    url: '/tests/harness/app.html?vault=locked&unlock=confirm_kdf',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await unlock(page);
      await page.locator('[role="alertdialog"]').waitFor();
    },
    compare: true,
    exemptions: [...LAUNCH_EXEMPTIONS, LOCK_INPUT_EXEMPTION],
  },
  // 복구 키가 맞은 뒤 새 비밀번호(최초 설정 1/3을 "1 / 3" 없이 씀).
  {
    id: 'desktop-recover-password',
    url: '/tests/harness/app.html?vault=locked',
    viewport: { width: 1280, height: 900 },
    prepare: toRecoverPassword,
    compare: false,
    exemptions: STEP_EXEMPTIONS,
  },
  // 메인 화면. 창 크기는 데스크톱 1440×900, 중간 673×841, 넓음 2560×1440입니다.
  // 예시 항목은 fakeVault.ts, 시각은 FAKE_NOW 기준이고, ?toast=는 복사 알림입니다.
  {
    id: 'desktop-main',
    url: '/tests/harness/app.html?vault=unlocked&toast=DATABASE_URL',
    viewport: { width: 1440, height: 900 },
    prepare: toMain,
    compare: true,
    exemptions: MAIN_EXEMPTIONS,
  },
  {
    id: 'wide-main',
    url: '/tests/harness/app.html?vault=unlocked&toast=DATABASE_URL',
    viewport: { width: 2560, height: 1440 },
    prepare: toMain,
    compare: true,
    exemptions: MAIN_EXEMPTIONS,
  },
  {
    id: 'medium-main',
    url: '/tests/harness/app.html?vault=unlocked&toast=DATABASE_URL',
    viewport: { width: 673, height: 841 },
    prepare: toMain,
    compare: true,
    exemptions: MAIN_EXEMPTIONS,
  },
  // 중간 구간의 사이드바 서랍(medium-nav). 열면 초점이 지금 메뉴로 갑니다(초점은 뺍니다).
  {
    id: 'medium-nav',
    url: '/tests/harness/app.html?vault=unlocked&toast=DATABASE_URL',
    viewport: { width: 673, height: 841 },
    prepare: openDrawer,
    compare: true,
    exemptions: MAIN_EXEMPTIONS,
  },
  // 중간 구간의 로그인 상세(medium-detail): 목록에서 GitHub을 고릅니다.
  {
    id: 'medium-detail',
    url: '/tests/harness/app.html?vault=unlocked&toast=password',
    viewport: { width: 673, height: 841 },
    prepare: async (page) => {
      await toMain(page);
      await page.locator('.list-col button', { hasText: 'GitHub' }).click();
      await page.locator('.detail h1', { hasText: 'GitHub' }).waitFor();
      await blur(page);
    },
    compare: true,
    exemptions: MAIN_EXEMPTIONS,
  },
  {
    id: 'desktop-empty',
    url: '/tests/harness/app.html?vault=unlocked&items=empty',
    viewport: { width: 1440, height: 900 },
    prepare: async (page) => {
      await page.locator('.empty-col h2').waitFor();
    },
    compare: true,
  },
  // 빠른 검색(⌘K, desktop-search). 대화상자 뒤는 메인 화면을 scrim으로 덮습니다.
  {
    id: 'desktop-search',
    url: '/tests/harness/app.html?vault=unlocked',
    viewport: { width: 1440, height: 900 },
    prepare: async (page) => {
      await toMain(page);
      await page.keyboard.press('ControlOrMeta+k');
      await page.locator('[role="dialog"] input').fill('api');
      await page.locator('[role="option"]').nth(2).waitFor();
    },
    compare: true,
    exemptions: MAIN_EXEMPTIONS,
  },
  // 보안 설정을 기본값으로 되돌림: 잠금 화면에서 열면 목록 위에 Notice가 있습니다.
  {
    id: 'desktop-settings-reset',
    url: '/tests/harness/app.html?vault=locked&unlock=settings_rejected',
    viewport: { width: 1440, height: 900 },
    prepare: async (page) => {
      await unlock(page);
      await page.locator('.list-col [role="note"]').waitFor();
      await toMain(page);
    },
    compare: true,
    exemptions: MAIN_EXEMPTIONS,
  },
  // 앱 밖에서 볼트 파일이 바뀜(desktop-file-changed, -merged): 열린 화면이 vault_file_change를 받아 목록 위에
  // Notice를 둡니다. 남긴 결과의 "항목 골라서 가져오기"는 desktop-restore-copy입니다.
  // 기준 화면이 없는 결과(비밀번호가 이김, 지워져 다시 만듦, 이 앱보다 새 버전의 "업데이트 방법")는 깨짐 검사만
  // 합니다.
  ...(
    [
      ['other_vault', 'desktop-file-changed', true],
      ['merged', 'desktop-file-changed-merged', true],
      ['merged_password', 'desktop-file-changed-merged-password', false],
      ['recreated', 'desktop-file-changed-recreated', false],
      ['app_too_old', 'desktop-file-changed-app-too-old', false],
      ['newer_key', 'desktop-file-changed-newer-key', false],
    ] as const
  ).map(([file, id, compare]) => ({
    id,
    url: `/tests/harness/app.html?vault=unlocked&file=${file}`,
    viewport: { width: 1440, height: 900 },
    prepare: async (page: Page) => {
      await page.locator('.list-col [role="note"]').waitFor();
      await toMain(page);
    },
    compare,
    exemptions: MAIN_EXEMPTIONS,
  })),
  // 기준 화면이 없는 상태: 제목 없이 살아난 항목, 드러낸 값, 검색 결과 없음, 직전 버전으로 엶.
  {
    id: 'desktop-main-revived',
    url: '/tests/harness/app.html?vault=unlocked&items=revived',
    viewport: { width: 1440, height: 900 },
    prepare: toMain,
    compare: false,
    exemptions: MAIN_EXEMPTIONS,
  },
  {
    id: 'desktop-main-revealed',
    url: '/tests/harness/app.html?vault=unlocked',
    viewport: { width: 1440, height: 900 },
    prepare: async (page) => {
      await toMain(page, true);
      await page
        .locator(
          '.detail button[aria-label$="DATABASE_URL 값 보기"], .detail button[aria-label="Show DATABASE_URL value"]',
        )
        .click();
      await page.locator('.detail .val.shown').first().waitFor();
    },
    compare: false,
    exemptions: [...MAIN_EXEMPTIONS, NARROW_SECRET_KEY_EXEMPTION],
  },
  {
    id: 'desktop-search-none',
    url: '/tests/harness/app.html?vault=unlocked',
    viewport: { width: 1440, height: 900 },
    prepare: async (page) => {
      await toMain(page);
      await page.locator('.list-col input[type="search"]').fill('zzz-none');
      await page.locator('.no-match').waitFor();
    },
    compare: false,
    exemptions: MAIN_EXEMPTIONS,
  },
  {
    id: 'desktop-main-from-backup',
    url: '/tests/harness/app.html?vault=locked&unlock=from_backup',
    viewport: { width: 1440, height: 900 },
    prepare: async (page) => {
      await unlock(page);
      await page.locator('.list-col [role="note"]').waitFor();
      await toMain(page);
    },
    compare: false,
    exemptions: MAIN_EXEMPTIONS,
  },
];

/**
 * 편집 화면(desktop-edit*)의 항목이 목록에서 몇 번째 줄인지입니다(fakeVault.ts sample의 최근 수정순): api-server, GitHub,
 * gcp-service-account.json, …, 공유기 관리자.
 */
const EDIT_ROWS = { env: 0, login: 1, file: 2, note: 5 } as const;

/** 편집 화면이 열릴 때까지 기다리고 초점을 뺍니다. */
async function toEdit(page: Page): Promise<void> {
  await page.locator('form.edit h1').waitFor();
  await blur(page);
}

/** 목록의 row번째 항목을 고르고 상세의 "편집"을 눌러 편집 화면을 엽니다(사용자와 같은 길). */
async function openEdit(page: Page, row: number): Promise<void> {
  await page.locator('.list-col .rows button').nth(row).click();
  await page.locator('.detail h1').waitFor();
  await page.locator('.detail .actions button').last().click();
  await toEdit(page);
}

/** 편집 화면: 화면 대조는 편집 영역만 그리는 하네스(760×900), 깨짐 검사는 실제 배치(목록 옆 상세 열)입니다. */
for (const [id, editCase] of [
  ['desktop-edit', 'login'],
  ['desktop-edit-env', 'env'],
  ['desktop-edit-note', 'note'],
  ['desktop-edit-file', 'file'],
] as const) {
  SCREENS.push(
    {
      id,
      url: `/tests/harness/edit.html?case=${editCase}`,
      viewport: { width: 760, height: 900 },
      prepare: toEdit,
      compare: true,
      breakage: false,
    },
    {
      id: `${id}-app`,
      url: '/tests/harness/app.html?vault=unlocked',
      viewport: { width: 1280, height: 900 },
      prepare: (page) => openEdit(page, EDIT_ROWS[editCase]),
      compare: false,
      exemptions: MAIN_EXEMPTIONS,
    },
  );
}

SCREENS.push(
  // 첨부를 iCloud 폴더에 저장할 때(desktop-save-warning). 대화상자 뒤는 편집 화면을 scrim으로 덮습니다.
  {
    id: 'desktop-save-warning',
    url: '/tests/harness/app.html?vault=unlocked&export=icloud',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await openEdit(page, EDIT_ROWS.file);
      await page.locator('form.edit .file button').nth(1).click();
      await page.locator('[role="alertdialog"]').waitFor();
    },
    compare: true,
    exemptions: MAIN_EXEMPTIONS,
  },
  // 기준 화면이 없는 상태: 새 항목, 삭제 확인, 저장 실패, 공개 칸 충돌, 다운로드 폴더 저장 경고.
  {
    id: 'desktop-edit-new',
    url: '/tests/harness/app.html?vault=unlocked',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await page.locator('.sort-line button').click();
      await toEdit(page);
    },
    compare: false,
    exemptions: MAIN_EXEMPTIONS,
  },
  {
    id: 'desktop-edit-delete',
    url: '/tests/harness/app.html?vault=unlocked',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await openEdit(page, EDIT_ROWS.login);
      await page.locator('form.edit .foot button').click();
      await page.locator('[role="alertdialog"]').waitFor();
    },
    compare: false,
    exemptions: MAIN_EXEMPTIONS,
  },
  {
    id: 'desktop-edit-failed',
    url: '/tests/harness/app.html?vault=unlocked&write=vault_changed',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await openEdit(page, EDIT_ROWS.login);
      await page.locator('form.edit button[type="submit"]').click();
      await page.locator('form.edit [role="note"]').waitFor();
      await blur(page);
    },
    compare: false,
    exemptions: MAIN_EXEMPTIONS,
  },
  {
    id: 'desktop-main-text-conflict',
    url: '/tests/harness/app.html?vault=unlocked&items=text-conflict',
    viewport: { width: 1440, height: 900 },
    prepare: (page) => toMain(page, true),
    compare: false,
    exemptions: MAIN_EXEMPTIONS,
  },
  {
    id: 'desktop-save-warning-downloads',
    url: '/tests/harness/app.html?vault=unlocked&export=downloads',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await openEdit(page, EDIT_ROWS.file);
      await page.locator('form.edit .file button').nth(1).click();
      await page.locator('[role="alertdialog"]').waitFor();
    },
    compare: false,
    exemptions: MAIN_EXEMPTIONS,
  },
  // 설정. 기기·확장·화면·데이터 묶음은 그 기능이 생길 때 더하므로 그 자리가 기준 화면과 다릅니다.
  {
    id: 'desktop-settings',
    url: '/tests/harness/app.html?vault=unlocked&ext=changed',
    viewport: { width: 1280, height: 900 },
    prepare: toSettings,
    compare: true,
  },
  // 브라우저 확장: 설정 묶음의 조건부 줄과 위 Notice, 확인 대화상자 둘. 기준 화면의 오른쪽 열은 기기 묶음(4단계) 아래에
  // 확장 묶음이 있고, 구현은 확장 묶음만 있어 그 자리가 위로 올라갑니다(desktop-settings와 같은 까닭).
  {
    id: 'desktop-settings-ext-notify',
    url: '/tests/harness/app.html?vault=unlocked&ext=notify',
    viewport: { width: 1280, height: 900 },
    prepare: toSettings,
    compare: true,
  },
  {
    id: 'desktop-settings-ext-remains',
    url: '/tests/harness/app.html?vault=unlocked&ext=changed&reregister=remains',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await toSettings(page);
      await page.getByRole('button', { name: /다시 등록|Register again/ }).click();
      await page.locator('.notice [role="note"]').waitFor();
      await blur(page);
    },
    compare: true,
  },
  {
    id: 'desktop-ext-confirm',
    url: '/tests/harness/app.html?vault=unlocked&extConfirm=mismatch',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await page.locator('[role="alertdialog"]').waitFor();
      await blur(page);
    },
    compare: true,
    // 대화상자 뒤는 메인 화면(inert)이라 그 검색 칸의 예외를 그대로 씁니다.
    exemptions: MAIN_EXEMPTIONS,
  },
  {
    id: 'desktop-ext-confirm-match',
    url: '/tests/harness/app.html?vault=unlocked&extConfirm=match',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await page.locator('[role="alertdialog"]').waitFor();
      await blur(page);
    },
    compare: true,
    // 대화상자 뒤는 메인 화면(inert)이라 그 검색 칸의 예외를 그대로 씁니다.
    exemptions: MAIN_EXEMPTIONS,
  },
  // 백업 내보내기·복원·가져오기. 대화상자 뒤는 설정(가져오기)이나 시작 화면(복원)을 scrim으로 덮습니다.
  {
    id: 'desktop-export',
    url: '/tests/harness/app.html?vault=unlocked&backup=saved',
    viewport: { width: 1280, height: 900 },
    prepare: toExport,
    compare: true,
  },
  {
    id: 'desktop-export-partial',
    url: '/tests/harness/app.html?vault=unlocked&backup=partial',
    viewport: { width: 1280, height: 900 },
    prepare: toExport,
    compare: true,
  },
  {
    id: 'desktop-backup-working',
    url: '/tests/harness/app.html?vault=unlocked&backup=hold&progress=4/12',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await openDataRow(page, 4);
      await page.locator('[role="dialog"][aria-busy="true"] [role="status"]').waitFor();
      await blur(page);
    },
    compare: true,
  },
  {
    id: 'desktop-restore-heavy',
    url: '/tests/harness/app.html?vault=unlocked&restore=heavy,password',
    viewport: { width: 1280, height: 900 },
    prepare: toImport,
    compare: true,
  },
  {
    id: 'desktop-restore-password',
    url: '/tests/harness/app.html?vault=unlocked&restore=password',
    viewport: { width: 1280, height: 900 },
    prepare: toImport,
    compare: true,
    exemptions: [RESTORE_INPUT_EXEMPTION],
  },
  {
    id: 'desktop-restore-blobs',
    url: '/tests/harness/app.html?vault=unlocked&restore=blobs',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await toImportMerge(page);
      await dialogReady(page);
    },
    compare: true,
  },
  {
    id: 'desktop-restore-mode',
    url: '/tests/harness/app.html?vault=unlocked',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await openDataRow(page, 5);
      await page.locator('[role="radiogroup"]').waitFor();
      await blur(page);
    },
    compare: true,
    exemptions: [RADIO_ROW_EXEMPTION],
  },
  // desktop-restore는 기준선 이전 사본(합치기를 골랐지만 골라서 가져오기로 보냄)의 Notice입니다.
  {
    id: 'desktop-restore',
    url: '/tests/harness/app.html?vault=unlocked&restore=before-baseline',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await toImportMerge(page);
      await pickReady(page);
    },
    compare: true,
    exemptions: [PICK_CHECK_EXEMPTION],
  },
  // 앱 밖 변경 Notice의 "항목 골라서 가져오기": 남긴 사본의 고르기 목록입니다. 이 길의 기준 화면은 없어 같은 고르기
  // 목록인 desktop-restore와 대조합니다. 제목("항목 골라서 가져오기"), 돌아가기("볼트로 돌아가기"), 파일 이름·만든
  // 날짜 줄과 까닭 Notice가 없는 것(남긴 파일은 앞의 Notice가 이미 알림)이 desktop-restore와 다릅니다.
  {
    id: 'desktop-restore-copy',
    design: 'desktop-restore',
    url: '/tests/harness/app.html?vault=unlocked&file=other_vault',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await page.locator('.list-col [role="note"] .action button').click();
      await pickReady(page);
    },
    compare: true,
    // 고르기 목록(position: fixed) 뒤의 메인 화면(inert)도 그려져 있어 메인 화면의 예외도 둡니다.
    exemptions: [...MAIN_EXEMPTIONS, PICK_CHECK_EXEMPTION],
  },
  {
    id: 'desktop-restore-whole',
    url: '/tests/harness/app.html?vault=none',
    viewport: { width: 1280, height: 900 },
    prepare: toRestoreWhole,
    compare: true,
    exemptions: LAUNCH_EXEMPTIONS,
  },
  {
    id: 'desktop-restore-remnants',
    url: '/tests/harness/app.html?vault=remnants',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await startRestore(page);
      await dialogReady(page);
    },
    compare: true,
    exemptions: LAUNCH_EXEMPTIONS,
  },
  // 결과(desktop-restore-done): 골라서 가져오기("항목 3개를 가져왔습니다")입니다.
  {
    id: 'desktop-restore-done',
    url: '/tests/harness/app.html?vault=unlocked&restore=blobs',
    viewport: { width: 1280, height: 900 },
    prepare: toRestoreDone,
    compare: true,
  },
  // 기준 화면이 없는 상태: 합치기 결과, 사용자가 고른 목록(Notice 없음), 다른 볼트 목록, 아무것도 고르지
  // 않음, 합칠 수 없다는 Notice의 버튼.
  {
    id: 'desktop-restore-merge-done',
    url: '/tests/harness/app.html?vault=unlocked&restore=blobs',
    viewport: { width: 1280, height: 900 },
    prepare: toMergeDone,
    compare: false,
  },
  {
    id: 'desktop-restore-pick-chosen',
    url: '/tests/harness/app.html?vault=unlocked',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await openDataRow(page, 5);
      await chooseMode(page, 1);
      await pickReady(page);
    },
    compare: false,
    exemptions: [PICK_CHECK_EXEMPTION],
  },
  {
    id: 'desktop-restore-pick-other-vault',
    url: '/tests/harness/app.html?vault=unlocked&restore=password',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await openDataRow(page, 5);
      await page.locator('#pv-restore-pw').fill(UNLOCK_PASSWORD);
      await page.locator('#pv-restore-pw').press('Enter');
      await pickReady(page);
    },
    compare: false,
    exemptions: [PICK_CHECK_EXEMPTION],
  },
  {
    id: 'desktop-restore-pick-none',
    url: '/tests/harness/app.html?vault=unlocked',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await openDataRow(page, 5);
      await chooseMode(page, 1);
      await page.locator('.pick-body [role="group"]').waitFor();
      for (const index of [0, 1, 2]) {
        await page.locator('.pick-body input[type="checkbox"]').nth(index).uncheck();
      }
      await blur(page);
    },
    compare: false,
    exemptions: [PICK_CHECK_EXEMPTION],
  },
  // 기준 화면이 없는 상태: 합치기 요약, 동기화 폴더 경고, 확인 중·쓰는 중, 복구 키 화면, 틀린 비밀번호,
  // 통째 복원의 새 비밀번호·결과, 각 오류 Notice, 손상되어 직전 버전으로 엶.
  {
    id: 'desktop-restore-merge',
    url: '/tests/harness/app.html?vault=unlocked',
    viewport: { width: 1280, height: 900 },
    prepare: toMerge,
    compare: false,
  },
  {
    id: 'desktop-export-warning',
    url: '/tests/harness/app.html?vault=unlocked&backup=icloud',
    viewport: { width: 1280, height: 900 },
    prepare: toExport,
    compare: false,
  },
  {
    id: 'desktop-export-warning-downloads',
    url: '/tests/harness/app.html?vault=unlocked&backup=downloads',
    viewport: { width: 1280, height: 900 },
    prepare: toExport,
    compare: false,
  },
  {
    id: 'desktop-backup-working-bare',
    url: '/tests/harness/app.html?vault=unlocked&backup=hold',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await openDataRow(page, 4);
      await dialogReady(page, true);
    },
    compare: false,
  },
  {
    id: 'desktop-restore-verifying',
    url: '/tests/harness/app.html?vault=unlocked&restore=hold-verify&progress=3/9',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await toImportMerge(page);
      await page.locator('[role="dialog"][aria-busy="true"] [role="status"]').waitFor();
      await blur(page);
    },
    compare: false,
  },
  {
    id: 'desktop-restore-writing',
    url: '/tests/harness/app.html?vault=unlocked&restore=hold-finish',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await toImportMerge(page);
      await page.locator('[role="dialog"] .titles').waitFor();
      await page.locator('[role="dialog"] .actions button').last().click();
      await dialogReady(page, true);
    },
    compare: false,
  },
  {
    id: 'desktop-restore-password-wrong',
    url: '/tests/harness/app.html?vault=unlocked&restore=password',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await openDataRow(page, 5);
      await page.locator('#pv-restore-pw').fill('example-wrong');
      await page.locator('#pv-restore-pw').press('Enter');
      await page.locator('#pv-restore-pw-message').waitFor();
      await blur(page);
    },
    compare: false,
    exemptions: [RESTORE_INPUT_EXEMPTION],
  },
  {
    id: 'desktop-restore-recover',
    url: '/tests/harness/app.html?vault=unlocked&restore=password',
    viewport: { width: 1280, height: 900 },
    prepare: toRestoreRecovery,
    compare: false,
    exemptions: STEP_EXEMPTIONS,
  },
  {
    id: 'desktop-restore-whole-recover',
    url: '/tests/harness/app.html?vault=none',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await startRestore(page);
      await page.locator('[role="dialog"] button.link').click();
      await page.locator('#pv-recovery').waitFor();
      await blur(page);
    },
    compare: false,
    // 시작 화면의 오브(LAUNCH)와 단계 화면의 오브(STEP) 예외가 같은 요소를 가리켜 앞의 것만 쓰입니다.
    exemptions: LAUNCH_EXEMPTIONS,
  },
  {
    id: 'desktop-restore-new-password',
    url: '/tests/harness/app.html?vault=none',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await startRestore(page);
      await page.locator('[role="dialog"] button.link').click();
      await page.locator('#pv-recovery').fill(RECOVERY_WORDS.join(' '));
      await page.locator(STEP_ACTION).click();
      await page.locator('#pv-new-pw').waitFor();
      await blur(page);
    },
    compare: false,
    exemptions: LAUNCH_EXEMPTIONS,
  },
  {
    id: 'desktop-restore-whole-done',
    url: '/tests/harness/app.html?vault=none&restore=blobs',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await startRestore(page);
      await page.locator('#pv-restore-pw').fill(UNLOCK_PASSWORD);
      await page.locator('#pv-restore-pw').press('Enter');
      await page.locator('[role="alertdialog"] .actions button').first().click();
      await page.locator('[role="dialog"] .counts').waitFor();
      await page.locator(DIALOG_PRIMARY).last().click();
      await page.locator('[role="dialog"] ul[aria-label]').waitFor();
      await blur(page);
    },
    compare: false,
    exemptions: LAUNCH_EXEMPTIONS,
  },
  {
    id: 'desktop-restore-whole-blobs',
    url: '/tests/harness/app.html?vault=none&restore=blobs',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await startRestore(page);
      await page.locator('#pv-restore-pw').fill(UNLOCK_PASSWORD);
      await page.locator('#pv-restore-pw').press('Enter');
      await page.locator('[role="alertdialog"]').waitFor();
      await blur(page);
    },
    compare: false,
    exemptions: LAUNCH_EXEMPTIONS,
  },
  {
    id: 'desktop-restore-heavy-whole',
    url: '/tests/harness/app.html?vault=remnants&restore=heavy',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await startRestore(page);
      await page.locator('[role="alertdialog"] .actions button').first().click();
      await page.locator('[role="alertdialog"] .file').waitFor();
      await blur(page);
    },
    compare: false,
    exemptions: LAUNCH_EXEMPTIONS,
  },
  {
    id: 'desktop-settings-backup-failed',
    url: '/tests/harness/app.html?vault=unlocked&backup=vault_changed',
    viewport: { width: 1280, height: 900 },
    prepare: (page) => toSettingsNotice(page, 4),
    compare: false,
  },
  {
    id: 'desktop-settings-backup-in-vault-folder',
    url: '/tests/harness/app.html?vault=unlocked&backup=backup_in_vault_folder',
    viewport: { width: 1280, height: 900 },
    prepare: (page) => toSettingsNotice(page, 4),
    compare: false,
  },
  {
    id: 'desktop-settings-backup-too-large',
    url: '/tests/harness/app.html?vault=unlocked&backup=backup_too_large',
    viewport: { width: 1280, height: 900 },
    prepare: (page) => toSettingsNotice(page, 4),
    compare: false,
  },
  {
    id: 'desktop-settings-import-invalid',
    url: '/tests/harness/app.html?vault=unlocked&restoreError=backup_invalid',
    viewport: { width: 1280, height: 900 },
    prepare: (page) => toSettingsNotice(page, 5),
    compare: false,
  },
  {
    id: 'desktop-settings-import-too-old',
    url: '/tests/harness/app.html?vault=unlocked&restoreError=backup_app_too_old',
    viewport: { width: 1280, height: 900 },
    prepare: (page) => toSettingsNotice(page, 5),
    compare: false,
  },
  {
    id: 'desktop-settings-import-kdf',
    url: '/tests/harness/app.html?vault=unlocked&restoreError=backup_kdf_out_of_range',
    viewport: { width: 1280, height: 900 },
    prepare: (page) => toSettingsNotice(page, 5),
    compare: false,
  },
  {
    id: 'desktop-settings-import-changed',
    url: '/tests/harness/app.html?vault=unlocked&restoreError=backup_changed',
    viewport: { width: 1280, height: 900 },
    prepare: (page) => toSettingsNotice(page, 5),
    compare: false,
  },
  {
    id: 'desktop-settings-import-key-unknown',
    url: '/tests/harness/app.html?vault=unlocked&restoreError=backup_key_unknown',
    viewport: { width: 1280, height: 900 },
    prepare: (page) => toSettingsNotice(page, 5),
    compare: false,
  },
  {
    id: 'desktop-settings-import-nothing-new',
    url: '/tests/harness/app.html?vault=unlocked&restore=nothing-new',
    viewport: { width: 1280, height: 900 },
    prepare: (page) => toSettingsNotice(page, 5, true),
    compare: false,
  },
  {
    id: 'desktop-settings-import-cannot-merge',
    url: '/tests/harness/app.html?vault=unlocked&restore=cannot-merge',
    viewport: { width: 1280, height: 900 },
    prepare: (page) => toSettingsNotice(page, 5, true),
    compare: false,
  },
  {
    id: 'desktop-settings-import-save-failed',
    url: '/tests/harness/app.html?vault=unlocked&restoreError=save_failed&restoreErrorAt=finish',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await toImportMerge(page);
      await page.locator('[role="dialog"] .titles').waitFor();
      await page.locator('[role="dialog"] .actions button').last().click();
      await page.locator('.notice [role="note"]').waitFor();
      await blur(page);
    },
    compare: false,
  },
  {
    id: 'desktop-start-restore-failed',
    url: '/tests/harness/app.html?vault=none&restoreError=backup_invalid',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await startRestore(page);
      await page.locator('.choices').waitFor();
      await page.locator('[role="note"]').waitFor();
      await blur(page);
    },
    compare: false,
    exemptions: LAUNCH_EXEMPTIONS,
  },
  {
    id: 'desktop-start-restore-changed',
    url: '/tests/harness/app.html?vault=remnants&restoreError=backup_changed&restoreErrorAt=verify',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await startRestore(page);
      await page.locator('[role="alertdialog"] .actions button').first().click();
      await page.locator('#pv-restore-pw').fill(UNLOCK_PASSWORD);
      await page.locator('#pv-restore-pw').press('Enter');
      await page.locator('[role="note"] button').waitFor();
      await blur(page);
    },
    compare: false,
    exemptions: LAUNCH_EXEMPTIONS,
  },
  {
    id: 'desktop-main-set-aside',
    url: '/tests/harness/app.html?vault=locked&unlock=set_aside',
    viewport: { width: 1440, height: 900 },
    prepare: async (page) => {
      await unlock(page);
      await page.locator('.list-col [role="note"]').waitFor();
      await toMain(page);
    },
    compare: false,
    exemptions: MAIN_EXEMPTIONS,
  },
  {
    id: 'desktop-settings-auto-lock',
    url: '/tests/harness/app.html?vault=unlocked',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await openSettingsRow(page, 0);
      await page.locator('[role="radiogroup"]').waitFor();
      await blur(page);
    },
    compare: true,
  },
  {
    id: 'desktop-settings-clipboard',
    url: '/tests/harness/app.html?vault=unlocked',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await openSettingsRow(page, 1);
      await page.locator('[role="radiogroup"]').waitFor();
      await blur(page);
    },
    compare: true,
  },
  {
    id: 'desktop-confirm-setting',
    url: '/tests/harness/app.html?vault=unlocked',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await toConfirmSetting(page);
      await blur(page);
    },
    compare: true,
    exemptions: [CONFIRM_INPUT_EXEMPTION],
  },
  {
    id: 'desktop-confirm-setting-wrong',
    url: '/tests/harness/app.html?vault=unlocked',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await toConfirmSetting(page);
      await page.locator('#pv-confirm-setting').fill('example-wrong');
      await page.locator('[role="dialog"] .actions button').last().click();
      await page.locator('#pv-confirm-setting-message').waitFor();
      await blur(page);
    },
    compare: true,
    exemptions: [CONFIRM_INPUT_EXEMPTION],
  },
  {
    id: 'desktop-change-password',
    url: '/tests/harness/app.html?vault=unlocked',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await toChangePassword(page);
    },
    compare: true,
    exemptions: [...STEP_EXEMPTIONS, LEAKED_CHECK_EXEMPTION],
  },
  {
    id: 'desktop-change-password-leaked',
    url: '/tests/harness/app.html?vault=unlocked',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await toChangePassword(page);
      await page.locator('input[name="leaked"]').check();
      await blur(page);
    },
    compare: true,
    exemptions: [...STEP_EXEMPTIONS, LEAKED_CHECK_EXEMPTION],
  },
  {
    id: 'desktop-change-password-wrong',
    url: '/tests/harness/app.html?vault=unlocked',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await toChangePassword(page, 'example-wrong');
      await page.locator(STEP_ACTION).click();
      await page.locator('#pv-cur-pw-message').waitFor();
      await fillNewPassword(page);
      await blur(page);
    },
    compare: true,
    exemptions: [...STEP_EXEMPTIONS, LEAKED_CHECK_EXEMPTION],
  },
  {
    id: 'desktop-settings-done',
    url: '/tests/harness/app.html?vault=unlocked',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await toChangePassword(page, UNLOCK_PASSWORD);
      await page.locator(STEP_ACTION).click();
      await page.locator('.notice [role="note"]').waitFor();
      await blur(page);
    },
    compare: true,
  },
  {
    id: 'desktop-reissue',
    url: '/tests/harness/app.html?vault=unlocked',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await toReissue(page);
    },
    compare: true,
    exemptions: STEP_EXEMPTIONS,
  },
  {
    id: 'desktop-reissue-blocked',
    url: '/tests/harness/app.html?vault=unlocked&blocked=sync',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await toReissue(page);
    },
    compare: true,
    exemptions: STEP_EXEMPTIONS,
  },
  // 혼자 쓰는 볼트의 재발급 막힘: 막힘 Notice에 "기기 동기화" 버튼이 없습니다.
  {
    id: 'desktop-reissue-blocked-solo',
    url: '/tests/harness/app.html?vault=unlocked&blocked=attachments',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await toReissue(page);
    },
    compare: true,
    exemptions: STEP_EXEMPTIONS,
  },
  {
    id: 'desktop-reissue-words',
    url: '/tests/harness/app.html?vault=unlocked',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await toReissueWords(page);
      await blur(page);
    },
    compare: true,
    exemptions: STEP_EXEMPTIONS,
  },
  {
    id: 'desktop-reissue-verify',
    url: '/tests/harness/app.html?vault=unlocked',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await toReissueWords(page);
      await page.locator(STEP_ACTION).click();
      await page.locator('#pv-word-3').waitFor();
      await blur(page);
    },
    compare: true,
    exemptions: STEP_EXEMPTIONS,
  },
  // 업데이트 방법(desktop-update-help). 대화상자 뒤는 앱 버전 안내 화면을 scrim으로 덮습니다.
  // 기준 화면의 버전(0.3.0, 0.4.0)과 가짜 백엔드의 버전(1.2, 1.4, desktop-lock-outdated)이 다릅니다.
  {
    id: 'desktop-update-help',
    url: '/tests/harness/app.html?vault=locked&unlock=app_too_old',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await toOutdated(page);
      await page.locator('.outdated button.link').click();
      await page.locator('[role="dialog"]').waitFor();
      await blur(page);
    },
    compare: true,
    exemptions: LAUNCH_EXEMPTIONS,
  },
);

/**
 * 가져올 줄(CheckRow)과 흔적 정리 줄의 체크 상자는 18px이고, 누르는 곳은 줄 전체 label(58px, 흔적 정리 45px
 * 이상)입니다. 비밀번호 변경 체크 상자(LEAKED_CHECK_EXEMPTION)와 같은 까닭입니다. 좁음·중간 구간만 봅니다.
 */
const IMPORT_CHECK_EXEMPTION: Exemption = {
  ...LEAKED_CHECK_EXEMPTION,
  selector: '.check-row input, .step input',
  reason:
    '체크 상자를 감싼 줄 전체 label(44px 이상)이 누르는 곳입니다(desktop-cleanup의 18px 체크 상자)',
};

/** 설정의 데이터 묶음 "메모장에서 가져오기"로 가져오기 화면을 엽니다. */
async function toNotesImport(page: Page): Promise<void> {
  await toSettings(page);
  // 메모장 가져오기 줄을 이름으로 찾습니다(묶음 순서나 줄 모양에 기대지 않음).
  await page.getByRole('button', { name: /메모장에서 가져오기|Import from notes/ }).click();
  await page.locator('#pv-import-src').waitFor();
}

/**
 * 왼쪽 칸에 페이지 언어의 예시 글(fakeImportText)을 넣고(입력 이벤트) 미리보기가 그려질 때까지 기다립니다. `cut`은
 * 글의 일부만 넣을 때 씁니다.
 */
async function fillImport(
  page: Page,
  ready: string,
  cut: (text: string) => string = (text) => text,
): Promise<void> {
  const lang = await page.evaluate(() => navigator.language);
  await toNotesImport(page);
  await page
    .locator('#pv-import-src')
    .fill(cut(fakeImportText(lang.startsWith('en') ? 'en' : 'ko')));
  await page.locator(ready).waitFor();
  await page.locator('#pv-import-src').evaluate((field: HTMLTextAreaElement) => {
    field.scrollTop = 0;
  });
  await blur(page);
}

// 메모장 가져오기. 오류 화면은 가짜 백엔드가 512 KB
// 초과로 거부하게 하고(?importError) 앞 여섯 줄(빈 줄 포함)과 "…"를 넣습니다. 흔적 정리 안내는
// Windows(메모장 탭 줄)로 띄우고 첫 줄을 눌러 둡니다. 대화상자 뒤는 비운 가져오기 화면을
// scrim으로 덮습니다.
SCREENS.push(
  {
    id: 'desktop-import',
    url: '/tests/harness/app.html?vault=unlocked',
    viewport: { width: 1280, height: 900 },
    prepare: (page) => fillImport(page, '.found .list'),
    compare: true,
    exemptions: [IMPORT_CHECK_EXEMPTION],
  },
  {
    id: 'desktop-import-empty',
    url: '/tests/harness/app.html?vault=unlocked',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await toNotesImport(page);
      await page.locator('.found .empty').waitFor();
      await blur(page);
    },
    compare: true,
  },
  {
    id: 'desktop-import-error',
    url: '/tests/harness/app.html?vault=unlocked&importError=import_too_large',
    viewport: { width: 1280, height: 900 },
    prepare: (page) =>
      fillImport(page, '.hint.error', (text) => text.split('\n').slice(0, 6).join('\n') + '\n…'),
    compare: true,
  },
  {
    id: 'desktop-cleanup',
    url: '/tests/harness/app.html?vault=unlocked&platform=windows',
    viewport: { width: 1280, height: 900 },
    prepare: async (page) => {
      await fillImport(page, '.found .list');
      await page.locator('header button').last().click();
      await page.locator('[role="dialog"] input[type="checkbox"]').first().click();
      await blur(page);
    },
    compare: true,
    exemptions: [IMPORT_CHECK_EXEMPTION],
  },
);

export const THEMES = ['dark', 'light'] as const;
export const LANGS = [
  { lang: 'ko', locale: 'ko-KR' },
  { lang: 'en', locale: 'en-US' },
] as const;
