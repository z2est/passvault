// 기준 화면과 구현 화면을 같은 크기로 찍어 비교합니다.
// 기준 화면 스크린샷을 기준 이미지로 저장하고, 구현 화면을 toHaveScreenshot으로 비교합니다.
// 차이 비율은 기록만 하고 테스트를 실패로 만들지 않습니다. 판정은 검수에서 합니다.
// 기준 이미지와 차이 이미지는 커밋하지 않습니다(VISUAL_OUT 아래).
import { copyFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import type { Page, TestInfo } from '@playwright/test';
import { expect } from './fixtures';
import { VISUAL_OUT } from './paths';
import type { ScreenCase } from './screens';

/** 화면이 그려질 때까지 기다립니다: 글꼴, 이미지, 두 번의 프레임. */
export async function settle(page: Page): Promise<void> {
  await page.evaluate(async () => {
    await document.fonts.ready;
    await Promise.all(
      [...document.images].map((img) =>
        img.complete ? undefined : img.decode().catch(() => undefined),
      ),
    );
    await new Promise<void>((resolve) =>
      requestAnimationFrame(() => requestAnimationFrame(() => resolve())),
    );
  });
}

/** 창 크기를 맞추고 주소를 열어 그려질 때까지 기다립니다. */
export async function openAt(
  page: Page,
  url: string,
  size: { width: number; height: number },
): Promise<void> {
  await page.setViewportSize({ width: size.width, height: size.height });
  await page.goto(url);
  await settle(page);
}

/** 화면 목록의 한 화면을 열고 준비 조작(prepare)까지 마칩니다. 화면 대조와 깨짐 검사가 함께 씁니다. */
export async function openScreen(
  page: Page,
  screen: ScreenCase,
  size: { width: number; height: number } = screen.viewport,
): Promise<void> {
  await openAt(page, screen.url, size);
  if (screen.prepare !== undefined) {
    await screen.prepare(page);
    await settle(page);
  }
}

export interface DiffRecord {
  kind: 'screen' | 'component';
  /** 기록 이름입니다. 예: desktop-splash-dark-ko, Button-light */
  name: string;
  width: number;
  height: number;
  /** 다른 화소 비율(0~1)입니다. 크기가 다르면 1입니다. */
  ratio: number;
  diffPixels: number;
  totalPixels: number;
  /** 기준 화면과 구현의 이미지 크기가 달라 비교하지 못했습니다. */
  sizeMismatch: boolean;
}

function out(...parts: string[]): string {
  return join(VISUAL_OUT, ...parts);
}

function writeOut(path: string, data: Buffer | string): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, data);
}

export interface CompareInput {
  kind: DiffRecord['kind'];
  /** 이미지·기록 이름입니다. 기준 이미지 경로(snapshotPath)도 이 이름입니다. */
  name: string;
  /** 기준 화면을 연 페이지(같은 크기)입니다. */
  designPage: Page;
  /** 구현을 연 페이지입니다. 이미 그려진 상태여야 합니다. */
  implPage: Page;
  testInfo: TestInfo;
  /** 찍을 영역입니다. 없으면 보이는 창 전체입니다. */
  clip?: { x: number; y: number; width: number; height: number };
}

/**
 * toHaveScreenshot의 화소 비교 허용치입니다. 0이면 색 값이 조금이라도 다른 화소는 모두 "다름"입니다.
 * 기본값(0.2)은 pixelmatch의 YIQ 차이 4% 아래를 같다고 보아 토큰 쌍(--bg↔--panel, --text↔--text-2,
 * --warn↔--danger 등)의 색 차이를 0%로 기록했습니다. 안티에일리어싱 화소는 pixelmatch가
 * 따로 빼므로(includeAA 기본 false) 글꼴 렌더링 차이는 크게 늘지 않습니다. compare-selftest.pw.ts가
 * 토큰 쌍이 0%가 아닌 것을 고정합니다.
 */
export const PIXEL_THRESHOLD = 0;

/**
 * 기준 화면과 구현을 찍어 비교하고 기록을 남깁니다.
 * 이미지는 baseline/, impl/(구현), diff/(차이)에 `<name>.png`로 둡니다.
 */
export async function compareWithDesign(input: CompareInput): Promise<DiffRecord> {
  const record = await measureDiff(input);
  writeOut(out('records', `${input.name}.json`), JSON.stringify(record, null, 2));
  input.testInfo.annotations.push({
    type: 'diff',
    description: `${input.name}: ${(record.ratio * 100).toFixed(2)}%`,
  });
  return record;
}

/** 비교만 하고 records/에는 쓰지 않습니다(compare-selftest가 씁니다). */
export async function measureDiff(input: CompareInput): Promise<DiffRecord> {
  const { kind, name, designPage, implPage, testInfo, clip } = input;
  const shotOptions = clip === undefined ? {} : { clip };
  await Promise.all([settle(designPage), settle(implPage)]);

  const baselinePath = testInfo.snapshotPath(`${name}.png`);
  const baseline = await designPage.screenshot({ ...shotOptions, scale: 'css' });
  writeOut(baselinePath, baseline);
  const implShot = await implPage.screenshot({ ...shotOptions, scale: 'css' });
  writeOut(out('impl', `${name}.png`), implShot);

  const size = clip ?? implPage.viewportSize() ?? { width: 0, height: 0 };
  const totalPixels = size.width * size.height;
  let record: DiffRecord = {
    kind,
    name,
    width: size.width,
    height: size.height,
    ratio: 0,
    diffPixels: 0,
    totalPixels,
    sizeMismatch: false,
  };

  // toHaveScreenshot은 다르면 던집니다. 던진 메시지에서 비율을 읽어 기록만 합니다.
  // Playwright를 1.61.0으로 고정했으므로 메시지 형식이 바뀌지 않습니다. 읽지 못하면 그대로 실패합니다.
  try {
    await expect(implPage).toHaveScreenshot(`${name}.png`, {
      maxDiffPixelRatio: 0,
      threshold: PIXEL_THRESHOLD,
      ...shotOptions,
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    const different = /(\d+) pixels \(ratio ([\d.]+) of all image pixels\) are different/.exec(
      message,
    );
    if (different !== null) {
      // 메시지의 비율은 소수 둘째 자리로 어림한 값이라, 화소 수로 다시 셉니다.
      const diffPixels = Number(different[1]);
      record = { ...record, diffPixels, ratio: diffPixels / totalPixels };
    } else if (/Expected an image \d+px by \d+px, received \d+px by \d+px/.test(message)) {
      record = { ...record, ratio: 1, diffPixels: totalPixels, sizeMismatch: true };
    } else {
      throw error;
    }
    const diff = testInfo.attachments.find((a) => a.name === `${name}-diff.png`);
    if (diff?.path !== undefined) {
      mkdirSync(out('diff'), { recursive: true });
      copyFileSync(diff.path, out('diff', `${name}.png`));
    }
  }

  return record;
}
