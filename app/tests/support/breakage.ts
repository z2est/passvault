// 깨짐 검사입니다. 구현 화면을 열어 아래를 찾습니다.
// - overflow: 가로 넘침. 문서의 스크롤 폭(320 미만 제외)뿐 아니라, 요소 상자가 창 밖이나 overflow: hidden·clip
//   조상의 상자 밖으로 나간 것과, 가로로 스크롤되는 영역(auto·scroll인데 내용이 더 넓음)도 봅니다.
//   글자가 없는 요소(아이콘 버튼, 빈 상자)도 봅니다. 스크롤 영역 안의 요소는 그 영역 안이면 됩니다.
// - clipped: 잘린 문구(scrollWidth·scrollHeight가 상자보다 큼, 말줄임 지정 제외. 글자가 창 밖이나
//   overflow: hidden 조상 밖으로 나간 것도 포함)
// - small-target: 44px 미만 누름 영역(좁음·중간 구간만)
// - small-font: 12px 미만 글자. 글자 노드가 없는 input·textarea·select의 값과 placeholder도 봅니다.
// - blurry-image: 그려진 너비 × devicePixelRatio보다 원본이 작은 이미지(흐림)
// 찾은 것은 실패로 만듭니다. 예외는 화면 목록(screens.ts)의 exemptions에 선택자, 적용되는 변형(크기·배율), 이유를
// 적습니다. 적용되는 변형에서 쓰이지 않은 예외는 실패입니다(unused-exemption).
import { readFileSync } from 'node:fs';
import type { Page } from '@playwright/test';
import { DESIGN_DIR } from './paths';

const { layout } = JSON.parse(readFileSync(`${DESIGN_DIR}/tokens.json`, 'utf8')) as {
  layout: { tokens: { name: string; value: string }[] };
};

export type FindingKind =
  'overflow' | 'clipped' | 'small-target' | 'small-font' | 'blurry-image' | 'unused-exemption';

export interface Finding {
  kind: FindingKind;
  /** 요소를 알아볼 수 있는 설명입니다. */
  where: string;
  detail: string;
  /** 페이지 안에서 정한 값입니다: 이 예외(options.exemptions의 순서)에 걸렸습니다. */
  exemptedBy?: number;
}

export interface Exemption {
  kind: Exclude<FindingKind, 'unused-exemption'>;
  /** 걸린 요소나 그 조상이 이 선택자와 맞으면 뺍니다(closest). */
  selector: string;
  /**
   * 예외가 적용되는 변형입니다: 크기 `1280x900`, 2배 화면 `1280x900-2x`, 글자 배율 `1280x900-text2x`.
   * 이 변형에서 쓰이지 않으면 실패하므로 필요한 변형만 적습니다.
   */
  when: string[];
  reason: string;
}

export interface BreakageOptions {
  /** 44px 미만 누름 영역을 찾습니다(좁음·중간 구간). */
  checkTargets: boolean;
  /** 이 값(CSS px)보다 작은 글자를 찾습니다. */
  minFont: number;
  minTarget: number;
  /** 이 변형에 적용되는 예외입니다(Finding.exemptedBy가 이 배열의 순서입니다). */
  exemptions: Pick<Exemption, 'kind' | 'selector'>[];
}

export const SIZES = [
  { width: 320, height: 568, name: '작은 휴대폰' },
  { width: 390, height: 844, name: '기본 휴대폰' },
  { width: 430, height: 932, name: '큰 휴대폰' },
  { width: 844, height: 390, name: '휴대폰 가로' },
  { width: 673, height: 841, name: '폴더블 안쪽 화면' },
  { width: 744, height: 1133, name: '작은 태블릿 세로' },
  { width: 720, height: 480, name: '데스크톱 최소 창' },
  { width: 1280, height: 900, name: '데스크톱' },
  { width: 1920, height: 1080, name: 'FHD 모니터' },
  { width: 2560, height: 1440, name: 'QHD 모니터' },
] as const;

function layoutPx(name: string): number {
  const token = layout.tokens.find((t) => t.name === name);
  const value = Number.parseInt(token?.value ?? '', 10);
  if (Number.isNaN(value)) throw new Error(`design/tokens.json의 ${name}을 읽지 못했습니다`);
  return value;
}

const BP_MEDIUM = layoutPx('bp-medium');
const BP_WIDE = layoutPx('bp-wide');

/**
 * 구간 경계는 design/tokens.json의 layout 토큰입니다. 앱의 tierOf(app/src/lib/viewport.svelte.ts)와 일부러
 * 따로 둡니다: 룬을 쓰는 앱 파일을 Node에서 읽을 수 없고, 구간 전환 테스트가 앱의 판정을 독립된 기대값과
 * 견주어야 하기 때문입니다.
 */
export function tierOfWidth(width: number): 'narrow' | 'medium' | 'wide' {
  if (width >= BP_WIDE) return 'wide';
  if (width >= BP_MEDIUM) return 'medium';
  return 'narrow';
}

/** 페이지 안에서 도는 검사입니다. page.evaluate로 보내므로 바깥 값을 쓰지 않고 인자만 씁니다. */
async function collect(options: BreakageOptions): Promise<Finding[]> {
  const findings: Finding[] = [];
  const vw = window.innerWidth;
  const dpr = window.devicePixelRatio;
  const root = document.documentElement;
  const describe = (el: Element): string => {
    const id = el.id === '' ? '' : `#${el.id}`;
    const cls = el.classList.length === 0 ? '' : `.${[...el.classList].join('.')}`;
    const text = (el.textContent ?? '').trim().replace(/\s+/g, ' ').slice(0, 24);
    return `${el.tagName.toLowerCase()}${id}${cls}${text === '' ? '' : ` "${text}"`}`;
  };
  const push = (kind: FindingKind, el: Element, detail: string): void => {
    const exemptedBy = options.exemptions.findIndex(
      (e) => e.kind === kind && el.closest(e.selector) !== null,
    );
    findings.push({
      kind,
      where: describe(el),
      detail,
      ...(exemptedBy >= 0 ? { exemptedBy } : {}),
    });
  };
  const scrolls = (overflow: string): boolean => overflow === 'auto' || overflow === 'scroll';
  const hides = (overflow: string): boolean => overflow === 'hidden' || overflow === 'clip';
  /** 여러 줄 말줄임(-webkit-line-clamp)을 건 요소입니다. 넘친 줄은 의도한 말줄임입니다(ListRow 제목). */
  const lineClamped = (style: CSSStyleDeclaration): boolean => {
    const clamp = style.getPropertyValue('-webkit-line-clamp');
    return clamp !== '' && clamp !== 'none';
  };

  /**
   * rect(요소 상자나 글자 상자)가 창이나 자르는 조상(overflow: hidden·clip)의 상자 밖으로 나갔는지 봅니다.
   * 포함 블록 사슬을 따라 올라갑니다: 절대 배치는 가장 가까운 배치된 조상까지 건너뛰고, 고정 배치는 조상에게
   * 잘리지 않습니다. 스크롤 영역(auto·scroll)을 만나면 그 위쪽은 그 축에서 보지 않습니다.
   */
  const outside = (rect: DOMRect, el: Element): string => {
    let freeX = false;
    let freeY = false;
    let cur: Element = el;
    while (cur !== root) {
      const position = getComputedStyle(cur).position;
      if (position === 'fixed') return '';
      let parent: Element | null = cur.parentElement;
      if (position === 'absolute') {
        while (parent !== null && parent !== root) {
          const s = getComputedStyle(parent);
          if (s.position !== 'static' || s.transform !== 'none') break;
          parent = parent.parentElement;
        }
      }
      if (parent === null || parent === root) break;
      const s = getComputedStyle(parent);
      const box = parent.getBoundingClientRect();
      if (!freeX) {
        if (scrolls(s.overflowX)) freeX = true;
        else if (hides(s.overflowX) && (rect.left < box.left - 1 || rect.right > box.right + 1)) {
          return `${describe(parent)}의 가장자리 밖`;
        }
      }
      if (!freeY) {
        if (scrolls(s.overflowY)) freeY = true;
        else if (hides(s.overflowY) && (rect.top < box.top - 1 || rect.bottom > box.bottom + 1)) {
          return `${describe(parent)}의 가장자리 밖`;
        }
      }
      cur = parent;
    }
    return !freeX && (rect.left < -1 || rect.right > vw + 1) ? '창 밖' : '';
  };

  const scrollWidth = Math.max(root.scrollWidth, document.body.scrollWidth);
  if (vw >= 320 && scrollWidth > vw) {
    findings.push({
      kind: 'overflow',
      where: 'document',
      detail: `스크롤 폭 ${scrollWidth}px > 창 폭 ${vw}px`,
    });
  }

  const isRendered = (el: Element): boolean => {
    const rect = el.getBoundingClientRect();
    const style = getComputedStyle(el);
    // 1px 이하 상자는 화면 읽기용 숨김 요소입니다.
    return (
      rect.width > 1 && rect.height > 1 && style.visibility !== 'hidden' && style.display !== 'none'
    );
  };

  const targetSelector = [
    'button',
    'a[href]',
    'input:not([type="hidden"])',
    'select',
    'textarea',
    'summary',
    '[role="button"]',
    '[role="link"]',
    '[role="switch"]',
    '[role="checkbox"]',
    '[role="radio"]',
    '[role="tab"]',
    '[role="menuitem"]',
    '[tabindex]:not([tabindex="-1"])',
  ].join(',');

  const images: [HTMLImageElement, number][] = [];
  for (const el of document.body.querySelectorAll('*')) {
    if (el.tagName === 'SCRIPT' || el.tagName === 'STYLE' || !isRendered(el)) continue;
    const style = getComputedStyle(el);
    const rect = el.getBoundingClientRect();
    const textNodes = [...el.childNodes].filter(
      (node) => node.nodeType === Node.TEXT_NODE && (node.textContent ?? '').trim() !== '',
    );

    if (options.checkTargets && el.matches(targetSelector)) {
      if (rect.width < options.minTarget || rect.height < options.minTarget) {
        push('small-target', el, `${Math.round(rect.width)}×${Math.round(rect.height)}px`);
      }
    }

    // 글자가 없는 요소(아이콘 버튼, 빈 상자, 이미지)의 상자가 창이나 자르는 조상 밖으로 나갔는지 봅니다.
    // 글자가 있는 요소는 아래에서 글자 상자로 봅니다.
    if (textNodes.length === 0) {
      const where = outside(rect, el);
      if (where !== '') push('overflow', el, `상자가 ${where}으로 나갔습니다`);
    }

    // 가로로 스크롤되는 영역은 가로 넘침입니다.
    if (scrolls(style.overflowX) && el.clientWidth > 0 && el.scrollWidth > el.clientWidth + 1) {
      push(
        'overflow',
        el,
        `가로로 스크롤됩니다(내용 ${el.scrollWidth}px > 상자 ${el.clientWidth}px)`,
      );
    }

    // 폼 요소의 값과 placeholder는 글자 노드가 없어도 글자 크기를 봅니다.
    if (
      el instanceof HTMLInputElement ||
      el instanceof HTMLTextAreaElement ||
      el instanceof HTMLSelectElement
    ) {
      const valueSize = Number.parseFloat(style.fontSize);
      if (valueSize < options.minFont) push('small-font', el, `값 ${valueSize}px`);
      if ('placeholder' in el && el.placeholder !== '') {
        const placeholderSize = Number.parseFloat(getComputedStyle(el, '::placeholder').fontSize);
        if (placeholderSize < options.minFont)
          push('small-font', el, `placeholder ${placeholderSize}px`);
      }
    }

    // 흐린 이미지: 원본이 "그려진 너비 × 기기 배율"보다 작습니다. srcset의 w 서술자를 쓰는 이미지는
    // naturalWidth가 밀도로 보정된 값이라, 고른 파일(currentSrc)을 따로 읽어 실제 화소 너비를 잽니다.
    if (el instanceof HTMLImageElement && el.currentSrc !== '') {
      images.push([el, rect.width]);
    }

    if (textNodes.length === 0) continue;

    const fontSize = Number.parseFloat(style.fontSize);
    if (fontSize < options.minFont && !(el instanceof HTMLInputElement)) {
      push('small-font', el, `${fontSize}px`);
    }

    // 상자보다 큰 내용. 인라인 요소(clientWidth 0)와 말줄임 지정(text-overflow: ellipsis, 여러 줄 말줄임
    // line-clamp)은 뺍니다. 스크롤 영역(auto·scroll)도 뺍니다.
    // 가로는 1px까지, 세로는 overflow가 hidden·clip이면 1px, visible이면 글자 크기의 4분의 1까지 봐줍니다.
    // 글꼴의 글자 상자(ascent+descent)가 줄 높이보다 커서 scrollHeight가 몇 px 크게 나오는 것을 잘림으로 치지 않기 위해서입니다.
    const slackY = hides(style.overflowY) ? 1 : Math.max(1, fontSize / 4);
    if (
      style.textOverflow !== 'ellipsis' &&
      !lineClamped(style) &&
      el.clientWidth > 0 &&
      el.clientHeight > 0 &&
      ((!scrolls(style.overflowX) && el.scrollWidth > el.clientWidth + 1) ||
        (!scrolls(style.overflowY) && el.scrollHeight > el.clientHeight + slackY))
    ) {
      push(
        'clipped',
        el,
        `내용 ${el.scrollWidth}×${el.scrollHeight}px > 상자 ${el.clientWidth}×${el.clientHeight}px`,
      );
    }

    // 글자가 창 밖이나 overflow: hidden 조상 밖으로 나갔는지 봅니다.
    const range = document.createRange();
    let where = '';
    for (const node of textNodes) {
      range.selectNodeContents(node);
      for (const textRect of range.getClientRects()) {
        if (textRect.width === 0 || textRect.height === 0) continue;
        where = outside(textRect, el) || where;
      }
    }
    if (where !== '') push('clipped', el, `글자가 ${where}으로 나갔습니다`);
  }

  for (const [img, drawn] of images) {
    const file = new Image();
    file.src = img.currentSrc;
    await file.decode().catch(() => undefined);
    if (file.naturalWidth > 0 && file.naturalWidth + 0.5 < drawn * dpr) {
      push(
        'blurry-image',
        img,
        `원본 ${file.naturalWidth}px < 그려진 ${Math.round(drawn)}px × 배율 ${dpr}`,
      );
    }
  }
  return findings;
}

/** 글자 배율을 흉내 냅니다. 모든 요소의 글자 크기와 줄 높이(px)를 scale배로 바꿉니다(아래 설명). */
function scaleText(scale: number): void {
  const entries: [HTMLElement, number, number | undefined][] = [];
  for (const el of document.body.querySelectorAll<HTMLElement>('*')) {
    const style = getComputedStyle(el);
    const lineHeight = Number.parseFloat(style.lineHeight);
    entries.push([
      el,
      Number.parseFloat(style.fontSize),
      Number.isNaN(lineHeight) ? undefined : lineHeight,
    ]);
  }
  for (const [el, fontSize, lineHeight] of entries) {
    el.style.setProperty('font-size', `${fontSize * scale}px`, 'important');
    if (lineHeight !== undefined)
      el.style.setProperty('line-height', `${lineHeight * scale}px`, 'important');
  }
}

export async function scanPage(page: Page, options: BreakageOptions): Promise<Finding[]> {
  return page.evaluate(collect, options);
}

/**
 * 글자 크기 200%를 흉내 냅니다. 앱의 글자 배율은 모바일 설정을 읽는 5단계에서 정합니다.
 * 그때까지는 화면을 그린 뒤 모든 요소의 글자 크기와 줄 높이를 곱해, 고정 높이나 말줄임 없이 문구가
 * 상자를 넘치는지 봅니다. 새로 생기는 요소(대화상자 등)는 이 함수를 다시 부른 뒤에 검사합니다.
 */
export async function applyTextScale(page: Page, scale: number): Promise<void> {
  await page.evaluate(scaleText, scale);
}

export function defaultOptions(width: number): BreakageOptions {
  return {
    checkTargets: tierOfWidth(width) !== 'wide',
    minFont: 12,
    minTarget: 44,
    exemptions: [],
  };
}

export interface ProblemInput {
  width: number;
  /** 크기 `1280x900`에 `-2x`나 `-text2x`를 붙인 변형 이름입니다. */
  variantKey: string;
  exemptions?: Exemption[];
  /** 글자 배율을 건 뒤에는 12px 미만 검사가 뜻이 없어 0으로 둡니다. */
  minFont?: number;
}

/**
 * 화면을 검사해 실패로 볼 것을 돌려줍니다: 예외에 걸리지 않은 발견과, 이 변형에 적용되는데 쓰이지 않은 예외.
 */
export async function findProblems(page: Page, input: ProblemInput): Promise<Finding[]> {
  const active = (input.exemptions ?? []).filter((e) => e.when.includes(input.variantKey));
  const options = {
    ...defaultOptions(input.width),
    ...(input.minFont === undefined ? {} : { minFont: input.minFont }),
    exemptions: active.map(({ kind, selector }) => ({ kind, selector })),
  };
  const found = await scanPage(page, options);
  const used = new Set(found.flatMap((f) => (f.exemptedBy === undefined ? [] : [f.exemptedBy])));
  const unused = active.flatMap((e, index): Finding[] =>
    used.has(index)
      ? []
      : [
          {
            kind: 'unused-exemption',
            where: e.selector,
            detail: `${input.variantKey}에서 쓰이지 않은 예외입니다(${e.reason}). 지우거나 when을 좁힙니다`,
          },
        ],
  );
  return [...found.filter((f) => f.exemptedBy === undefined), ...unused];
}
