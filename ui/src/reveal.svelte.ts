// 드러낸 값 관리입니다.
// - 한 번에 한 칸만 드러납니다. 다른 칸을 드러내면 앞의 칸은 다시 가려집니다.
// - 30초가 지나거나 창이 포커스를 잃으면 다시 가립니다. 남은 시간은 표시하지 않습니다.
// - 다른 항목으로 옮길 때 가리는 호출(hide)은 화면이 합니다.
// 어느 칸이 드러나 있는지만 압니다. 값 자체는 들고 있지 않습니다. 값은 소비자가 보기 요청 때만 받아
// 칸이 가려지면(onHide) 버립니다.
import { getContext, hasContext, setContext } from 'svelte';

/** 드러낸 값이 다시 가려지기까지의 시간입니다. */
export const REVEAL_MS = 30_000;

export interface RevealTarget {
  addEventListener(type: 'blur', listener: () => void): void;
  removeEventListener(type: 'blur', listener: () => void): void;
}

export class RevealController {
  /** 지금 드러난 칸의 키입니다. 없으면 null입니다. */
  current = $state<string | null>(null);

  #timer: ReturnType<typeof setTimeout> | undefined;
  readonly #onHide: ((key: string) => void) | undefined;
  readonly #target: RevealTarget;
  readonly #hideOnBlur = () => this.hide();

  /**
   * @param onHide 칸이 다시 가려질 때(30초, 창 포커스 잃음, 다른 칸, hide) 그 칸의 키와 함께 불립니다.
   *   소비자는 여기서 받아 둔 값을 버립니다.
   * @param target blur를 들을 창입니다. 테스트는 가짜를 넘깁니다.
   */
  constructor(onHide?: (key: string) => void, target: RevealTarget = window) {
    this.#onHide = onHide;
    this.#target = target;
    target.addEventListener('blur', this.#hideOnBlur);
  }

  isRevealed(key: string): boolean {
    return this.current === key;
  }

  /** key를 드러내고 앞의 칸은 가립니다. 30초 타이머를 새로 잽니다. */
  reveal(key: string): void {
    if (this.current !== null && this.current !== key) this.hide();
    this.current = key;
    clearTimeout(this.#timer);
    this.#timer = setTimeout(() => this.hide(), REVEAL_MS);
  }

  /** 드러난 칸이 있으면 가립니다. 다른 항목으로 옮길 때 화면이 부릅니다. */
  hide(): void {
    clearTimeout(this.#timer);
    const key = this.current;
    this.current = null;
    if (key !== null) this.#onHide?.(key);
  }

  toggle(key: string): void {
    if (this.isRevealed(key)) this.hide();
    else this.reveal(key);
  }

  /** 창 blur 듣기와 타이머를 거둡니다. 컨트롤러를 만든 쪽이 사라질 때 부릅니다. */
  destroy(): void {
    this.hide();
    this.#target.removeEventListener('blur', this.#hideOnBlur);
  }
}

const REVEAL_KEY = Symbol('passvault.reveal');

/** 가린 값 자리에 보이는 점입니다. 실제 값의 길이를 드러내지 않도록 항상 같은 개수입니다. */
export const MASK = '••••••••••••••••••••';

/**
 * SecretRow와 DetailField가 함께 쓰는 드러냄 로직입니다. 컴포넌트 초기화 중에 부릅니다.
 * - shown: 이 칸이 드러나 있고, 녹화 중이 아니고, 값이 와 있을 때만 true입니다.
 * - 녹화·공유가 시작되면 드러난 칸을 곧바로 다시 가립니다.
 * - toggle: 드러내면 onshow를 불러 소비자가 값을 받아 오게 합니다.
 */
export function useRevealCell(
  cell: () => {
    id: string;
    recording: boolean;
    value: string | undefined;
    onshow: (() => void) | undefined;
  },
) {
  const reveal = useReveal();
  const shown = $derived.by(() => {
    const { id, recording, value } = cell();
    return reveal.isRevealed(id) && !recording && value !== undefined;
  });

  $effect(() => {
    const { id, recording } = cell();
    if (recording && reveal.isRevealed(id)) reveal.hide();
  });

  return {
    get shown() {
      return shown;
    },
    toggle() {
      const { id, onshow } = cell();
      reveal.toggle(id);
      if (reveal.isRevealed(id)) onshow?.();
    },
  };
}

/** 목록이나 상세를 그리는 화면이 컨트롤러를 만들어 한 번 부릅니다. */
export function setReveal(controller: RevealController): void {
  setContext(REVEAL_KEY, controller);
}

/** 컨트롤러가 없으면 undefined입니다. 비밀값이 없는 DetailField가 씁니다. */
export function useRevealIfAny(): RevealController | undefined {
  return hasContext(REVEAL_KEY) ? getContext<RevealController>(REVEAL_KEY) : undefined;
}

/** SecretRow와 DetailField의 비밀값 줄이 씁니다. 화면이 setReveal을 하지 않으면 실패합니다(칸마다 따로 드러나지 않게). */
export function useReveal(): RevealController {
  const controller = useRevealIfAny();
  if (controller === undefined) throw new Error('화면에서 setReveal을 먼저 부르십시오');
  return controller;
}
