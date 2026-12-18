<!--
  편집 화면의 비밀 칸입니다(비밀번호, 메모, 환경변수 값). TextField의 비밀값 칸과 같은 모양이고 값은
  Svelte 상태에 묶지 않습니다(마스터 비밀번호와 같은 원칙).

  - 기존 값이 있는 칸(existing)은 "바꾸지 않음"이 기본입니다. 칸은 비어 있고 자리 표시로 고정 점(MASK, 실제 길이와
    상관없음)을 보입니다. 기존 값은 미리 받지 않습니다.
  - eye("보기")를 누르면, 바꾸지 않은 칸이면 onload로 그 칸 하나만 Rust에서 받아(vault_reveal) 칸에 넣고 드러냅니다.
    이미 친 값이 있으면 그 값을 드러냅니다. 한 번에 한 칸만 드러나고 30초, 창 포커스 잃음, 다른 칸에서 다시 가립니다
    (reveal 컨트롤러는 편집 화면이 만듭니다).
  - 다시 가릴 때 불러온 값을 고치지 않았으면 칸을 비워 "바꾸지 않음"으로 돌립니다(받은 값을 버림). 고쳤으면 가린 채
    둡니다(편집 내용).
  - read(): 저장할 때 편집 화면이 부릅니다. 바꾸지 않았으면 null, 아니면 칸의 값입니다. 기존 값이 있는 칸에 쳤다가 모두
    지우면 다시 바꾸지 않음(null)이고, 빈 문자열(칸 지우기)은 "보기"로 불러온 값을 비웠을 때만 보냅니다.
    clear(): 칸을 비웁니다(취소, 화면을 떠남).
  - multiline이면 textarea입니다(메모, 본문). textarea는 가릴 수 없으므로 드러냄과 상관없이 친 글자가 보이고, 바꾸지 않은
    칸만 자리 표시로 점을 보입니다. eye는 기존 값을 불러오는 데만 씁니다.
  - 맞춤법 검사·자동 완성·자동 대문자·자동 고침을 끕니다.
-->
<script lang="ts">
  import { Icon, MASK, RevealController } from '@passvault/ui';
  import { onDestroy } from 'svelte';

  interface Props {
    id: string;
    /** 이름표입니다. 환경변수 줄처럼 이름표가 없으면 ariaLabel을 줍니다. */
    label?: string;
    ariaLabel?: string;
    /** eye 버튼의 aria-label입니다. "비밀번호 보기" */
    revealLabel: string;
    /** 가리기 버튼의 aria-label입니다. "비밀번호 가리기" */
    hideLabel: string;
    /** 기존 값이 있는 칸입니다(바꾸지 않음이 기본). */
    existing: boolean;
    mono?: boolean;
    multiline?: boolean;
    /** 메모 항목의 본문처럼 남는 높이를 채우는 큰 칸입니다. */
    tall?: boolean;
    /** desk는 데스크톱 편집 영역(44px, 14px), touch는 중간·좁음 구간(52px, 16px)입니다. */
    size?: 'desk' | 'touch';
    reveal: RevealController;
    /** 기존 값을 받아 옵니다. 받지 못하면 undefined입니다. */
    onload?: (() => Promise<string | undefined>) | undefined;
  }

  let {
    id,
    label,
    ariaLabel,
    revealLabel,
    hideLabel,
    existing,
    mono = false,
    multiline = false,
    tall = false,
    size = 'desk',
    reveal,
    onload,
  }: Props = $props();

  let field = $state<HTMLInputElement | HTMLTextAreaElement>();
  /** 바꾸지 않음, 불러옴(고치지 않음), 고침입니다. 값은 담지 않습니다. */
  let mode = $state<'unchanged' | 'loaded' | 'edited'>('unchanged');
  /** 칸의 글자가 "보기"로 불러온 기존 값에서 시작했습니다. 이때만 칸을 비워 지울 수 있습니다. */
  let fromLoaded = false;
  let loading = false;

  const shown = $derived(reveal.current === id);
  const placeholder = $derived(existing && mode === 'unchanged' ? MASK : '');

  /** 바꾸지 않았으면 null, 아니면 칸의 값입니다. */
  export function read(): string | null {
    if (field === undefined) return null;
    if (mode === 'edited') return field.value;
    // 기존 값이 없는 칸은 친 값이 있을 때만 보냅니다(빈 칸은 쓰지 않음).
    if (!existing && field.value !== '') return field.value;
    return null;
  }

  /** 칸을 비우고 바꾸지 않음으로 돌립니다. */
  export function clear(): void {
    if (field !== undefined) field.value = '';
    mode = 'unchanged';
    fromLoaded = false;
    if (shown) reveal.hide();
  }

  /** 다시 가릴 때(편집 화면의 컨트롤러가 부름): 불러온 값을 고치지 않았으면 버립니다. */
  export function onhide(): void {
    if (mode === 'loaded' && field !== undefined) {
      field.value = '';
      mode = 'unchanged';
      fromLoaded = false;
    }
  }

  async function toggle() {
    if (shown) {
      reveal.hide();
      return;
    }
    if (existing && mode === 'unchanged' && onload !== undefined) {
      if (loading) return;
      loading = true;
      reveal.reveal(id);
      const value = await onload();
      loading = false;
      // 그사이 가렸거나 다른 칸을 드러냈으면 받은 값을 버립니다.
      if (value === undefined || !reveal.isRevealed(id) || field === undefined) {
        if (reveal.isRevealed(id)) reveal.hide();
        return;
      }
      field.value = value;
      mode = 'loaded';
      fromLoaded = true;
      return;
    }
    reveal.reveal(id);
  }

  /**
   * 기존 값이 있는 칸에 쳤다가 모두 지우면 다시 "바꾸지 않음"(점 자리 표시, null)입니다. 본 적 없는 값이 지워지지
   * 않게, 지우기는 "보기"로 불러온 값을 비웠을 때만입니다.
   */
  function input() {
    mode = existing && !fromLoaded && field?.value === '' ? 'unchanged' : 'edited';
  }

  onDestroy(() => {
    if (field !== undefined) field.value = '';
  });
</script>

<div class={['field', size, { tall }]}>
  {#if label !== undefined}<label for={id}>{label}</label>{/if}
  {#if multiline}
    <div class="area">
      <textarea
        bind:this={field}
        {id}
        class={['box', { mono, tall }]}
        aria-label={label === undefined ? ariaLabel : undefined}
        rows="3"
        spellcheck="false"
        autocomplete="off"
        autocapitalize="off"
        {placeholder}
        oninput={input}></textarea>
      {#if existing && mode === 'unchanged'}
        <button type="button" class="eye corner" aria-label={revealLabel} onclick={toggle}>
          <Icon name="eye" size={18} />
        </button>
      {/if}
    </div>
  {:else}
    <div class={['field-box', 'desk', 'trail', { mono }]}>
      <input
        bind:this={field}
        {id}
        type={shown ? 'text' : 'password'}
        aria-label={label === undefined ? ariaLabel : undefined}
        spellcheck="false"
        autocomplete="off"
        autocapitalize="off"
        {placeholder}
        oninput={input}
      />
      <button
        type="button"
        class="eye"
        aria-label={shown ? hideLabel : revealLabel}
        aria-pressed={shown}
        aria-controls={id}
        onclick={toggle}
      >
        <Icon name={shown ? 'eye-off' : 'eye'} size={18} />
      </button>
    </div>
  {/if}
</div>

<style>
  .field {
    display: flex;
    flex-direction: column;
    gap: 6px;
    min-width: 0;
  }

  label {
    font-size: 13px;
    font-weight: 500;
    color: var(--text-2);
  }

  .field-box {
    gap: var(--space-1);
    min-height: var(--touch-min);
    padding: 0 0 0 14px;
    border-radius: var(--radius-md);
  }

  .touch .field-box {
    min-height: 52px;
    border-radius: var(--radius-lg);
  }

  .touch input,
  .touch .box {
    font-size: 16px;
  }

  .field-box.mono {
    padding-left: var(--space-3);
  }

  input {
    font-size: 14px;
  }

  input::placeholder,
  textarea::placeholder {
    color: inherit;
    opacity: 0.68;
  }

  .mono input,
  textarea.mono {
    font-family: var(--font-mono);
    font-size: 13px;
  }

  /* 모바일·중간 구간의 입력은 모노스페이스 칸도 16px보다 작게 쓰지 않습니다. */
  .touch .mono input,
  .touch textarea.mono {
    font-size: 16px;
  }

  .eye {
    display: flex;
    flex: 0 0 var(--touch-min);
    align-self: stretch;
    align-items: center;
    justify-content: center;
    width: var(--touch-min);
    padding: 0;
    border: 0;
    border-radius: var(--radius-md);
    background: transparent;
    color: var(--text-2);
    cursor: pointer;
  }

  .eye:hover {
    background: var(--raised);
  }

  .area {
    position: relative;
  }

  .field.tall,
  .tall .area {
    flex: 1;
    display: flex;
    flex-direction: column;
  }

  .box.tall {
    flex: 1;
    height: auto;
    min-height: 320px;
    padding: var(--space-3) 14px;
    line-height: 22px;
  }

  .box {
    display: block;
    width: 100%;
    height: 96px;
    padding: 10px 14px;
    border: 1px solid var(--field-line);
    border-radius: var(--radius-md);
    background: var(--field);
    font: inherit;
    font-size: 14px;
    line-height: 1.5;
    color: var(--text);
    resize: none;
  }

  .box.mono {
    line-height: 20px;
  }

  .box:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: 2px;
  }

  .corner {
    position: absolute;
    top: 0;
    right: 0;
    height: var(--touch-min);
  }
</style>
