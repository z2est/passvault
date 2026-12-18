<!--
  하던 일을 멈추고 답을 받아야 할 때만 띄우는 대화상자입니다.
  소비자가 열 때 렌더하고 닫을 때 치웁니다({#if open}). 대화상자 위에 또 대화상자를 띄우지 않습니다.

  버튼(오른쪽 아래, 둘까지): 왼쪽 secondary, 오른쪽 primary. 실행 버튼의 문구는 "확인"이 아니라 동작 이름입니다.
  알리기만 하는 대화상자(desktop-update-help)는 secondary 없이 primary("닫기") 하나입니다.
  kind가 처음 초점과 실행 버튼 색을 정합니다.
  - confirm: 평범한 확인입니다. 처음 초점은 실행(primary), 실행은 primary로 채웁니다.
  - delete: 삭제 확인입니다. 실행만 danger로 채우고, 처음 초점은 취소(secondary)에 둡니다.
  - risk: 평문이 볼트 밖으로 나가는 것처럼 위험을 알리고 묻습니다. 더 안전한 쪽을 오른쪽(primary)에 두고
    처음 초점도 그쪽에 둡니다. Enter로 위험한 쪽이 실행되지 않게 하려는 것입니다. 위험한 동작이 왼쪽
    secondary입니다. Esc는 onclose로 닫히므로 소비자는 안전한 쪽을 onclose에 연결합니다.
  - input: 입력을 받습니다. children의 첫 입력(TextField, RadioRow)에 처음 초점이 갑니다. 실행은 primary입니다.

  - busy: 파일을 쓰는 일이 끝나기를 기다리는 대화상자입니다. 버튼이
    없고 Esc를 받지 않으며 aria-busy를 붙입니다. 초점은 대화상자 자체에 두고 children의 진행 문장을 role="status"로 알립니다.

  열리면 초점이 안으로 들어가고 Tab이 밖으로 나가지 않으며, Esc로 닫히고 닫히면 초점이 연 요소로 돌아갑니다.
  aria-labelledby를 빠뜨리면 타입 오류가 납니다. 그 id가 제목에 붙습니다.
  너비: 좁음은 좌우 space-6을 남긴 전체 너비, 중간·넓음은 dialog-width(520px) 고정입니다.
  낮은 창은 높이를 창 높이에서 위아래 space-4를 뺀 만큼으로 막고 본문만 스크롤합니다.
  그림자 대신 line-3 테두리입니다. 뒤 화면을 inert로 만드는 것은 화면이 합니다.
-->
<script lang="ts">
  import { onMount, type Snippet } from 'svelte';
  import { getTier } from '../tier';
  import Button from './Button.svelte';

  interface Action {
    label: string;
    onclick: () => void;
    /** 처리 중에는 그 버튼만 비활성으로 둡니다. */
    disabled?: boolean;
  }

  interface Props {
    'aria-labelledby': string;
    title: string;
    body?: string;
    /** 비밀번호 칸처럼 본문 아래에 놓을 것입니다. */
    children?: Snippet;
    kind: 'confirm' | 'delete' | 'risk' | 'input';
    /** 알리기만 하는 대화상자는 두지 않습니다(primary 하나). */
    secondary?: Action | undefined;
    /** busy가 아니면 있어야 합니다. */
    primary?: Action | undefined;
    /** 끝날 때까지 기다리는 대화상자입니다. 버튼과 Esc가 없습니다. */
    busy?: boolean;
    /** Esc를 눌렀을 때입니다. busy에서는 부르지 않습니다. */
    onclose?: (() => void) | undefined;
  }

  let {
    'aria-labelledby': labelledby,
    title,
    body,
    children,
    kind,
    secondary,
    primary,
    busy = false,
    onclose,
  }: Props = $props();

  const tier = getTier();
  const bodyId = $props.id();
  let dialog: HTMLDivElement;
  let secondarySlot: HTMLElement | undefined = $state();
  let primarySlot: HTMLElement | undefined = $state();

  const FOCUSABLE = 'button, input, select, textarea, a[href], [tabindex]:not([tabindex="-1"])';

  function focusables(): HTMLElement[] {
    return [...dialog.querySelectorAll<HTMLElement>(FOCUSABLE)].filter(
      (element) => !element.hasAttribute('disabled'),
    );
  }

  onMount(() => {
    // 닫을 때 초점을 돌려줄 곳입니다. 열기 전에 초점이 있던 요소(연 버튼)입니다.
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;

    if (busy) {
      dialog.focus();
      return () => {
        if (opener?.isConnected) opener.focus();
      };
    }

    const first =
      kind === 'input'
        ? (dialog.querySelector<HTMLElement>('input, textarea, select') ??
          primarySlot?.querySelector('button'))
        : (kind === 'delete' ? secondarySlot : primarySlot)?.querySelector('button');
    first?.focus();

    return () => {
      if (opener?.isConnected) opener.focus();
    };
  });

  function onkeydown(event: KeyboardEvent) {
    if (event.key === 'Escape') {
      event.stopPropagation();
      if (!busy) onclose?.();
      return;
    }
    if (event.key !== 'Tab') return;
    // 버튼이 없는 대화상자는 초점을 옮길 곳이 없으니 Tab이 밖으로 나가지 않게만 합니다.
    if (busy) {
      event.preventDefault();
      return;
    }
    // 초점을 대화상자 안에 가둡니다.
    const items = focusables();
    const first = items[0];
    const last = items[items.length - 1];
    if (first === undefined || last === undefined) return;
    const active = document.activeElement;
    if (event.shiftKey && (active === first || !dialog.contains(active))) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && (active === last || !dialog.contains(active))) {
      event.preventDefault();
      first.focus();
    }
  }
</script>

<div class={['scrim', tier()]}>
  <div
    bind:this={dialog}
    class={['dialog', tier()]}
    role={kind === 'delete' || kind === 'risk' ? 'alertdialog' : 'dialog'}
    aria-modal="true"
    aria-labelledby={labelledby}
    aria-describedby={body === undefined ? undefined : bodyId}
    aria-busy={busy ? 'true' : undefined}
    tabindex="-1"
    {onkeydown}
  >
    <div class="content">
      <h2 id={labelledby}>{title}</h2>
      {#if body !== undefined}<p id={bodyId} class="sentences">{body}</p>{/if}
      {@render children?.()}
    </div>
    {#if !busy && primary !== undefined}
      <div class="actions">
        {#if secondary !== undefined}
          <span bind:this={secondarySlot} class="slot">
            <Button
              type="button"
              variant="secondary"
              disabled={secondary.disabled ?? false}
              onclick={secondary.onclick}
            >
              {secondary.label}
            </Button>
          </span>
        {/if}
        <span bind:this={primarySlot} class="slot">
          <Button
            type="button"
            variant={kind === 'delete' ? 'danger' : 'primary'}
            disabled={primary.disabled ?? false}
            onclick={primary.onclick}
          >
            {primary.label}
          </Button>
        </span>
      </div>
    {/if}
  </div>
</div>

<style>
  .scrim {
    position: fixed;
    inset: 0;
    z-index: 1;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: var(--space-4);
    background: var(--scrim);
  }

  .dialog {
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    width: min(var(--dialog-width), 100%);
    /* 낮은 창: 창 높이에서 위아래 space-4를 뺀 만큼으로 막고 본문만 스크롤합니다. */
    max-height: 100%;
    padding: var(--space-6);
    border: 1px solid var(--line-3);
    border-radius: var(--radius-xl);
    background: var(--panel);
    /* 본문은 데스크톱 본문 글자(body-desk 14px)입니다. 뒤 화면의 글자 크기를 이어받지 않습니다. */
    font-size: 14px;
    line-height: 1.5;
  }

  /* 좁음 구간은 좌우 space-6을 남긴 전체 너비입니다. */
  .dialog.narrow {
    width: 100%;
  }

  .scrim.narrow {
    padding-inline: var(--space-6);
  }

  .dialog:focus-visible {
    outline: none;
  }

  .content {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    min-height: 0;
    overflow-y: auto;
  }

  h2 {
    margin: 0;
    font-size: 20px;
    line-height: 28px;
    font-weight: 600;
    letter-spacing: -0.01em;
    /* 제목이 두 문장이면 줄을 바꿔 적습니다. */
    white-space: pre-line;
  }

  p {
    margin: 0;
    color: var(--text-2);
  }

  .actions {
    display: flex;
    flex: 0 0 auto;
    flex-wrap: wrap;
    justify-content: flex-end;
    gap: var(--space-2);
  }

  .slot {
    display: contents;
  }
</style>
