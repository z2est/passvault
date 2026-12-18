<!--
  두세 가지 중 하나를 고르는 설정입니다. 화면 모드와 언어가 씁니다.
  role="group"과 label(aria-label)로 묶고, 칸마다 aria-pressed로 선택을 알립니다.
  선택된 칸은 primary 바탕에 on-primary 글자이고, 누르는 즉시 onchange로 적용합니다.
  언어 이름은 각자의 언어로 적고 lang을 줍니다. 선택지가 넷 이상이면 이 컨트롤을 쓰지 않습니다.
-->
<script lang="ts" generics="T extends string">
  interface Option {
    value: T;
    label: string;
    lang?: string;
  }

  interface Props {
    label: string;
    /** 두세 개입니다. */
    options: readonly [Option, Option] | readonly [Option, Option, Option];
    value: T;
    onchange?: (value: T) => void;
  }

  let { label, options, value = $bindable(), onchange }: Props = $props();

  function pick(next: T) {
    if (next === value) return;
    value = next;
    onchange?.(next);
  }
</script>

<div role="group" aria-label={label}>
  {#each options as option (option.value)}
    <button
      type="button"
      lang={option.lang}
      aria-pressed={option.value === value}
      onclick={() => pick(option.value)}
    >
      {option.label}
    </button>
  {/each}
</div>

<style>
  div {
    display: inline-flex;
    border: 1px solid var(--line-3);
    border-radius: var(--radius-md);
    overflow: hidden;
  }

  button {
    min-width: 52px;
    min-height: var(--touch-min);
    padding: 0 var(--space-3);
    border: 0;
    background: transparent;
    font: inherit;
    font-size: 14px;
    font-weight: 500;
    color: var(--text-2);
    cursor: pointer;
  }

  button:hover {
    background: var(--raised);
  }

  button[aria-pressed='true'] {
    background: var(--primary);
    font-weight: 600;
    color: var(--on-primary);
  }

  /* 묶음이 overflow: hidden이라 초점 링을 안쪽에 그립니다. */
  button:focus-visible {
    outline-offset: -2px;
  }
</style>
