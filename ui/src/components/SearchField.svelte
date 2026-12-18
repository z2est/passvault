<!--
  볼트 전체를 찾는 입력 필드입니다. 목록 맨 위에 하나만 둡니다.
  이름표가 보이지 않으므로 label(aria-label)을 반드시 받습니다. 자리 표시 문구는 무엇으로 찾을 수
  있는지를 명사로 나열합니다. 데스크톱 크기에서만 오른쪽에 단축키 ⌘K를 보여 줍니다.
-->
<script lang="ts">
  import Icon from '../icons/Icon.svelte';
  import { getTier } from '../tier';

  interface Props {
    label: string;
    placeholder: string;
    value?: string;
    /** desk 40px(단축키 표시), touch 48px */
    size?: 'desk' | 'touch';
  }

  let { label, placeholder, value = $bindable(''), size = 'touch' }: Props = $props();

  // 중간 구간은 44px이고 ⌘K 표시를 두지 않습니다. 단축키는 그대로 동작합니다.
  const tier = getTier();
  const medium = $derived(size === 'desk' && tier() === 'medium');
</script>

<label class={['field-box', size, { medium }]}>
  <Icon name="search" size={size === 'desk' ? 16 : 20} />
  <input
    type="search"
    aria-label={label}
    {placeholder}
    autocomplete="off"
    spellcheck="false"
    aria-keyshortcuts={size === 'desk' ? 'Meta+K' : undefined}
    bind:value
  />
  {#if size === 'desk' && !medium}
    <kbd aria-hidden="true">⌘K</kbd>
  {/if}
</label>

<style>
  label {
    gap: 10px;
    min-width: 0;
    min-height: 48px;
    padding: 0 14px;
    border-radius: var(--radius-lg);
    color: var(--muted);
  }

  label.desk {
    min-height: 40px;
    padding: 0 var(--space-3);
    border-radius: var(--radius-md);
  }

  label.medium {
    min-height: var(--touch-min);
  }

  label > :global(svg) {
    flex: 0 0 auto;
  }

  /* 모바일 입력 칸은 body-lg 16px입니다. iOS는 그보다 작은 칸에서 화면을 확대합니다. */
  input {
    font-size: 16px;
  }

  .desk input {
    font-size: 14px;
  }

  input::placeholder {
    color: var(--muted);
    opacity: 1;
  }

  kbd {
    padding: 2px 6px;
    border: 1px solid var(--line-3);
    border-radius: var(--radius-xs);
    font-family: inherit;
    font-size: 12px;
    font-variant-numeric: tabular-nums;
    color: var(--muted);
  }
</style>
