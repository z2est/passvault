<!--
  줄 안의 아이콘 버튼입니다(SecretRow, DetailField). 44px 정사각형이고 테두리와 바탕이 없습니다.
  Button의 icon 버튼과 달리 행 안에서 반복되므로 가볍게 그립니다. aria-label은 반드시 받습니다.
  비활성은 Button처럼 aria-disabled이고 초점은 받습니다.
-->
<script lang="ts">
  import Icon from '../../icons/Icon.svelte';
  import type { IconName } from '../../icons/icons';

  interface Props {
    icon: IconName;
    label: string;
    disabled?: boolean;
    onclick?: () => void;
  }

  let { icon, label, disabled = false, onclick }: Props = $props();

  function handleClick(event: MouseEvent) {
    if (disabled) {
      event.preventDefault();
      return;
    }
    onclick?.();
  }
</script>

<button
  type="button"
  class={{ disabled }}
  aria-label={label}
  aria-disabled={disabled ? 'true' : undefined}
  onclick={handleClick}
>
  <Icon name={icon} size={18} />
</button>

<style>
  button {
    display: flex;
    flex: 0 0 var(--touch-min);
    align-items: center;
    justify-content: center;
    width: var(--touch-min);
    height: var(--touch-min);
    padding: 0;
    border: 0;
    border-radius: var(--radius-lg);
    background: transparent;
    color: var(--text);
    cursor: pointer;
  }

  button:hover {
    background: var(--raised);
  }

  .disabled,
  .disabled:hover {
    background: transparent;
    color: var(--muted);
    cursor: not-allowed;
  }
</style>
