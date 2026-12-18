<!--
  버튼입니다. 주요 버튼은 중립색(primary)이고 한 영역에 하나만 둡니다.
  민트(accent)는 버튼 바탕으로 쓰지 않습니다.

  - 글자 버튼: variant와 글자(children)를 줍니다. 글자만으로 대상이 드러나지 않으면 label에
    대상까지 적습니다("GitHub 비밀번호 보기").
  - 아이콘 버튼: 44px 정사각형입니다. 글자 없이 icon과 label(대상까지 적은 aria-label)을 반드시 줍니다.
  - 켜고 끄는 버튼은 pressed(true, false)를 줍니다. aria-pressed로 나옵니다.
  - 비활성: disabled를 주면 aria-disabled="true"로 두고 누름을 막습니다. 초점은 그대로 받아
    스크린 리더가 버튼을 찾을 수 있습니다. 왜 누를 수 없는지는 가까운 입력의 안내 문구가 말합니다.
-->
<script lang="ts">
  import type { Snippet } from 'svelte';
  import Icon from '../icons/Icon.svelte';
  import type { IconName } from '../icons/icons';
  import { getTier } from '../tier';

  interface Common {
    type: 'button' | 'submit';
    disabled?: boolean;
    /** 켜고 끄는 버튼의 지금 상태입니다. 주면 aria-pressed로 나옵니다. 주지 않으면 누름 상태가 없는 버튼입니다. */
    pressed?: boolean;
    onclick?: (event: MouseEvent) => void;
  }

  interface TextButton extends Common {
    variant: 'primary' | 'secondary' | 'quiet' | 'warn' | 'danger' | 'danger-quiet';
    /** desk 34px, row 행 안 30px, touch 44px, lg 잠금 화면 56px, desk-lg 데스크톱 큰 버튼 44px(14px 글자, 좌우 space-5) */
    size?: 'desk' | 'row' | 'touch' | 'lg' | 'desk-lg';
    /** 글자 앞의 아이콘입니다. 꾸밈으로 숨깁니다. */
    icon?: IconName;
    label?: string;
    iconSize?: never;
    children: Snippet;
  }

  interface IconButton extends Common {
    variant?: 'primary';
    icon: IconName;
    label: string;
    /** 아이콘 크기입니다. 기본은 20px 격자이고, 줄 안의 복사 버튼은 18px입니다. */
    iconSize?: 18 | 20;
    size?: never;
    children?: never;
  }

  type Props = TextButton | IconButton;

  let {
    type,
    disabled = false,
    pressed,
    onclick,
    variant,
    size,
    icon,
    label,
    iconSize: iconOverride,
    children,
  }: Props = $props();

  // 중간 구간은 손가락과 마우스를 모두 받으므로 데스크톱 크기도 touch-min 이상으로 키웁니다.
  const tier = getTier();

  // 작은 버튼의 아이콘은 16px, 44px 이상 버튼은 20px 격자 그대로입니다. 데스크톱 큰 버튼은 18px입니다.
  const iconSize = $derived(
    iconOverride ??
      (size === 'desk-lg' ? 18 : !children || size === 'touch' || size === 'lg' ? 20 : 16),
  );

  function handleClick(event: MouseEvent) {
    if (disabled) {
      // aria-disabled는 누름을 막지 않으므로 여기서 막습니다. submit도 보내지 않습니다.
      event.preventDefault();
      return;
    }
    onclick?.(event);
  }
</script>

<button
  {type}
  class={[
    children ? variant : ['icon', variant],
    children && (size ?? 'desk'),
    disabled && 'disabled',
    tier() !== 'wide' && 'tall',
  ]}
  aria-label={label}
  aria-disabled={disabled ? 'true' : undefined}
  aria-pressed={pressed}
  onclick={handleClick}
>
  {#if icon}
    <Icon name={icon} size={iconSize} />
  {/if}
  {@render children?.()}
</button>

<style>
  button {
    display: inline-flex;
    flex: 0 0 auto;
    align-items: center;
    justify-content: center;
    gap: var(--space-2);
    border: 1px solid transparent;
    background: transparent;
    font: inherit;
    font-weight: 600;
    color: inherit;
    /* 문구가 길어지면 버튼 안에서 줄을 바꾸고 세로로 커집니다. */
    text-align: center;
    cursor: pointer;
  }

  /* 크기 */
  .desk {
    min-height: var(--control-desk);
    padding: 6px 14px;
    border-radius: var(--radius-sm);
    font-size: 13px;
  }

  .row {
    min-height: 30px;
    padding: 4px 10px;
    border-radius: var(--radius-sm);
    font-size: 13px;
  }

  .touch {
    min-height: var(--touch-min);
    padding: 9px 16px;
    border-radius: var(--radius-lg);
    font-size: 15px;
  }

  /* 56px 버튼은 body-lg 16px입니다. */
  .lg {
    min-height: var(--control-lg);
    padding: 14px 16px;
    border-radius: var(--radius-xl);
    font-size: 16px;
  }

  /* 데스크톱 큰 버튼입니다. 높이는 이미 touch-min이라 중간 구간에서 더 올리지 않습니다.
     아이콘이 있으면 아이콘 쪽 안쪽 여백은 14px입니다. */
  .desk-lg {
    min-height: var(--touch-min);
    padding: 9px var(--space-5);
    border-radius: var(--radius-md);
    font-size: 14px;
  }

  .desk-lg:has(> :global(svg)) {
    padding-inline: 14px var(--space-5);
  }

  /* 큰 primary 버튼은 테두리가 없습니다. 테두리 폭을 0으로 해 너비가 안쪽 여백과 글자로만 정해집니다. */
  .desk-lg.primary {
    border-width: 0;
  }

  /* 중간 구간의 데스크톱 크기 버튼입니다. 터치 크기의 높이만 올리고 모양은 그대로 둡니다. */
  .tall.desk,
  .tall.row {
    min-height: var(--touch-min);
  }

  .icon {
    width: var(--touch-min);
    height: var(--touch-min);
    padding: 0;
    border-color: var(--line-3);
    border-radius: var(--radius-lg);
    background: var(--field);
    color: var(--text);
  }

  /* 종류 */
  .primary {
    border-color: transparent;
    background: var(--primary);
    color: var(--on-primary);
  }

  .secondary {
    border-color: var(--line-3);
    background: var(--raised);
    color: var(--text);
    font-weight: 500;
  }

  .quiet {
    border-color: var(--line-2);
    color: var(--text-2);
    font-weight: 500;
  }

  .warn {
    border-color: var(--warn-line);
    background: var(--warn-bg);
    color: var(--warn);
    font-weight: 500;
  }

  .danger {
    background: var(--danger);
    color: var(--on-danger);
  }

  .danger-quiet {
    border-color: var(--danger-line);
    color: var(--danger);
    font-weight: 500;
  }

  /* 바탕이 없는 버튼만 마우스를 올리면 raised로 바꿉니다. */
  .quiet:hover,
  .danger-quiet:hover,
  .icon:not(.primary):hover {
    background: var(--raised);
  }

  /* 비활성: raised 바탕에 muted 글자. 종류와 마우스 올림보다 뒤에 둡니다. */
  .disabled,
  .disabled:hover {
    border-color: transparent;
    background: var(--raised);
    color: var(--muted);
    cursor: not-allowed;
  }
</style>
