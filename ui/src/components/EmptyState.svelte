<!--
  목록에 보여 줄 것이 없을 때의 화면입니다.
  - 볼트가 처음 비어 있을 때: 오브, 제목 한 줄, 한 문장, 주요 버튼(orb를 켜고 text, action을 줍니다).
  - 검색 결과가 없을 때: orb를 끄고 제목 한 줄만 둡니다. "'api'와 일치하는 항목이 없습니다"
  - 크기: touch(모바일)는 오브 128px, 제목 20px, 버튼 하나. desk(데스크톱)는 오브 160px, 제목 22px(title-detail)이고
    버튼이 둘입니다("새 항목" primary, "메모장에서 가져오기" secondary). 둘째 버튼은 secondaryAction으로 줍니다.
    desk의 두 버튼은 Button의 데스크톱 큰 버튼 크기(desk-lg)입니다.
  제목은 상태를 그대로 적습니다. 환영 인사나 느낌표를 쓰지 않습니다. 빈 화면에서는 검색 칸과 필터 칩을 숨기는 것은 화면이 합니다.
-->
<script lang="ts">
  import Orb from './Orb.svelte';
  import Button from './Button.svelte';
  import type { IconName } from '../icons/icons';

  interface Action {
    label: string;
    icon?: IconName;
    onclick: () => void;
  }

  interface Common {
    title: string;
    text?: string;
    orb?: boolean;
    action?: Action;
  }

  interface Touch extends Common {
    size?: 'touch';
    secondaryAction?: never;
  }

  interface Desk extends Common {
    size: 'desk';
    /** 주요 버튼 옆의 다른 동작입니다. "메모장에서 가져오기" */
    secondaryAction?: Action;
  }

  type Props = Touch | Desk;

  let { title, text, orb = true, action, secondaryAction, size = 'touch' }: Props = $props();
</script>

{#snippet button(item: Action, variant: 'primary' | 'secondary')}
  <Button
    type="button"
    {variant}
    size={size === 'desk' ? 'desk-lg' : 'touch'}
    {...item.icon ? { icon: item.icon } : {}}
    onclick={item.onclick}
  >
    {item.label}
  </Button>
{/snippet}

<div class={['empty', size]}>
  {#if orb}<Orb size={size === 'desk' ? 160 : 128} />{/if}
  <div class="words">
    <h2>{title}</h2>
    {#if text !== undefined}<p class="sentences">{text}</p>{/if}
  </div>
  {#if action}
    <div class="actions">
      {@render button(action, 'primary')}
      {#if secondaryAction}{@render button(secondaryAction, 'secondary')}{/if}
    </div>
  {/if}
</div>

<style>
  .empty {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: var(--space-5);
    width: 100%;
    padding: var(--space-6);
    text-align: center;
  }

  h2 {
    margin: 0;
    font-size: 20px;
    line-height: 28px;
    font-weight: 600;
    letter-spacing: -0.01em;
  }

  p {
    margin: 6px 0 0;
    font-size: 15px;
    line-height: 21px;
    color: var(--text-2);
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    justify-content: center;
    gap: var(--space-2);
  }

  /* 데스크톱의 제목은 title-detail 22px입니다. */
  .desk h2 {
    font-size: 22px;
    line-height: 30px;
  }
</style>
