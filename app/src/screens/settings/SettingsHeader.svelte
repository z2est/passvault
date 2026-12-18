<!--
  설정 화면들의 머리입니다: 돌아가기 버튼(chevron-left와 글자)과 제목.
  머리 아래에 선을 둡니다. 토큰 없는 여백 값은 이 컴포넌트 안에만 둡니다.
  메모장 가져오기는 제목 오른쪽에 버튼을 둡니다(actions).
-->
<script lang="ts">
  import { Button } from '@passvault/ui';
  import type { Snippet } from 'svelte';

  interface Props {
    back: string;
    title: string;
    onback: () => void;
    /** 처리 중처럼 떠날 수 없을 때 돌아가기를 막습니다. */
    backDisabled?: boolean;
    /** 제목 오른쪽의 버튼입니다. */
    actions?: Snippet;
  }

  let { back, title, onback, backDisabled = false, actions }: Props = $props();
</script>

<header class="head">
  <Button
    type="button"
    variant="quiet"
    size="desk"
    icon="chevron-left"
    disabled={backDisabled}
    onclick={onback}
  >
    {back}
  </Button>
  <h1 class="t-title-detail">{title}</h1>
  {@render actions?.()}
</header>

<style>
  .head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-4);
    padding: var(--space-5) 28px;
    border-bottom: 1px solid var(--line);
  }

  /* 돌아가기 버튼은 아이콘 쪽 여백이 좁습니다(0 12px 0 8px, 간격 6px). */
  .head > :global(button) {
    gap: 6px;
    padding-inline: var(--space-2) var(--space-3);
  }

  h1 {
    flex: 1 1 240px;
    margin: 0;
  }
</style>
