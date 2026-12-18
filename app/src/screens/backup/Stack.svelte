<!--
  Dialog 본문 아래에 놓는 블록(파일 상자, 표, 목록, Notice)의 묶음입니다. 블록 사이는 space-4(16px)이고, 본문
  묶음과의 사이는 Dialog의 내용 간격(space-2)에 더해 16px가 되게 합니다.
-->
<script lang="ts">
  import type { Snippet } from 'svelte';

  let { children }: { children: Snippet } = $props();
</script>

<div class="stack">{@render children()}</div>

<style>
  .stack {
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    margin-top: var(--space-2);
  }
</style>
