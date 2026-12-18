<!--
  지금 화면에서 알아야 할 사실이나 다음에 일어날 일을 한두 문장으로 알립니다.
  info 아이콘과 문장을 함께 쓰고, 두 문장이면 문장마다 줄을 바꿉니다(text에 줄바꿈 문자를 넣습니다).
  한 화면에 하나만 둡니다. 닫기 버튼이 없습니다. role="note"를 빠뜨리면 타입 오류가 납니다.
  사용자가 할 일이 하나 있으면 action으로 보조 버튼 하나를 둘 수 있습니다.
  바탕은 주변보다 한 단계 다른 중립색입니다. 기본은 panel(bg 위)이고, panel 위에서는 tone="bg"를 줍니다.
-->
<script lang="ts">
  import Icon from '../icons/Icon.svelte';
  import Button from './Button.svelte';

  interface Props {
    role: 'note';
    text: string;
    tone?: 'panel' | 'bg';
    action?: { label: string; onclick: () => void };
  }

  let { role, text, tone = 'panel', action }: Props = $props();
</script>

<div {role} class={['notice', tone]}>
  <Icon name="info" size={16} />
  <div class="main">
    <span class="sentences">{text}</span>
    {#if action}
      <div class="action">
        <Button type="button" variant="secondary" onclick={action.onclick}>{action.label}</Button>
      </div>
    {/if}
  </div>
</div>

<style>
  .notice {
    display: flex;
    gap: 10px;
    padding: var(--space-3) 14px;
    border: 1px solid var(--line);
    border-radius: var(--radius-lg);
    background: var(--panel);
    font-size: 13px;
    line-height: 19px;
    color: var(--text-2);
  }

  .notice.bg {
    background: var(--bg);
  }

  .notice > :global(svg) {
    flex: 0 0 auto;
    margin-top: 1px;
    color: var(--muted);
  }

  .main {
    display: flex;
    flex: 1;
    flex-direction: column;
    gap: var(--space-3);
    min-width: 0;
  }

  .action {
    display: flex;
  }
</style>
