<!--
  데스크톱 사이드바의 메뉴 한 줄입니다. 이름과 개수로 이루어지고 글자만 씁니다.
  현재 항목은 raised 바탕, sel-line 테두리, 굵은 이름 세 가지로 표시하고 aria-current="page"를 줍니다.
  "충돌 해결 필요"는 tone="warn"입니다. 개수는 caption 크기에 tabular-nums이고 줄을 바꾸지 않습니다.
  글자가 커지면 이름이 줄을 바꾸고 개수는 첫 줄 오른쪽 끝에 남습니다.
  중간 구간 서랍 안에서는 줄 높이가 touch-min입니다(구간 컨텍스트).
-->
<script lang="ts">
  import { getTier } from '../tier';

  interface Props {
    name: string;
    count?: number;
    current?: boolean;
    tone?: 'warn';
    onclick?: () => void;
  }

  let { name, count, current = false, tone, onclick }: Props = $props();

  const tier = getTier();
</script>

<button
  type="button"
  class={[tone, { current, drawer: tier() === 'medium' }]}
  aria-current={current ? 'page' : undefined}
  {onclick}
>
  <span class="name">{name}</span>
  {#if count !== undefined}<span class="count">{count}</span>{/if}
</button>

<style>
  button {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    width: 100%;
    min-height: var(--control-desk);
    padding: 6px 8px;
    border: 1px solid transparent;
    border-radius: var(--radius-sm);
    background: transparent;
    font: inherit;
    font-size: 14px;
    line-height: 20px;
    color: var(--text-2);
    text-align: left;
    cursor: pointer;
  }

  /* 중간 구간의 서랍: 손가락도 받으므로 touch-min이고 모서리를 키웁니다. */
  .drawer {
    align-items: center;
    min-height: var(--touch-min);
    padding: 0 10px;
    border-radius: var(--radius-lg);
  }

  button:hover {
    background: var(--raised);
  }

  .name {
    flex: 1;
    min-width: 0;
  }

  .count {
    flex: 0 0 auto;
    font-size: 12px;
    font-variant-numeric: tabular-nums;
    padding-block: 2px;
    line-height: 16px;
    color: var(--muted);
  }

  .current,
  .current:hover {
    border-color: var(--sel-line);
    background: var(--raised);
    color: var(--text);
  }

  .current .name {
    font-weight: 600;
  }

  .warn,
  .warn .count {
    color: var(--warn);
  }
</style>
