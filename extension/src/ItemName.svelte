<!--
  항목의 표시(login 아이콘, 제목, 아이디)입니다. 펼친 항목(ItemCard)은 제목을 굵게(600) 다 적고, 접힌 줄(ListView)은
  500으로 한 줄에 줄여 적습니다.
-->
<script lang="ts">
  import { Icon } from '@passvault/ui';
  import type { Item } from './protocol.gen';

  interface Props {
    item: Item;
    /** 펼친 항목이면 true입니다. */
    open?: boolean;
  }

  let { item, open = false }: Props = $props();
</script>

<span class="mark"><Icon name="login" size={16} /></span>
<span class={['names', { open }]}>
  <span class="title">{item.title}</span>
  {#if item.username !== null}<span class="sub">{item.username}</span>{/if}
</span>

<style>
  .mark {
    display: flex;
    flex: 0 0 20px;
    justify-content: center;
    color: var(--muted);
  }

  .names {
    display: flex;
    flex: 1;
    flex-direction: column;
    min-width: 0;
  }

  .title {
    overflow: hidden;
    font-weight: 500;
    white-space: nowrap;
    text-overflow: ellipsis;
  }

  .sub {
    overflow: hidden;
    font-size: 13px;
    color: var(--muted);
    white-space: nowrap;
    text-overflow: ellipsis;
  }

  .open .title,
  .open .sub {
    overflow: visible;
    white-space: normal;
  }

  .open .title {
    font-weight: 600;
  }
</style>
