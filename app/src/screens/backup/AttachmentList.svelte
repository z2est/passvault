<!--
  첨부 목록입니다: 줄마다 file 아이콘, 파일
  이름, 그 파일이 든 항목의 제목(muted)입니다. 줄 사이는 rule 선입니다. 첨부가 많으면 목록 안에서 스크롤합니다.
-->
<script lang="ts">
  import { Icon } from '@passvault/ui';
  import type { BackupAttachment } from '../../lib/ipc';

  let { items, label }: { items: BackupAttachment[]; label: string } = $props();
</script>

<ul class="list" aria-label={label}>
  {#each items as item, index (index)}
    <li class="row">
      <span class="icon"><Icon name="file" size={20} /></span>
      <span class="text">
        <span class="name">{item.fileName}</span>
        <span class="title">{item.title}</span>
      </span>
    </li>
  {/each}
</ul>

<style>
  .list {
    display: flex;
    flex-direction: column;
    max-height: 260px;
    margin: 0;
    padding: 0;
    overflow-y: auto;
    border: 1px solid var(--line);
    border-radius: var(--radius-md);
    background: var(--bg);
    list-style: none;
  }

  .row {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    min-height: 52px;
    padding: 6px 14px;
  }

  .row + .row {
    border-top: 1px solid var(--rule);
  }

  .icon {
    flex: 0 0 20px;
    display: flex;
    justify-content: center;
    color: var(--muted);
  }

  .text {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 1px;
  }

  .name,
  .title {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .name {
    font-weight: 500;
  }

  .title {
    font-size: 13px;
    color: var(--muted);
  }
</style>
