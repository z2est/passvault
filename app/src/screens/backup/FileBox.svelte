<!--
  백업 파일 하나를 보이는 상자입니다: file 아이콘, 파일
  이름, 그 아래 muted 한 줄입니다. 긴 이름은 한 줄 말줄임입니다(desktop-save-warning의 파일 상자와 같은 모양).
-->
<script lang="ts">
  import { Icon } from '@passvault/ui';

  let { name, sub }: { name: string; sub: string } = $props();
</script>

<div class="file">
  <span class="icon"><Icon name="file" size={20} /></span>
  <span class="text">
    <span class="name">{name}</span>
    <span class="sub">{sub}</span>
  </span>
</div>

<style>
  .file {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    min-height: 64px;
    padding: var(--space-2) 14px;
    border: 1px solid var(--line);
    border-radius: var(--radius-md);
    background: var(--bg);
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
    gap: 2px;
  }

  .name,
  .sub {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .name {
    font-weight: 500;
  }

  .sub {
    font-size: 13px;
    color: var(--muted);
  }
</style>
