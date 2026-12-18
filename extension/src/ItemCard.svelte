<!--
  고른 항목입니다. 선택 표시(raised, sel-line)와 두 버튼입니다.
  - 맞는 항목: "아이디 복사"와 "비밀번호 복사"(주요 버튼).
  - 맞지 않는 항목: 두 버튼 위에 경고(warning 아이콘, text 글자, 색을 더하지 않음)와 "앱에서 확인 후 복사"(채우지 않음).
    누른 뒤에는 그 버튼을 비활성으로 둡니다.
  비밀값을 보이지 않습니다. "보기", 편집, 항목 추가가 없습니다.
-->
<script lang="ts">
  import { Icon, type Messages } from '@passvault/ui';
  import ItemName from './ItemName.svelte';
  import type { Item } from './protocol.gen';
  import { warningFor } from './lib/address';
  import type { Popup } from './lib/popup.svelte';

  interface Props {
    popup: Popup;
    item: Item;
    t: Messages['ext'];
  }

  let { popup, item, t }: Props = $props();

  const warning = $derived(warningFor(item, popup.site));
  const lines = $derived.by(() => {
    if (warning === null) return [];
    switch (warning.kind) {
      case 'site':
        return t.warn.site(warning.saved, warning.site);
      case 'no_address':
        return t.warn.noAddress();
      case 'unreadable':
        return t.warn.unreadable(warning.saved);
    }
  });
  const waiting = $derived(popup.confirming === item.id);
  const groupLabel = $derived(
    item.username === null ? item.title : `${item.title}, ${item.username}`,
  );
</script>

<div class="card" role="group" aria-label={groupLabel}>
  <div class="head"><ItemName {item} open /></div>
  {#if lines.length > 0}
    <p class="warn" role="note">
      <span class="icon"><Icon name="warning" size={16} /></span>
      <!-- prettier-ignore -->
      <span class="lines">{#each lines as line, i (i)}{#if i > 0}<br />{/if}{#each line as part, j (j)}{#if typeof part === 'string'}{part}{:else}<b>{part.strong}</b>{/if}{/each}{/each}</span>
    </p>
  {/if}
  <div class={['actions', { wrap: warning !== null }]}>
    <button
      type="button"
      class="secondary"
      aria-label={t.copyUsernameLabel(item.title)}
      aria-disabled={popup.blocked ? 'true' : undefined}
      onclick={() => void popup.copy(item, 'username')}
    >
      {t.copyUsername}
    </button>
    {#if warning === null}
      <button
        type="button"
        class="primary"
        aria-label={t.copyPasswordLabel(item.title)}
        aria-disabled={popup.blocked ? 'true' : undefined}
        onclick={() => void popup.copy(item, 'password')}
      >
        {t.copyPassword}
      </button>
    {:else}
      <button
        type="button"
        class={waiting ? 'waiting' : 'secondary'}
        aria-label={t.confirmCopyLabel(item.title)}
        aria-disabled={waiting || popup.blocked ? 'true' : undefined}
        onclick={() => void popup.copy(item, 'password')}
      >
        {t.confirmCopy}
      </button>
    {/if}
  </div>
</div>

<style>
  .card {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: var(--space-3);
    border: 1px solid var(--sel-line);
    border-radius: var(--radius-md);
    background: var(--raised);
  }

  .head {
    display: flex;
    align-items: center;
    gap: 10px;
  }

  .warn {
    display: flex;
    gap: var(--space-2);
    margin: 0;
    font-size: 13px;
    line-height: 19px;
    color: var(--text);
  }

  .icon {
    display: flex;
    flex: 0 0 auto;
    padding-top: 1px;
  }

  /* 긴 주소(https://… 포함)는 팝업 너비에서 어디서든 줄을 바꿉니다. 자르지 않습니다. */
  .warn b {
    font-weight: 600;
    overflow-wrap: anywhere;
  }

  .lines {
    min-width: 0;
  }

  .actions {
    display: flex;
    gap: var(--space-2);
  }

  /* 높이는 최소값만 둡니다. 글자가 커지면 버튼 안에서 줄을 바꾸고 세로로 커집니다. */
  .actions > button {
    flex: 1;
    min-height: var(--control-desk);
    padding: 0 10px;
    border-radius: var(--radius-sm);
    font: inherit;
    font-size: 13px;
    font-weight: 500;
    cursor: pointer;
  }

  /* 맞지 않는 항목의 두 버튼은 글자 길이대로 나누고, 좁으면 줄을 바꿉니다. */
  .actions.wrap {
    flex-wrap: wrap;
  }

  .actions.wrap > button {
    flex: 1 1 auto;
  }

  .secondary {
    border: 1px solid var(--line-3);
    background: var(--raised);
    color: var(--text);
  }

  .actions > .primary {
    border: 0;
    background: var(--primary);
    color: var(--on-primary);
    font-weight: 600;
  }

  .waiting {
    border: 1px solid var(--line);
    background: transparent;
    color: var(--muted);
    cursor: default;
  }
</style>
