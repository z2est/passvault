<!--
  목록 화면입니다.
  검색 칸, "이 사이트의 항목" 또는 "검색 결과", 맨 아래 상태 줄과 "앱 열기"입니다. 로그인 항목만 옵니다(앱이 거름).
  - 고른 항목 하나만 펼쳐 두 버튼을 보입니다(ItemCard). 나머지 줄은 제목과 아이디만 있는 button입니다.
  - 위아래 화살표로 고른 줄을 옮기고, 검색 칸의 Enter는 이 사이트와 맞는 항목에서만 비밀번호를 복사합니다.
-->
<script lang="ts">
  import { Icon, type Messages } from '@passvault/ui';
  import ItemCard from './ItemCard.svelte';
  import ItemName from './ItemName.svelte';
  import { MAX_QUERY, type Popup, type StatusLine } from './lib/popup.svelte';

  interface Props {
    popup: Popup;
    t: Messages['ext'];
  }

  let { popup, t }: Props = $props();

  const searching = $derived(popup.results !== null);
  const unsupported = $derived(popup.site === null);

  function statusText(line: StatusLine): string {
    if (line.kind === 'copied') {
      const seconds = popup.secondsLeft(line.until);
      return line.field === 'password'
        ? t.status.copiedPassword(seconds)
        : t.status.copiedUsername(seconds);
    }
    if (line.kind === 'rateLimited') return t.status.rateLimited(popup.secondsLeft(line.until));
    return t.status[line.kind];
  }

  function onkeydown(event: KeyboardEvent) {
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      popup.move(event.key === 'ArrowDown' ? 1 : -1);
    }
  }

  function onSearchKey(event: KeyboardEvent) {
    if (event.key === 'Enter' && !event.isComposing) {
      event.preventDefault();
      void popup.enter();
    }
  }
</script>

<!-- svelte-ignore a11y_no_static_element_interactions (화살표 키는 목록 안 어디서든 받습니다. 초점은 칸과 버튼이 받습니다) -->
<div class="body" {onkeydown}>
  <label class="field-box search">
    <Icon name="search" size={16} />
    <input
      type="search"
      aria-label={t.searchLabel}
      placeholder={t.searchPlaceholder}
      autocomplete="off"
      spellcheck="false"
      maxlength={MAX_QUERY}
      value={popup.query}
      oninput={(event) => popup.setQuery(event.currentTarget.value)}
      onkeydown={onSearchKey}
    />
  </label>
  <section>
    {#if searching || !unsupported}
      <h2>{searching ? t.results : t.siteItems}</h2>
    {/if}
    {#if popup.items.length === 0}
      <p class="sentences">
        {searching ? t.noResults : unsupported ? t.unsupported : t.siteEmpty}
      </p>
    {:else}
      {#each popup.items as item, index (item.id)}
        {#if index === popup.selected}
          <ItemCard {popup} {item} {t} />
        {:else}
          <button
            type="button"
            class="row"
            aria-expanded="false"
            onclick={() => popup.select(index)}
          >
            <ItemName {item} />
          </button>
        {/if}
      {/each}
    {/if}
  </section>
</div>
<footer>
  <span class="status" role="status">
    {#if popup.status !== null}
      <Icon name={popup.status.kind === 'copied' ? 'copied' : 'info'} size={16} />
      {statusText(popup.status)}
    {/if}
  </span>
  <button type="button" class="open" onclick={() => void popup.openApp()}>{t.openApp}</button>
</footer>

<style>
  /* 목록이 길면 이 영역만 스크롤하고 상태 줄은 맨 아래에 남습니다. */
  .body {
    display: flex;
    flex: 1 1 auto;
    flex-direction: column;
    gap: 14px;
    min-height: 0;
    padding: var(--space-3) 14px 0;
    overflow-y: auto;
  }

  .search {
    flex: 0 0 auto;
    gap: 10px;
    height: 40px;
    padding: 0 var(--space-3);
    border-radius: var(--radius-md);
    color: var(--muted);
  }

  .search :global(svg) {
    flex: 0 0 auto;
  }

  input {
    flex: 1;
    min-width: 0;
    height: 100%;
    padding: 0;
    border: 0;
    background: transparent;
    font: inherit;
    font-size: 14px;
    color: var(--text);
    outline: none;
  }

  input::placeholder {
    color: inherit;
    opacity: 0.68;
  }

  .search:focus-within {
    outline: 2px solid var(--focus);
    outline-offset: 2px;
  }

  section {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  h2 {
    margin: 0;
    font-size: 13px;
    font-weight: 500;
    color: var(--muted);
  }

  section > p {
    margin: 0;
    font-size: 13px;
    line-height: 19px;
    color: var(--text-2);
  }

  .row {
    display: flex;
    align-items: center;
    gap: 10px;
    width: 100%;
    min-height: 48px;
    padding: var(--space-1) var(--space-3);
    border: 0;
    border-top: 1px solid var(--rule);
    border-radius: 0;
    background: transparent;
    font: inherit;
    color: inherit;
    text-align: left;
    cursor: pointer;
  }

  footer {
    display: flex;
    flex: 0 0 auto;
    align-items: center;
    gap: 10px;
    min-height: 48px;
    margin-top: auto;
    padding: 0 var(--space-2) 0 14px;
    border-top: 1px solid var(--line);
  }

  .status {
    display: flex;
    flex: 1;
    align-items: center;
    gap: var(--space-2);
    min-width: 0;
    font-size: 13px;
    color: var(--text-2);
  }

  .status :global(svg) {
    flex: 0 0 auto;
  }

  .open {
    flex: 0 0 auto;
    min-height: var(--control-desk);
    padding: 0 10px;
    border: 0;
    border-radius: var(--radius-sm);
    background: transparent;
    font: inherit;
    font-size: 13px;
    font-weight: 500;
    color: var(--text);
    cursor: pointer;
  }
</style>
