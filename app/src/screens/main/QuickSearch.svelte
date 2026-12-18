<!--
  빠른 검색입니다. ⌘K(Ctrl+K)로 열고 Esc로 닫습니다.
  - 검색은 Rust(vault_search)가 공개 정보에서만 합니다(lib/search.ts: 입력을 멈추면 부르고 마지막 결과만 씀).
  - 결과는 앞의 MAX_RESULTS개만 그립니다. 개수("결과 N개")는 전체입니다.
  - 결과는 listbox이고 위·아래 화살표로 고릅니다. 고른 줄에 "Enter 복사"를 적습니다. Enter는 고른 줄(처음에는 첫
    결과)을 oncopy로 Main에 넘기고, Main이 닫은 뒤 Rust에 복사를 맡깁니다(무엇을 복사할지는 Main). 충돌한 항목은
    복사 대신 "충돌 해결"을 두고 보조 문구를 warn으로 적습니다.
  - 줄을 누르면 그 항목을 상세에 열고 닫습니다.
  - Esc는 대화상자 어디서든 닫고, Tab은 대화상자 안에 가둡니다(ui Dialog와 같음).
  - 뒤 화면은 scrim으로 덮고 inert로 둡니다. 서랍이 열려 있었으면 열 때 닫습니다(Main). 닫으면 초점을 연 자리로 돌려줍니다(Main).
-->
<script lang="ts">
  import { Button, highlight, Icon, type Messages, type Part } from '@passvault/ui';
  import { onDestroy, onMount } from 'svelte';
  import { listSub, titleText } from '../../lib/format';
  import type { Backend, ListItem } from '../../lib/ipc';
  import { clampQuery, createSearch, type SearchHit } from '../../lib/search';

  interface Props {
    t: Messages;
    backend: Backend;
    /** 항목 ID → 항목(목록의 공개 정보)입니다. */
    byId: Map<string, ListItem>;
    onclose: () => void;
    /** Enter: 고른 결과를 복사합니다. */
    oncopy: (item: ListItem) => void;
    onopen: (id: string) => void;
  }

  let { t, backend, byId, onclose, oncopy, onopen }: Props = $props();

  /** 그리는 결과의 최대 수입니다. 첫 결과를 복사하는 화면이라 긴 목록을 다 그리지 않습니다. */
  const MAX_RESULTS = 50;

  let input: HTMLInputElement;
  let palette: HTMLDivElement;
  let query = $state('');
  let found = $state<SearchHit>();
  let active = $state(0);

  const total = $derived(found?.ids.length ?? 0);
  const results = $derived(
    (found?.ids ?? []).slice(0, MAX_RESULTS).flatMap((id) => byId.get(id) ?? []),
  );
  /** 찾은 글자는 결과를 만든 검색어로 칠합니다(입력 중의 글자가 아니라). */
  const marked = $derived(found?.query ?? '');

  const search = createSearch(
    (text) => backend.vaultSearch(text),
    (hit) => {
      found = hit;
      active = 0;
    },
  );

  const FOCUSABLE = 'button, input, [tabindex]:not([tabindex="-1"])';

  /** 대화상자 전체의 키: Esc로 닫고, Tab은 안에 가둡니다(ui Dialog와 같은 규칙). */
  function onpalettekeydown(event: KeyboardEvent) {
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      onclose();
      return;
    }
    if (event.key !== 'Tab') return;
    const items = [...palette.querySelectorAll<HTMLElement>(FOCUSABLE)].filter(
      (element) => !element.hasAttribute('disabled'),
    );
    const first = items[0];
    const last = items[items.length - 1];
    if (first === undefined || last === undefined) return;
    const current = document.activeElement;
    if (event.shiftKey && (current === first || !palette.contains(current))) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && (current === last || !palette.contains(current))) {
      event.preventDefault();
      first.focus();
    }
  }

  /** 입력 칸의 키: 위·아래 화살표로 결과를 고릅니다. */
  function onkeydown(event: KeyboardEvent) {
    if (event.key === 'ArrowDown' && results.length > 0) {
      event.preventDefault();
      active = (active + 1) % results.length;
    } else if (event.key === 'ArrowUp' && results.length > 0) {
      event.preventDefault();
      active = (active - 1 + results.length) % results.length;
    } else if (event.key === 'Enter') {
      event.preventDefault();
      // 입력을 멈추기 전(검색 결과가 오기 전)의 Enter는 옛 결과를 복사하지 않게 지금 검색어의 결과일 때만 받습니다.
      const item = results[active];
      if (item !== undefined && found?.query === clampQuery(query)) oncopy(item);
    }
  }

  onMount(() => input.focus());
  onDestroy(() => search.stop());
</script>

{#snippet parts(list: Part[])}
  {#each list as part, i (i)}
    {#if part.hit}<span class="hit">{part.text}</span>{:else}{part.text}{/if}
  {/each}
{/snippet}

<div class="layer">
  <div class="scrim" aria-hidden="true" onclick={onclose}></div>
  <div
    bind:this={palette}
    class="palette"
    role="dialog"
    aria-modal="true"
    aria-label={t.main.searchLabel}
    tabindex="-1"
    onkeydown={onpalettekeydown}
  >
    <div class="field">
      <Icon name="search" size={20} />
      <input
        bind:this={input}
        bind:value={query}
        type="search"
        aria-label={t.main.searchLabel}
        aria-controls="pv-quick-results"
        aria-activedescendant={results.length > 0 ? `pv-quick-${active}` : undefined}
        spellcheck="false"
        autocomplete="off"
        oninput={() => search.set(query)}
        {onkeydown}
      />
      {#if found !== undefined}
        <span class="count">{t.main.quick.results(total)}</span>
      {/if}
    </div>
    {#if results.length > 0}
      <div
        id="pv-quick-results"
        class="results"
        role="listbox"
        aria-label={t.main.quick.resultsLabel}
      >
        {#each results as item, n (item.id)}
          {@const title = titleText(t, item)}
          {@const selected = n === active}
          <!-- svelte-ignore a11y_click_events_have_key_events -->
          <div
            id={`pv-quick-${n}`}
            class={['option', { selected }]}
            role="option"
            aria-selected={selected}
            tabindex="-1"
            onclick={() => onopen(item.id)}
          >
            <span class="kind" aria-hidden="true">
              <Icon name={item.kind ?? 'note'} size={18} />
            </span>
            <span class="text">
              <span class="title-line">
                <span class="title">{@render parts(highlight(title, marked))}</span>
                {#if item.conflict}<span class="badge">{t.conflict.badge}</span>{/if}
              </span>
              <span class={['sub', { warn: item.conflict }]}>
                {#if item.conflict}
                  {t.conflict.resolveToCopy}
                {:else}
                  {@render parts(highlight(listSub(t, item), marked))}
                {/if}
              </span>
            </span>
            {#if item.conflict}
              <!-- 충돌 해결 동작은 아직 잇지 않았습니다. -->
              <Button
                type="button"
                variant="warn"
                size="row"
                label={t.label.resolveConflict(title)}
                onclick={(event) => event.stopPropagation()}
              >
                {t.conflict.resolve}
              </Button>
            {:else if selected}
              <span class="hint"><kbd>{t.main.quick.enter}</kbd>{t.action.copy}</span>
            {/if}
          </div>
        {/each}
      </div>
    {:else if found !== undefined}
      <p class="none">{t.main.empty.noMatch(found.query.trim())}</p>
    {/if}
    <div class="foot">
      <span class="hint"><kbd>{t.main.quick.enter}</kbd>{t.action.copy}</span>
      <span class="hint"><kbd>{t.main.quick.esc}</kbd>{t.label.close}</span>
    </div>
  </div>
</div>

<style>
  .layer {
    position: fixed;
    inset: 0;
    z-index: 20;
    display: flex;
    justify-content: center;
    align-items: flex-start;
    padding: 120px var(--space-6) 0;
  }

  .scrim {
    position: absolute;
    inset: 0;
    background: var(--scrim);
  }

  .palette {
    position: relative;
    display: flex;
    flex-direction: column;
    width: 640px;
    max-width: 100%;
    max-height: calc(100% - var(--space-6));
    border: 1px solid var(--line-3);
    border-radius: var(--radius-xl);
    background: var(--panel);
    color: var(--text);
    overflow: hidden;
  }

  .field {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    min-height: 56px;
    padding: 0 var(--space-4);
    border-bottom: 1px solid var(--line);
    color: var(--muted);
  }

  input {
    flex: 1;
    min-width: 0;
    height: 56px;
    padding: 0;
    border: 0;
    background: transparent;
    font: inherit;
    font-size: 16px;
    color: var(--text);
  }

  input:focus-visible {
    outline: 0;
  }

  input::-webkit-search-cancel-button {
    display: none;
  }

  .count {
    font-size: 12px;
    color: var(--muted);
  }

  .results {
    display: flex;
    flex-direction: column;
    gap: 2px;
    padding: var(--space-2);
    overflow-y: auto;
  }

  .option {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    min-height: 56px;
    padding: 6px 10px;
    border: 1px solid transparent;
    border-radius: var(--radius-md);
    cursor: pointer;
  }

  .option:hover {
    background: var(--raised);
  }

  .option.selected {
    border-color: var(--sel-line);
    background: var(--raised);
  }

  .kind {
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

  .title-line {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    min-width: 0;
    font-weight: 500;
  }

  /* 빠른 검색의 결과는 말줄임하지 않고 줄을 바꿉니다. 찾은 글자가 말줄임 밖에 숨지 않게 합니다. */
  .title,
  .sub {
    min-width: 0;
    overflow-wrap: anywhere;
  }

  .sub {
    font-size: 13px;
    color: var(--muted);
  }

  .sub.warn {
    color: var(--warn);
  }

  /* 찾은 글자는 굵기 600과 밑줄입니다. 색으로 칠하지 않습니다. */
  .hit {
    font-weight: 600;
    text-decoration: underline;
    text-decoration-thickness: 1.5px;
    text-underline-offset: 3px;
  }

  .badge {
    flex: 0 0 auto;
    padding: 2px 7px;
    border-radius: var(--radius-xs);
    background: var(--warn-chip);
    font-size: 12px;
    line-height: 16px;
    font-weight: 500;
    color: var(--warn);
  }

  .hint {
    flex: 0 0 auto;
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 13px;
    color: var(--text-2);
  }

  .foot .hint {
    color: var(--muted);
  }

  kbd {
    padding: 2px 6px;
    border: 1px solid var(--line-3);
    border-radius: var(--radius-xs);
    font-family: inherit;
    font-size: 12px;
    color: var(--muted);
  }

  .none {
    margin: 0;
    padding: var(--space-4);
    color: var(--muted);
  }

  .foot {
    display: flex;
    align-items: center;
    gap: var(--space-4);
    min-height: 40px;
    padding: 0 var(--space-4);
    border-top: 1px solid var(--line);
  }
</style>
