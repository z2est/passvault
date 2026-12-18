<!--
  크롬 확장 팝업의 루트입니다. 360×520 고정이고 화면 크기 구간 규칙 밖입니다.
  위에서부터 브랜드와 현재 사이트 주소, 그 아래 목록 화면이나 오브 화면입니다. 판단은 Popup 상태(앱의 응답)가 하고
  여기서는 그리기만 합니다.
-->
<script lang="ts">
  import { Icon, messages, setLocale, type Locale } from '@passvault/ui';
  import { onDestroy, onMount } from 'svelte';
  import { siteLabel } from './lib/address';
  import type { Popup } from './lib/popup.svelte';
  import ListView from './ListView.svelte';
  import OrbView from './OrbView.svelte';

  interface Props {
    popup: Popup;
    locale: Locale;
  }

  let { popup, locale }: Props = $props();

  // ui 컴포넌트(Orb, Button)가 읽는 언어입니다. 팝업이 열려 있는 동안 언어는 바뀌지 않습니다.
  setLocale(() => locale);
  const t = $derived(messages[locale]);

  const label = $derived(
    popup.screen === 'list' && popup.site !== null ? siteLabel(popup.site) : null,
  );

  onMount(() => void popup.start());
  onDestroy(() => popup.stop());
</script>

<div class="popup" lang={locale}>
  <header>
    <Icon name="orb" />
    <span class="brand">{t.brand.name}</span>
    {#if label !== null}
      <span class="address">
        <span class="prefix">{label.prefix}</span><b>{label.strong}</b>
      </span>
    {/if}
  </header>
  {#if popup.screen === 'list'}
    <ListView {popup} t={t.ext} />
  {:else if popup.screen === 'orb'}
    <OrbView {popup} t={t.ext} />
  {/if}
</div>

<style>
  /* 팝업 크기는 문서가 정합니다. Chrome은 body 크기로 팝업 창 크기를 정합니다. */
  :global(body) {
    width: 360px;
    height: 520px;
    overflow: hidden;
  }

  .popup {
    display: flex;
    flex-direction: column;
    width: 360px;
    height: 520px;
    overflow: hidden;
    background: var(--bg);
    color: var(--text);
    font-size: 14px;
    line-height: 1.45;
  }

  header {
    display: flex;
    flex: 0 0 auto;
    align-items: center;
    gap: 10px;
    min-height: 52px;
    padding: 0 14px;
    border-bottom: 1px solid var(--line);
  }

  .brand {
    flex: 1 0 auto;
    font-size: 14px;
    font-weight: 600;
    letter-spacing: -0.01em;
  }

  /* 주소가 길면 앞부분을 줄이고 등록 도메인은 줄이지 않습니다. 등록 도메인만으로 넘치면
     (글자를 키운 경우) 자르지 않고 줄을 바꿉니다. */
  .address {
    display: flex;
    flex: 0 1 auto;
    min-width: 0;
    overflow-wrap: anywhere;
    font-size: 13px;
    color: var(--muted);
  }

  .prefix {
    min-width: 0;
    overflow: hidden;
    white-space: nowrap;
    text-overflow: ellipsis;
  }

  .address b {
    flex: 0 1 auto;
    min-width: 0;
    font-weight: 600;
    color: var(--text);
  }
</style>
