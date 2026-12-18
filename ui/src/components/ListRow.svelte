<!--
  볼트 목록의 항목 한 줄입니다. 크기에 따라 모양이 다릅니다.

  모바일(touch, 최소 66px): 찾은 자리에서 바로 복사합니다.
  - 복사 버튼은 copy로 줍니다. aria-label에 무엇을 복사하는지 적습니다("GitHub 비밀번호 복사").
  - 충돌(conflict: true)은 제목 옆에 "충돌" 배지를 붙이고, 값을 고르기 전에는 복사하지 않으므로 복사 버튼 자리에
    "충돌 해결"(resolve, aria-label 필수)을 둡니다. 보조 문구는 "충돌을 해결하면 복사할 수 있습니다"를 warn으로 씁니다.
  - 이어 놓은 줄 사이에는 rule 선을 긋습니다. 행마다 카드로 감싸지 않습니다.

  데스크톱(desk, 최소 58px, 14px): 줄 전체가 버튼이고 눌러 오른쪽 상세에 항목을 엽니다(onselect 필수).
  - 복사와 "충돌 해결" 버튼은 줄에 두지 않습니다. 복사와 충돌 해결은 상세에서 합니다. 타입이 copy와 resolve를 막습니다.
  - 충돌 줄도 보조 문구는 그대로이고 배지만 붙입니다("충돌을 해결하면…" 안내는 복사 버튼 자리가 있는 모바일에서만 씁니다).
  - 오른쪽 끝에 수정 시각(time)을 caption 12px로 적고 시각과 배지는 줄 높이의 세로 가운데에 둡니다. 충돌 배지는 시각 앞에 둡니다.
  - 열려 있는 줄은 selected로 줍니다. raised 바탕, sel-line 테두리, 굵기 600이고 aria-current="true"입니다.
  - 줄 사이는 선 없이 2px 띄웁니다.

  공통: 왼쪽 종류 아이콘(login, env, file, note)은 muted이고 보조 문구(sub)는 한 가지 정보만 적습니다.
  query가 있으면 제목과 보조 문구에서 찾은 글자를 굵게 하고 밑줄을 긋습니다(색으로 칠하지 않습니다).
  글자가 커지면 제목은 두 줄까지 줄을 바꾸고 말줄임, 보조 문구는 한 줄 말줄임입니다.
-->
<script lang="ts">
  import Icon from '../icons/Icon.svelte';
  import { highlight, type Part } from '../highlight';
  import { useMessages } from '../i18n/context';
  import Button from './Button.svelte';

  interface Action {
    /** aria-label입니다. 대상까지 적습니다. */
    label: string;
    onclick: () => void;
  }

  interface Common {
    kind: 'login' | 'env' | 'file' | 'note';
    title: string;
    /** 한 가지 정보만 적습니다. 로그인은 아이디, 환경변수는 "변수 6개", 파일은 크기입니다. */
    sub: string;
    /** 검색어입니다. 있으면 찾은 글자를 굵게 하고 밑줄을 긋습니다. */
    query?: string;
  }

  /** 모바일 줄입니다. 복사 버튼을 둡니다. */
  interface Touch extends Common {
    size?: 'touch';
    /** 줄을 눌러 상세로 들어갑니다. */
    onselect?: () => void;
    copy?: Action;
    conflict?: false;
    resolve?: never;
    time?: never;
    selected?: never;
    tabindex?: never;
  }

  /** 모바일의 충돌 줄입니다. 복사 버튼 자리에 "충돌 해결"을 둡니다. */
  interface TouchConflicted extends Common {
    size?: 'touch';
    onselect?: () => void;
    conflict: true;
    /** 충돌 해결 버튼입니다. aria-label을 빠뜨리면 타입 오류가 납니다. */
    resolve: Action;
    copy?: never;
    time?: never;
    selected?: never;
    tabindex?: never;
  }

  /** 데스크톱 줄입니다. 줄 전체가 버튼이라 복사와 "충돌 해결" 버튼이 없습니다. */
  interface Desk extends Common {
    size: 'desk';
    /** 줄을 눌러 오른쪽 상세 영역에 항목을 엽니다. */
    onselect: () => void;
    /** 오른쪽 끝의 수정 시각입니다. "어제", "3일 전" */
    time?: string;
    /** 상세 영역에 지금 열려 있는 줄입니다. */
    selected?: boolean;
    /** 충돌 배지를 시각 앞에 붙입니다. */
    conflict?: boolean;
    /** 줄이 많은 목록은 한 줄만 0(탭 정지)으로 두고 나머지를 -1로 둡니다(화살표 키로 옮김). 없으면 버튼 기본값입니다. */
    tabindex?: 0 | -1;
    copy?: never;
    resolve?: never;
  }

  type Props = Touch | TouchConflicted | Desk;

  let {
    kind,
    title,
    sub,
    size = 'touch',
    query = '',
    time,
    selected = false,
    onselect,
    copy,
    conflict = false,
    resolve,
    tabindex,
  }: Props = $props();

  const t = useMessages();

  // title, sub, query가 바뀔 때만 다시 나눕니다.
  const titleParts = $derived(highlight(title, query));
  const subParts = $derived(highlight(sub, query));
</script>

{#snippet marked(pieces: Part[])}
  {#each pieces as part, i (i)}
    {#if part.hit}<mark>{part.text}</mark>{:else}{part.text}{/if}
  {/each}
{/snippet}

{#snippet inner()}
  <span class="kind"><Icon name={kind} size={16} /></span>
  <span class="main">
    <span class="title">
      <span class="name">{@render marked(titleParts)}</span>
      {#if conflict && size === 'touch'}<span class="badge">{t().conflict.badge}</span>{/if}
    </span>
    {#if conflict && size === 'touch'}
      <span class="sub warn">{t().conflict.resolveToCopy}</span>
    {:else}
      <span class="sub">{@render marked(subParts)}</span>
    {/if}
  </span>
  {#if conflict && size === 'desk'}<span class="badge">{t().conflict.badge}</span>{/if}
  {#if size === 'desk' && time !== undefined}<span class="time">{time}</span>{/if}
{/snippet}

{#if size === 'desk'}
  <button
    type="button"
    class={['list-row', 'desk', { selected }]}
    aria-current={selected ? 'true' : undefined}
    {tabindex}
    onclick={onselect}
  >
    {@render inner()}
  </button>
{:else}
  <div class="list-row touch">
    {#if onselect}
      <button type="button" class="hit" onclick={onselect}>{@render inner()}</button>
    {:else}
      <div class="hit">{@render inner()}</div>
    {/if}
    {#if conflict && resolve}
      <span class="action">
        <Button
          type="button"
          variant="warn"
          size="touch"
          label={resolve.label}
          onclick={resolve.onclick}
        >
          {t().conflict.resolve}
        </Button>
      </span>
    {:else if copy}
      <span class="action">
        <Button type="button" icon="copy" iconSize={18} label={copy.label} onclick={copy.onclick} />
      </span>
    {/if}
  </div>
{/if}

<style>
  .list-row {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    min-height: 66px;
    padding: 0 var(--space-2);
    font-size: 15px;
    line-height: 1.4;
    color: var(--text);
  }

  /* 이어 놓은 모바일 줄 사이의 선입니다. 형제 인스턴스를 가리키므로 전역 선택자로 적습니다. */
  :global(.list-row.touch + .list-row.touch) {
    border-top: 1px solid var(--rule);
  }

  /* 데스크톱 줄은 줄 전체가 버튼입니다. 줄 사이는 선 없이 2px 띄웁니다. */
  .list-row.desk {
    width: 100%;
    min-height: 58px;
    padding: var(--space-2) 10px;
    border: 1px solid transparent;
    border-radius: var(--radius-md);
    background: transparent;
    font: inherit;
    font-size: 14px;
    line-height: 1.45;
    text-align: left;
    cursor: pointer;
  }

  :global(.list-row.desk + .list-row.desk) {
    margin-top: 2px;
  }

  /* 바탕이 없는 누르는 것은 마우스를 올리면 raised로 바꿉니다. */
  .list-row.desk:hover {
    background: var(--raised);
  }

  .list-row.selected,
  .list-row.selected:hover {
    border-color: var(--sel-line);
    background: var(--raised);
  }

  .hit {
    display: flex;
    flex: 1;
    align-items: center;
    gap: var(--space-3);
    align-self: stretch;
    min-width: 0;
    padding: 0;
    border: 0;
    background: transparent;
    font: inherit;
    color: inherit;
    text-align: left;
  }

  button.hit {
    cursor: pointer;
  }

  .kind {
    display: flex;
    flex: 0 0 20px;
    justify-content: center;
    color: var(--muted);
  }

  .main {
    display: flex;
    flex: 1;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
  }

  .title {
    display: flex;
    align-items: flex-start;
    gap: var(--space-2);
    min-width: 0;
    font-weight: 500;
  }

  .selected .title {
    font-weight: 600;
  }

  /* 제목은 두 줄까지 줄을 바꾸고 그 뒤를 말줄임합니다. */
  .name {
    display: -webkit-box;
    min-width: 0;
    overflow: hidden;
    line-clamp: 2;
    -webkit-line-clamp: 2;
    -webkit-box-orient: vertical;
  }

  /* 보조 문구는 한 줄 말줄임입니다. */
  .sub {
    overflow: hidden;
    font-size: 13px;
    color: var(--muted);
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .sub.warn {
    color: var(--warn);
  }

  /* 찾은 글자는 굵게 하고 밑줄을 긋습니다. 색으로 칠하지 않습니다. */
  mark {
    background: transparent;
    font-weight: 600;
    color: inherit;
    text-decoration: underline;
    text-underline-offset: 3px;
  }

  /* 배지와 시각은 줄을 바꾸지 않고 첫 줄 높이에 둡니다. 글자는 caption(12px, 줄 높이 16px)이고,
     첫 줄(20px)에 맞추려고 위아래 여백을 더합니다. */
  .badge {
    flex: 0 0 auto;
    padding: 2px 6px;
    border-radius: var(--radius-xs);
    background: var(--warn-chip);
    font-size: 12px;
    font-weight: 500;
    line-height: 16px;
    color: var(--warn);
    white-space: nowrap;
  }

  .desk .badge {
    padding: 3px 7px;
  }

  .time {
    flex: 0 0 auto;
    align-self: flex-start;
    padding-block: 2px;
    font-size: 12px;
    line-height: 16px;
    color: var(--muted);
    white-space: nowrap;
  }

  /* 데스크톱 줄은 시각과 배지를 줄 높이의 세로 가운데에 둡니다. 제목이 두 줄이어도 같습니다. */
  .desk .time,
  .desk .badge {
    align-self: center;
  }

  .action {
    flex: 0 0 auto;
  }
</style>
