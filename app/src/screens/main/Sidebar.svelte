<!--
  메인 화면의 사이드바입니다(medium-nav 서랍).
  - 브랜드 줄, 종류 필터(NavItem: 전체, 로그인, 환경변수, 파일, 메모, 충돌이 있을 때만 "충돌 해결 필요"), 태그, 아래쪽의
    기기 동기화·설정·지금 잠그기입니다. 기기 동기화는 4단계가 잇습니다(지금은 아무것도 열지 않음).
  - "지금 잠그기" 옆에 자동 잠금까지 남은 시간을 적고, aria-label에 같은 시간을 문장으로 적습니다.
  - drawer이면 서랍입니다. 브랜드 줄 오른쪽에 닫기 버튼을 두고 모든 줄을 touch-min으로 키웁니다. 여닫기, scrim,
    초점, 뒤 화면 inert는 Main이 맡습니다.
-->
<script lang="ts">
  import { NavItem, Orb, type Messages } from '@passvault/ui';
  import type { EntryKind } from '../../lib/ipc';
  import PlainIconButton from '../PlainIconButton.svelte';
  import type { countItems, Filter } from './filter';

  interface Props {
    t: Messages;
    counts: ReturnType<typeof countItems>;
    tags: string[];
    filter: Filter;
    onfilter: (filter: Filter) => void;
    /** "지금 잠그기"의 남은 시간("9:42", 모르면 undefined)과 이름표(aria-label)입니다. */
    lock: { text: string | undefined; label: string };
    onlock: () => void;
    /** 설정을 엽니다. */
    onsettings?: () => void;
    drawer?: boolean;
    onclose?: () => void;
    id?: string;
  }

  let {
    t,
    counts,
    tags,
    filter,
    onfilter,
    lock,
    onlock,
    onsettings,
    drawer = false,
    onclose,
    id,
  }: Props = $props();

  const KINDS: EntryKind[] = ['login', 'env', 'file', 'note'];
</script>

<nav {id} class={['sidebar', { drawer }]} aria-label={t.main.navLabel}>
  <div class="brand">
    <Orb size={22} wordmark />
    {#if drawer}
      <PlainIconButton icon="close" label={t.main.closeSidebar} onclick={() => onclose?.()} />
    {/if}
  </div>

  <div class="group">
    <NavItem
      name={t.main.all}
      count={counts.all}
      current={filter.type === 'all'}
      onclick={() => onfilter({ type: 'all' })}
    />
    {#each KINDS as kind (kind)}
      <NavItem
        name={t.main.kinds[kind]}
        count={counts.kinds[kind]}
        current={filter.type === 'kind' && filter.kind === kind}
        onclick={() => onfilter({ type: 'kind', kind })}
      />
    {/each}
    {#if counts.conflicts > 0}
      <div class="conflicts">
        <NavItem
          name={t.main.needsResolving}
          count={counts.conflicts}
          tone="warn"
          current={filter.type === 'conflicts'}
          onclick={() => onfilter({ type: 'conflicts' })}
        />
      </div>
    {/if}
  </div>

  {#if tags.length > 0}
    <div class="group">
      <div class="heading">{t.main.tags}</div>
      {#each tags as tag (tag)}
        {@const current = filter.type === 'tag' && filter.tag === tag}
        <button
          type="button"
          class={['tag', { current }]}
          aria-current={current ? 'page' : undefined}
          onclick={() => onfilter({ type: 'tag', tag })}
        >
          {t.main.tag(tag)}
        </button>
      {/each}
    </div>
  {/if}

  <div class="foot">
    <!-- 기기 동기화(4단계)는 자리만 둡니다. -->
    <NavItem name={t.main.sync} />
    <NavItem name={t.action.settings} onclick={() => onsettings?.()} />
    <!-- 남은 시간이 "9:42" 글자라 개수(숫자)를 받는 NavItem 대신 같은 모양의 줄을 둡니다. -->
    <button type="button" class="row" aria-label={lock.label} onclick={onlock}>
      <span class="name">{t.action.lockNow}</span>
      {#if lock.text !== undefined}<span class="count">{lock.text}</span>{/if}
    </button>
  </div>
</nav>

<style>
  .sidebar {
    display: flex;
    flex-direction: column;
    gap: var(--space-6);
    min-height: 100%;
    padding: var(--space-5) 14px;
    background: var(--panel);
    border-right: 1px solid var(--line);
  }

  .drawer {
    padding: var(--space-4) var(--space-3);
    border-right-color: var(--line-3);
  }

  .brand {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 0 6px;
  }

  .drawer .brand {
    padding: 0 0 0 10px;
  }

  .brand > :global(:first-child) {
    flex: 1;
    min-width: 0;
    overflow-wrap: anywhere;
  }

  .group {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .conflicts {
    margin-top: 6px;
  }

  .heading {
    padding: 0 8px 6px;
    font-size: 12px;
    font-weight: 500;
    color: var(--muted);
  }

  .tag,
  .row {
    display: flex;
    align-items: center;
    gap: 10px;
    min-height: 30px;
    padding: 0 8px;
    border: 1px solid transparent;
    border-radius: var(--radius-sm);
    background: transparent;
    font: inherit;
    font-size: 13px;
    color: var(--text-2);
    text-align: left;
    cursor: pointer;
  }

  .row {
    min-height: var(--control-desk);
    font-size: 14px;
  }

  .tag:hover,
  .row:hover {
    background: var(--raised);
  }

  /* 선택은 바탕, 테두리, 굵기 셋을 함께 바꿉니다. */
  .tag.current {
    border-color: var(--sel-line);
    background: var(--raised);
    font-weight: 600;
    color: var(--text);
  }

  .drawer .tag,
  .drawer .row,
  .drawer .group :global(button),
  .drawer .foot :global(button) {
    min-height: var(--touch-min);
    padding: 0 10px;
    border-radius: var(--radius-lg);
  }

  .foot {
    display: flex;
    flex-direction: column;
    gap: 2px;
    margin-top: auto;
    padding-top: var(--space-3);
    border-top: 1px solid var(--line);
  }

  .name {
    flex: 1;
    min-width: 0;
  }

  .count {
    flex: 0 0 auto;
    font-size: 12px;
    font-variant-numeric: tabular-nums;
    color: var(--muted);
  }
</style>
