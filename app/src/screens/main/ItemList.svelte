<!--
  항목 목록입니다(목록 가상화). 보이는 줄과 앞뒤 여유 몇 줄만 DOM에 둡니다. 항목이 2만 개여도 줄은 수십 개입니다.

  - 스크롤하는 곳은 Main의 목록 열(scroller)입니다. 머리(검색 칸 등)와 함께 스크롤되는 모양을 그대로 두려고 이 목록이
    따로 스크롤하지 않습니다. 목록 위 끝의 위치(listTop)와 스크롤 위치로 그릴 범위를 정합니다(virtual.ts).
  - 줄 높이는 그려 본 줄을 재서 기억하고, 그리지 않은 줄은 어림값(58 + 2px)입니다. 그리지 않은 줄의 높이는 목록 위아래
    padding으로 채웁니다. 제목이 두 줄이 되는 줄이나 글자 배율이 큰 화면에서도 모양이 그대로입니다(고정 높이가 아님).
  - 접근성: role="list"와 줄마다 role="listitem" + aria-setsize·aria-posinset(전체 개수와 순서)입니다. 그리지 않은 줄도
    개수에 들어갑니다. 줄 안은 ListRow의 버튼입니다(aria-current).
  - 키보드: 탭 정지는 한 줄(마지막으로 초점을 둔 줄, 없으면 고른 줄, 없으면 첫 줄)입니다. ↑·↓·Home·End·PageUp·PageDown이
    초점을 옮기고 그 줄이 보이게 스크롤합니다. 누르기는 버튼 그대로(Enter·Space)입니다. 고른 항목이 바뀌면(빠른 검색, 저장,
    거르기) 그 줄이 보이게 스크롤합니다.
  - 알려진 한계: 초점이 있는 줄이 휠 스크롤로 범위 밖에 나가면 DOM에서 빠져 초점이 사라집니다. 다시 Tab을 누르면 탭 정지로 옵니다.
-->
<script lang="ts">
  import { ListRow, type Messages } from '@passvault/ui';
  import { tick, untrack } from 'svelte';
  import { classifyWhen, listSub, titleText, whenText } from '../../lib/format';
  import type { ListItem } from '../../lib/ipc';
  import {
    FALLBACK_VIEWPORT,
    OVERSCAN_PX,
    ROW_ESTIMATE,
    buildOffsets,
    keyTarget,
    scrollToShow,
    visibleRange,
  } from './virtual';

  interface Props {
    t: Messages;
    /** 보일 항목입니다(거르기·검색을 거친 순서). */
    items: ListItem[];
    /** 스크롤하는 요소(Main의 목록 열)입니다. 아직 없으면 undefined입니다. */
    scroller: HTMLElement | undefined;
    /** 상세에 열린 항목의 ID입니다. */
    selectedId: string | undefined;
    /** 검색어입니다. 찾은 글자를 표시합니다. */
    query: string;
    /** 수정 시각을 적을 때의 "지금"(밀리초)입니다. */
    clock: () => number;
    onselect: (id: string) => void;
  }

  let { t, items, scroller, selectedId, query, clock, onselect }: Props = $props();

  let list = $state<HTMLDivElement>();
  /** 스크롤 요소의 스크롤 위치, 보이는 높이, 스크롤 내용 맨 위에서 목록 위 끝까지의 거리입니다. */
  let scrollTop = $state(0);
  let viewport = $state(FALLBACK_VIEWPORT);
  let listTop = $state(0);
  /** 그려서 잰 줄 높이(항목 ID → px)입니다. 바뀌면 version을 올려 위치를 다시 셉니다. */
  // 반응형이 아닌 캐시입니다(바뀌면 version으로 알림). 읽을 때마다 구독하면 2만 줄의 계산이 느려집니다.
  // eslint-disable-next-line svelte/prefer-svelte-reactivity
  const measured = new Map<string, number>();
  let version = $state(0);
  /**
   * 아직 그리지 않은 줄의 어림 높이입니다. 처음 그린 줄들의 평균으로 정하고(글꼴과 줄 높이가 만든 소수점까지), 목록 너비가
   * 바뀌면 다시 정합니다. 스크롤하는 동안은 바꾸지 않습니다(그리지 않은 줄 전체의 높이가 달라져 줄이 튀지 않게).
   */
  let estimate = ROW_ESTIMATE;
  let calibrated = false;
  let lastWidth: number | undefined;
  /**
   * 스크롤해서 보이게 한 줄(키 이동, 고른 항목)입니다. 그 직후 그린 줄의 높이를 재서 위치가 달라지면 한 번 더 맞춥니다. 0.3초가
   * 지나거나 사용자가 스크롤하면(스크롤 위치가 at과 다르면) 그만둡니다.
   */
  let settling: { index: number; at: number; timer: ReturnType<typeof setTimeout> } | undefined;

  function stopSettling() {
    clearTimeout(settling?.timer);
    settling = undefined;
  }
  /** 마지막으로 초점을 두었거나 키로 옮긴 줄입니다. */
  let anchor = $state<number>();

  const offsets = $derived.by(() => {
    void version;
    return buildOffsets(items.length, (i) => measured.get(items[i]?.id ?? '') ?? estimate);
  });
  const range = $derived(visibleRange(offsets, scrollTop - listTop, viewport, OVERSCAN_PX));
  // 시작·끝을 따로 파생해 같은 범위 안의 스크롤에서는 아래 값들이 다시 계산되지 않습니다.
  const start = $derived(range.start);
  const end = $derived(range.end);
  const shown = $derived(items.slice(start, end));
  const padTop = $derived(offsets[start] ?? 0);
  const padBottom = $derived((offsets[items.length] ?? 0) - (offsets[end] ?? 0));
  const selectedIndex = $derived(items.findIndex((item) => item.id === selectedId));
  /** Tab으로 들어오는 줄입니다. 그린 줄 안으로 맞춥니다. */
  const tabStop = $derived(
    end > start ? Math.min(Math.max(anchor ?? selectedIndex, start), end - 1) : -1,
  );
  const pageRows = $derived(Math.max(1, Math.floor(viewport / ROW_ESTIMATE) - 1));

  /**
   * ResizeObserver 콜백은 줄 높이를 읽어 상태만 바꾸고 그리는 일(위아래 padding)은 다음 프레임에 맡깁니다. 콜백 안에서 레이아웃을
   * 바꾸면 브라우저가 "ResizeObserver loop completed with undelivered notifications"를 냅니다.
   */
  const sizes =
    typeof ResizeObserver === 'undefined'
      ? undefined
      : new ResizeObserver((entries) => requestAnimationFrame(() => measure(entries)));

  function measure(entries: ResizeObserverEntry[]) {
    let changed = false;
    let sum = 0;
    let count = 0;
    for (const { target } of entries) {
      const id = (target as HTMLElement).dataset['id'];
      const px = target.getBoundingClientRect().height;
      // 레이아웃이 없으면(0) 어림값을 그대로 둡니다.
      if (id === undefined || px <= 0) continue;
      sum += px;
      count += 1;
      // 어림값과 0.5px 안으로 같으면 위치를 다시 세지 않습니다(스크롤마다 2만 개 위치를 다시 세는 일을 피함).
      if (Math.abs(px - (measured.get(id) ?? estimate)) > 0.5) changed = true;
      measured.set(id, px);
    }
    if (!calibrated && count > 0) {
      calibrated = true;
      estimate = sum / count;
      changed = true;
    }
    if (changed) {
      version += 1;
      // 잰 높이로 위치가 달라졌으면 방금 옮긴 줄이 아직 보이는지 다시 맞춥니다.
      if (settling !== undefined) {
        const { index } = settling;
        void tick().then(() => reveal(index));
      }
    }
  }

  /** 어림 높이와 잰 높이를 버리고 그린 줄부터 다시 잽니다(목록 너비가 바뀌어 줄 높이가 달라졌을 수 있음). */
  function recalibrate() {
    measured.clear();
    calibrated = false;
    for (const slot of list?.querySelectorAll('[data-id]') ?? []) {
      sizes?.unobserve(slot);
      sizes?.observe(slot);
    }
  }

  /** 그린 줄의 높이를 지켜봅니다. */
  function track(node: HTMLElement) {
    sizes?.observe(node);
    return {
      destroy() {
        sizes?.unobserve(node);
      },
    };
  }

  function refresh() {
    if (scroller === undefined || list === undefined) return;
    scrollTop = scroller.scrollTop;
    if (settling !== undefined && Math.abs(scrollTop - settling.at) > 1) stopSettling();
    viewport = scroller.clientHeight || FALLBACK_VIEWPORT;
    listTop =
      list.getBoundingClientRect().top - scroller.getBoundingClientRect().top + scroller.scrollTop;
    const width = list.clientWidth;
    if (lastWidth !== undefined && width !== lastWidth) recalibrate();
    lastWidth = width;
  }

  // 스크롤과 크기 변화를 따라 그릴 범위를 다시 정합니다.
  $effect(() => {
    const el = scroller;
    if (el === undefined) return;
    refresh();
    el.addEventListener('scroll', refresh, { passive: true });
    const resized =
      typeof ResizeObserver === 'undefined'
        ? undefined
        : new ResizeObserver(() => requestAnimationFrame(refresh));
    resized?.observe(el);
    return () => {
      el.removeEventListener('scroll', refresh);
      resized?.disconnect();
    };
  });

  // 항목이 바뀌면(거르기, 검색, 다시 받기) 목록 앞의 머리·알림 높이가 달라졌을 수 있습니다.
  $effect(() => {
    void items;
    untrack(refresh);
  });

  $effect(() => () => {
    sizes?.disconnect();
    stopSettling();
  });

  /** 줄이 영역에 다 보이게 스크롤합니다. 이미 보이면 두고, 스크롤 위치는 바로 상태에 반영합니다. */
  function reveal(index: number) {
    if (scroller === undefined) return;
    const next = scrollToShow(offsets, index, listTop, scroller.scrollTop, scroller.clientHeight);
    if (next === undefined) return;
    scroller.scrollTop = next;
    scrollTop = scroller.scrollTop;
    stopSettling();
    settling = { index, at: scrollTop, timer: setTimeout(() => (settling = undefined), 300) };
  }

  // 상세에 열린 항목이 바뀌면 그 줄이 보이게 합니다(빠른 검색으로 먼 항목을 열었을 때 등).
  $effect(() => {
    const index = selectedIndex;
    if (index >= 0) untrack(() => reveal(index));
  });

  async function focusRow(index: number) {
    anchor = index;
    reveal(index);
    await tick();
    list
      ?.querySelector<HTMLElement>(`[data-index="${index}"] button`)
      ?.focus({ preventScroll: true });
  }

  function onkeydown(event: KeyboardEvent) {
    if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    const slot = (event.target as HTMLElement).closest<HTMLElement>('[data-index]');
    if (slot === null) return;
    const target = keyTarget(event.key, Number(slot.dataset['index']), items.length, pageRows);
    if (target === undefined) return;
    event.preventDefault();
    void focusRow(target);
  }

  function onfocusin(event: FocusEvent) {
    const slot = (event.target as HTMLElement).closest<HTMLElement>('[data-index]');
    if (slot !== null) anchor = Number(slot.dataset['index']);
  }
</script>

<!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
<div
  class="rows"
  role="list"
  bind:this={list}
  style:padding-top="{padTop}px"
  style:padding-bottom="calc({padBottom}px + var(--space-4) - 2px)"
  {onkeydown}
  {onfocusin}
>
  {#each shown as item, k (item.id)}
    {@const index = start + k}
    <div
      class="slot"
      role="listitem"
      data-id={item.id}
      data-index={index}
      aria-setsize={items.length}
      aria-posinset={index + 1}
      use:track
    >
      <ListRow
        size="desk"
        kind={item.kind ?? 'note'}
        title={titleText(t, item)}
        sub={listSub(t, item)}
        {query}
        time={item.updatedAt === null
          ? ''
          : whenText(t.main, classifyWhen(item.updatedAt, clock()))}
        conflict={item.conflict}
        selected={item.id === selectedId}
        tabindex={index === tabStop ? 0 : -1}
        onselect={() => {
          anchor = index;
          onselect(item.id);
        }}
      />
    </div>
  {/each}
</div>

<style>
  /* 위아래 padding은 그리지 않은 줄의 높이입니다. 아래는 줄 사이 2px(.slot)을 한 번 덜어 마지막 줄 뒤 여백이 그대로입니다. */
  .rows {
    display: flex;
    flex-direction: column;
    padding-inline: var(--space-2);
  }

  /* 줄 사이의 2px입니다(전에는 ListRow가 이어 놓은 형제에 margin을 줌). */
  .slot {
    padding-bottom: 2px;
  }
</style>
