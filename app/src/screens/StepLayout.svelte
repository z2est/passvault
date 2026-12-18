<!--
  단계 화면의 배치입니다.
  - 위에서부터 이전 버튼과 "1 / 3", 제목, 한두 문장, 입력(children), 맨 아래 주요 버튼(footer)입니다.
  - 넓음: col-step 열을 왼쪽 패널(520px, 오른쪽 선)에 두고 오른쪽 panel에 오브(720px)를 둡니다.
  - 중간·좁음: col-step 열을 가운데에 두고 오브 패널을 두지 않습니다.
  - 낮은 창: 주요 버튼을 아래에 고정하지 않고 내용 끝에 두며 화면 전체가 세로로 스크롤합니다.
  구간이 바뀌면 클래스와 오브 패널만 바뀌고 열의 요소(입력 칸)는 그대로입니다.
  이전 버튼은 바탕과 테두리가 없는 44px 아이콘 버튼입니다. Button의 icon 종류는 테두리와 field 바탕이
  있어 이 모양을 낼 수 없으므로 여기에만 둡니다.
  여백과 열 너비 중 토큰이 없는 값은 이 컴포넌트 안에만 둡니다.
-->
<script lang="ts">
  import { Icon, Orb, messages, type Locale } from '@passvault/ui';
  import type { Snippet } from 'svelte';
  import type { Viewport } from '../lib/viewport.svelte';

  interface Props {
    viewport: Viewport;
    locale: Locale;
    /** 지금 단계(1부터)와 전체 단계 수입니다. 주지 않으면 "1 / 3"을 두지 않습니다. */
    step?: number | undefined;
    total?: number | undefined;
    title: string;
    /** 제목 아래 한두 문장입니다. 문장마다 줄바꿈 문자로 나눕니다. */
    body: string;
    onback: () => void;
    /** 만드는 중처럼 떠날 수 없을 때 이전 버튼을 비활성으로 둡니다(Button 비활성 규칙과 같음). */
    backDisabled?: boolean;
    children: Snippet;
    /** 맨 아래 주요 버튼입니다. 세로로 쌓여 전체 너비가 됩니다. */
    footer: Snippet;
  }

  let {
    viewport,
    locale,
    step,
    total,
    title,
    body,
    onback,
    backDisabled = false,
    children,
    footer,
  }: Props = $props();

  const t = $derived(messages[locale]);
  const wide = $derived(viewport.tier === 'wide');
</script>

<div class={['step', wide ? 'wide' : 'single', { short: viewport.short }]}>
  <div class="side">
    <div class="column">
      <div class="head">
        <button
          type="button"
          class="back"
          aria-label={t.label.back}
          aria-disabled={backDisabled ? 'true' : undefined}
          onclick={() => {
            if (!backDisabled) onback();
          }}
        >
          <Icon name="chevron-left" size={20} />
        </button>
        {#if step !== undefined && total !== undefined}
          <span class="count">{t.setup.step(step, total)}</span>
        {/if}
      </div>
      <div class="body">
        <div class="intro">
          <h1 class="t-title-screen">{title}</h1>
          <p>{body}</p>
        </div>
        {@render children()}
      </div>
      <div class="foot">
        {@render footer()}
      </div>
    </div>
  </div>
  {#if wide}
    <div class="panel" aria-hidden="true">
      <div class="orb"><Orb size={720} /></div>
    </div>
  {/if}
</div>

<style>
  /* 단계 화면의 본문 글자(줄 높이 1.4). 이름표·안내 줄이 이 줄 높이를 이어받습니다. */
  .step {
    display: flex;
    min-height: 100%;
    background: var(--bg);
    color: var(--text);
    font-size: 15px;
    line-height: 1.4;
  }

  .side {
    display: flex;
    flex: 1 1 auto;
    justify-content: center;
    min-width: 0;
  }

  /* 넓음: 왼쪽 패널 520px과 오른쪽 선, 나머지는 오브 패널입니다. */
  .wide .side {
    flex: 0 1 520px;
    border-right: 1px solid var(--line);
  }

  .column {
    display: flex;
    flex-direction: column;
    width: var(--col-step);
    max-width: 100%;
    min-height: 100%;
  }

  .head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    min-height: var(--touch-min);
    padding: 28px var(--space-3) 0;
  }

  .back {
    display: flex;
    flex: 0 0 var(--touch-min);
    align-items: center;
    justify-content: center;
    width: var(--touch-min);
    height: var(--touch-min);
    padding: 0;
    border: 0;
    border-radius: var(--radius-lg);
    background: transparent;
    color: var(--text);
    cursor: pointer;
  }

  /* 바탕이 없는 아이콘 버튼은 마우스를 올리면 raised입니다. */
  .back:hover {
    background: var(--raised);
  }

  .back[aria-disabled='true'] {
    background: transparent;
    color: var(--muted);
    cursor: not-allowed;
  }

  .count {
    padding-right: var(--space-3);
    font-size: 13px;
    font-variant-numeric: tabular-nums;
    color: var(--muted);
  }

  .body {
    display: flex;
    flex: 1;
    flex-direction: column;
    gap: var(--space-5);
    min-height: 0;
    padding: var(--space-3) var(--space-6) 0;
  }

  .intro {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  h1,
  p {
    margin: 0;
  }

  p {
    font-size: 15px;
    line-height: 21px;
    color: var(--text-2);
    white-space: pre-line;
  }

  /* 맨 아래 주요 버튼(전체 너비)과, 있으면 그 위의 Notice입니다. */
  .foot {
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    padding: var(--space-4) var(--space-6) 36px;
  }

  /* 낮은 창: 주요 버튼을 내용 끝에 둡니다(아래 고정 없음). 앱 루트가 세로로 스크롤합니다. */
  .short .body {
    flex: 0 0 auto;
  }

  .panel {
    position: relative;
    flex: 1 1 400px;
    min-width: 0;
    overflow: hidden;
    background: var(--panel);
  }

  /* 오브 720px, 위 90px, 왼쪽 300px. 패널 밖은 잘립니다. */
  .orb {
    position: absolute;
    top: 90px;
    left: 300px;
  }
</style>
