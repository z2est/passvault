<!--
  스플래시, 시작 화면, 잠금 화면이 함께 쓰는 배치입니다.
  - 머리 표시(선 아이콘 orb와 이름)와 오브만 둡니다. 스플래시는 content 없이 씁니다.
  - 세 화면에서 오브와 머리 표시는 같은 자리이고, content(제목과 버튼)만 바뀝니다.
  - 구간이 바뀌면 클래스만 바꾸고 요소는 그대로 둡니다. content 안의 상태(입력 값 등)를 버리지 않습니다.

  배치(splash):
  - side: 넓음 구간과, 좁음이 아닌 낮은 창. 오브(780px)를 오른쪽 가장자리에 걸치고 content를 왼쪽 아래에 둡니다.
    낮은 창에서는 오브 지름을 창 높이와 같게 합니다. 오브가 content 열(왼쪽 여백 + 400px)과 겹치면 오른쪽으로
    밀어 가장자리에서 더 잘리게 하고 글자 밑에 깔지 않습니다(낮은 창의 규칙을 넓음에도 씁니다.
    기본 창 960×640에서 기본 위치 그대로면 제목과 겹칩니다). 창 너비 1280에서는 기본 위치 그대로입니다.
  - center: 중간 구간. 오브(320px)를 가운데에 두고 content(400px 열)를 그 아래에 둡니다.
  - narrow: 좁음 구간. 오브(440px)를 머리 표시 아래 오른쪽으로 걸칩니다.
  - bare: 좁음 구간이면서 낮은 창. 오브를 빼고 content부터 보입니다.
  여백과 열 너비는 토큰이 없어 이 컴포넌트 안에만 둡니다.
-->
<script lang="ts">
  import { Orb } from '@passvault/ui';
  import type { Snippet } from 'svelte';
  import type { Viewport } from '../lib/viewport.svelte';

  interface Props {
    viewport: Viewport;
    /** 제목과 버튼입니다. 스플래시는 주지 않습니다. */
    content?: Snippet | undefined;
  }

  let { viewport, content }: Props = $props();

  const mode = $derived.by(() => {
    if (viewport.short) return viewport.tier === 'narrow' ? 'bare' : 'side';
    return { wide: 'side', medium: 'center', narrow: 'narrow' }[viewport.tier];
  });

  const orbSize = $derived.by(() => {
    if (mode === 'side') return viewport.short ? Math.floor(viewport.height) : 780;
    if (mode === 'center') return 320;
    if (mode === 'narrow') return 440;
    return 0;
  });
</script>

<div class="launch {mode}" class:short={viewport.short} class:empty={content === undefined}>
  <div class="brand"><Orb size={22} wordmark /></div>
  {#if orbSize > 0}
    <div class="orb"><Orb size={orbSize} /></div>
  {/if}
  <div class="spacer"></div>
  <div class="content">
    {@render content?.()}
  </div>
</div>

<style>
  .launch {
    /* content 열 너비. 넓음 배치의 오브 위치 계산에도 씁니다. */
    --column: 400px;
    position: relative;
    display: flex;
    flex-direction: column;
    height: 100%;
    overflow: hidden;
    background: var(--bg);
    color: var(--text);
    /* 바탕 글자(14px, 줄 높이 1.45). 이름표처럼 줄 높이를 이어받는 글자도 이 높이를 씁니다. */
    font-size: 14px;
    line-height: 1.45;
  }

  .brand,
  .content {
    position: relative;
  }

  /* 머리 표시 줄은 flex 줄입니다. 블록 안의 inline-flex는 줄 상자 높이만큼 커져 중간 구간의 세로 가운데가
     어긋납니다. */
  .brand {
    display: flex;
    align-items: center;
  }

  .spacer {
    flex: 1;
  }

  .content {
    display: flex;
    flex-direction: column;
    gap: var(--space-6);
    width: var(--column);
    max-width: 100%;
  }

  /*
   * 넓음: 오른쪽 가장자리에 걸친 오브. 오브(780px)는 오른쪽으로 140px 넘어가므로 왼쪽 끝은 "너비 − 640px"이고,
   * 낮은 창은 같은 비율(640/780)을 창 높이에 씁니다. 왼쪽 끝은 content 열 오른쪽(여백 + 열 너비)에서 space-6을 띄운
   * 곳보다 왼쪽으로 오지 않습니다. left의 %는 창 너비이고, 낮은 창의 오브 지름(창 높이)은 100vh입니다.
   */
  .side {
    --side-pad: 56px;
    padding: 40px var(--side-pad) 64px;
  }

  .side .orb {
    position: absolute;
    top: 60px;
    left: max(calc(var(--side-pad) + var(--column) + var(--space-6)), calc(100% - 640px));
  }

  .side.short .orb {
    top: 0;
    left: max(
      calc(var(--side-pad) + var(--column) + var(--space-6)),
      calc(100% - 640 / 780 * 100vh)
    );
  }

  /* 중간: 가운데 오브와 그 아래 열. 스플래시처럼 content가 없으면 오브를 세로 가운데에 둡니다. */
  .center {
    align-items: center;
    padding: 32px 32px 48px;
  }

  .center .brand {
    align-self: stretch;
  }

  .center .spacer {
    order: 1;
  }

  .center .orb {
    order: 2;
  }

  .center .content {
    order: 3;
    margin-top: 40px;
  }

  .center.empty .content {
    flex: 1;
  }

  /* content가 있으면 오브와 content 묶음을 세로 가운데에 둡니다. */
  .center:not(.empty)::after {
    content: '';
    flex: 1;
    order: 4;
  }

  /* 좁음: 390px 틀에서 오브는 왼쪽 80px, 위 110px입니다. */
  .narrow,
  .bare {
    padding: 64px var(--space-6) 36px;
  }

  .narrow .orb {
    position: absolute;
    top: 110px;
    left: 80px;
  }
</style>
