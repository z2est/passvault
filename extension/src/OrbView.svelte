<!--
  볼트를 읽을 수 없는 상태의 화면입니다. 오브(104px), 제목, 한 문장, "앱 열기" 하나이거나 버튼이 없습니다. 비밀번호를 받지 않습니다.
-->
<script lang="ts">
  import { Button, Orb, type Messages } from '@passvault/ui';
  import type { Popup } from './lib/popup.svelte';

  interface Props {
    popup: Popup;
    t: Messages['ext'];
  }

  let { popup, t }: Props = $props();

  const copy = $derived(t.orb[popup.orb]);
  // 호스트를 찾지 못하면 열 앱이 없고, 버전이 맞지 않으면 앱을 열어도 풀리지 않아 "앱 열기"를 두지 않습니다.
  const canOpen = $derived(popup.orb !== 'noHost' && popup.orb !== 'version');
</script>

<main>
  <div class="stack">
    <Orb size={104} />
    <div class="words">
      <h1>{copy.title}</h1>
      <p class="sentences">{copy.text}</p>
    </div>
    {#if canOpen}
      <Button type="button" variant="primary" size="desk-lg" onclick={() => void popup.openApp()}>
        {t.openApp}
      </Button>
      {#if popup.launchFailed}
        <p class="failed" role="status">{t.status.launchFailed}</p>
      {/if}
    {/if}
  </div>
</main>

<style>
  /* 글자가 커져 팝업(520px)을 넘으면 이 영역만 스크롤합니다. 넘지 않으면 가운데에 둡니다(margin-block: auto). */
  main {
    display: flex;
    flex: 1 1 auto;
    flex-direction: column;
    min-height: 0;
    padding: var(--space-6);
    overflow-y: auto;
    text-align: center;
  }

  .stack {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 18px;
    margin-block: auto;
  }

  .words {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  h1 {
    margin: 0;
    font-size: 20px;
    font-weight: 600;
    line-height: 28px;
    letter-spacing: -0.01em;
  }

  p {
    margin: 0;
    font-size: 14px;
    line-height: 21px;
    color: var(--text-2);
  }

  /* "앱 열기"가 실패하면 버튼 아래 한 줄입니다(상태 줄 표와 같은 문장, text2 13px). */
  .failed {
    font-size: 13px;
    line-height: 19px;
  }
</style>
