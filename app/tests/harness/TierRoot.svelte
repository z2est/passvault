<!--
  테스트 전용: 구간 전환 시험용 루트입니다. App.svelte와 같은 방식으로 앱 루트의 크기를 재서 구간을 넘기고
  (Viewport, setTier), 상태가 있는 컴포넌트를 둡니다: 입력 값(TextField), 선택(RadioRow, SegmentedControl,
  CheckRow, Switch), 열린 대화상자(Dialog와 그 안의 입력 칸). 창 너비를 바꿔 구간이 넘어가도 이 상태가
  남는지 tier.pw.ts가 봅니다.
-->
<script lang="ts">
  import {
    CheckRow,
    Dialog,
    RadioRow,
    SegmentedControl,
    Switch,
    TextField,
    setLocale,
    setTier,
  } from '@passvault/ui';
  import { Button } from '@passvault/ui';
  import { Viewport } from '../../src/lib/viewport.svelte';

  setLocale(() => 'ko');
  const viewport = new Viewport();
  setTier(() => viewport.tier);

  let root: HTMLDivElement;
  $effect(() => viewport.observe(root));

  let name = $state('');
  let sync = $state<'now' | 'later'>('now');
  let density = $state<'list' | 'card'>('list');
  let checked = $state(false);
  let on = $state(false);
  let open = $state(false);
  let dialogText = $state('');
</script>

<!-- 구간은 이 루트의 내용 상자 너비로 정하므로 여백은 안쪽 상자(.page)에 둡니다(App.svelte의 .app처럼 여백 없음). -->
<div class="root" bind:this={root} data-tier={viewport.tier}>
  <div class="page">
    <TextField id="item-name" label="항목 이름" bind:value={name} />
    <RadioRow
      label="동기화 시점"
      options={[
        { value: 'now', title: '바로', description: '바꾼 뒤 곧바로 맞춥니다' },
        { value: 'later', title: '나중에', description: '잠글 때 맞춥니다' },
      ]}
      bind:value={sync}
    />
    <SegmentedControl
      label="보기 방식"
      options={[
        { value: 'list', label: '목록' },
        { value: 'card', label: '카드' },
      ]}
      bind:value={density}
    />
    <CheckRow kind="login" title="GitHub" state="최근 수정" bind:checked />
    <Switch label="자동 잠금" bind:checked={on} />
    <Button type="button" variant="secondary" size="desk" onclick={() => (open = true)}>
      대화상자 열기
    </Button>

    {#if open}
      <Dialog
        aria-labelledby="tier-dialog-title"
        title="새 비밀번호"
        kind="input"
        secondary={{ label: '취소', onclick: () => (open = false) }}
        primary={{ label: '저장', onclick: () => (open = false) }}
        onclose={() => (open = false)}
      >
        <TextField id="dialog-input" label="비밀번호" bind:value={dialogText} />
      </Dialog>
    {/if}
  </div>
</div>

<style>
  .root {
    height: 100%;
    overflow: auto;
    background: var(--bg);
    color: var(--text);
  }

  .page {
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    padding: var(--space-6);
  }
</style>
