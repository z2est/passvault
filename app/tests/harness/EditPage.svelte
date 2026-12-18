<!--
  테스트 전용: 편집 화면을 상세 영역 크기(760×900)에 넓음 구간으로 그립니다. 가짜 백엔드를 끼우고(보기·저장은 하지
  않음), 수정 시각의 "지금"은 FAKE_NOW입니다.
-->
<script lang="ts">
  import { messages, setLocale, setTier, type Locale } from '@passvault/ui';
  import Edit from '../../src/screens/main/Edit.svelte';
  import { createFakeBackend } from '../support/fakeBackend';
  import { FAKE_NOW } from '../support/fakeVault';
  import { editDetail, type EditCase } from './editCases';

  interface Props {
    locale: Locale;
    editCase: EditCase;
  }

  let { locale, editCase }: Props = $props();

  setLocale(() => locale);
  setTier(() => 'wide');
  // svelte-ignore state_referenced_locally
  const backend = createFakeBackend({ appStatus: 'unlocked', locale });
  // svelte-ignore state_referenced_locally
  const detail = editDetail(editCase, locale);
</script>

<div class="page">
  <Edit
    t={messages[locale]}
    {backend}
    {detail}
    now={FAKE_NOW}
    onsaved={() => undefined}
    oncancel={() => undefined}
    ondelete={() => undefined}
    onexport={() => undefined}
  />
</div>

<style>
  .page {
    display: flex;
    flex-direction: column;
    min-height: 100vh;
  }

  .page > :global(*) {
    flex: 1;
  }
</style>
