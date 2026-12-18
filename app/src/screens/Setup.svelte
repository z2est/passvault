<!--
  최초 설정 세 단계를 잇습니다.
  1/3 비밀번호 → 2/3 24단어 → 3/3 세 단어 확인 → 볼트 저장. 볼트는 마지막 단계에서야 디스크에 씁니다.

  "이전": 1/3은 시작 화면으로 가며 setup_cancel을 부릅니다(만드는 중 화면을 떠나도 키가 남지 않게). 2/3·3/3은 단어를 다시 보여 줄 수 없으므로("이 화면을 닫으면 다시 볼 수
  없습니다") 만들던 볼트를 버리고(setup_cancel) 1/3으로 돌아갑니다. 다시 "다음"을 누르면 새 복구 키가 생깁니다.
-->
<script lang="ts">
  import { messages, type Locale } from '@passvault/ui';
  import type { AppStatus, Backend } from '../lib/ipc';
  import type { Viewport } from '../lib/viewport.svelte';
  import SetupPassword from './SetupPassword.svelte';
  import SetupRecovery from './SetupRecovery.svelte';
  import SetupVerify from './SetupVerify.svelte';

  interface Props {
    backend: Backend;
    viewport: Viewport;
    locale: Locale;
    /** 1/3의 "이전"입니다. 시작 화면으로 갑니다. */
    onexit: () => void;
    /** 볼트를 저장했습니다. */
    ondone: (status: AppStatus) => void;
  }

  let { backend, viewport, locale, onexit, ondone }: Props = $props();

  const t = $derived(messages[locale]);

  type Step = { n: 1 } | { n: 2 } | { n: 3; verify: number[] };
  let step = $state<Step>({ n: 1 });

  /** 1/3에서 시작 화면으로 떠납니다. 돌고 있는 setup_begin이 있으면 그 결과도 버리게 합니다. */
  function exit() {
    backend.setupCancel().catch(() => undefined);
    onexit();
  }

  function restart() {
    step = { n: 1 };
    // 설정이 없어도 성공합니다. 실패해도 다음 setup_begin이 앞의 설정을 바꿉니다.
    backend.setupCancel().catch(() => undefined);
  }
</script>

{#if step.n === 1}
  <SetupPassword {backend} {viewport} {locale} onback={exit} onnext={() => (step = { n: 2 })} />
{:else if step.n === 2}
  <SetupRecovery
    {viewport}
    {locale}
    onback={restart}
    onfail={restart}
    onnext={(verify) => (step = { n: 3, verify })}
    words={() => backend.setupRecoveryWords()}
    title={t.setup.recoveryTitle}
    body={t.setup.recoveryBody}
    step={{ n: 2, total: 3 }}
  />
{:else}
  <SetupVerify
    {viewport}
    {locale}
    verify={step.verify}
    onback={restart}
    check={(position, word) => backend.setupCheckWord(position, word)}
    finish={async () => ondone(await backend.setupFinish())}
    action={t.setup.createVault}
    failed={t.setup.saveFailed}
    lost="setup_state"
    step={{ n: 3, total: 3 }}
  />
{/if}
