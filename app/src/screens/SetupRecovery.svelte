<!--
  최초 설정 2/3: 복구 키 24단어 보여 주기.

  - 단어는 setup_recovery_words로 한 번만 받습니다(비밀값을 화면에 돌려주는 두 번째 예외).
  - 단어 배열은 이 컴포넌트 안에만 두고 스토어에 담지 않습니다. 반응형 프록시를 만들지 않도록 $state.raw로
    받은 배열 그대로 두고, 이 화면을 떠나면(컴포넌트가 사라지면) 배열을 비웁니다. 다시 보여 주지 않습니다.
  - 복사·저장 버튼이 없습니다. 종이에 적어 보관하라는 안내는 Notice입니다.
  - 물을 번호(verify)는 비밀이 아니므로 다음 단계로 넘깁니다.
  - 복구 키 재발급(desktop-reissue-words)도 이 화면을 씁니다. 부르는 쪽이 단어를 받는 명령(setup_recovery_words,
    rotate_recovery_words), 제목·본문, 단계 표시를 넘깁니다.
-->
<script lang="ts">
  import { Button, Notice, RecoveryWords, messages, type Locale } from '@passvault/ui';
  import { onMount } from 'svelte';
  import type { RecoveryWordsResult } from '../lib/ipc';
  import type { Viewport } from '../lib/viewport.svelte';
  import StepLayout from './StepLayout.svelte';

  interface Props {
    viewport: Viewport;
    locale: Locale;
    onback: () => void;
    /** "적어 두었습니다". 3단어 확인에서 물을 번호를 넘깁니다. */
    onnext: (verify: number[]) => void;
    /** 단어를 받지 못했습니다(이미 받음 등). 설정을 처음부터 다시 합니다. */
    onfail: () => void;
    /** 단어를 한 번 받는 명령입니다. */
    words: () => Promise<RecoveryWordsResult>;
    title: string;
    body: string;
    /** 단계 표시("2 / 3")입니다. 재발급은 두지 않습니다. */
    step?: { n: number; total: number } | undefined;
  }

  let {
    viewport,
    locale,
    onback,
    onnext,
    onfail,
    words: fetch,
    title,
    body,
    step,
  }: Props = $props();

  const t = $derived(messages[locale]);

  let words = $state.raw<string[]>([]);
  let verify: number[] = [];

  /** 받은 배열을 제자리에서 비웁니다. JS 문자열 자체는 지울 수 없습니다. */
  function wipe(list: string[]) {
    list.fill('');
    list.length = 0;
  }

  onMount(() => {
    let alive = true;
    fetch().then(
      (result) => {
        if (alive) {
          words = result.words;
          verify = result.verify;
        } else {
          wipe(result.words);
        }
      },
      () => {
        if (alive) onfail();
      },
    );
    // 이 화면을 떠나면(컴포넌트가 사라지면) 단어를 비웁니다.
    return () => {
      alive = false;
      wipe(words);
    };
  });
</script>

<StepLayout {viewport} {locale} step={step?.n} total={step?.total} {title} {body} {onback}>
  {#if words.length > 0}
    <RecoveryWords {words} />
  {/if}
  <Notice role="note" text={t.setup.recoveryNotice} />
  {#snippet footer()}
    <Button
      type="button"
      variant="primary"
      size="lg"
      disabled={words.length === 0}
      onclick={() => onnext(verify)}
    >
      {t.setup.recoveryDone}
    </Button>
  {/snippet}
</StepLayout>
