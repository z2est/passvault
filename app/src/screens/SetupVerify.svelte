<!--
  최초 설정 3/3: 무작위 세 단어 확인.

  - 어느 번호를 물을지(verify)와 단어가 맞는지는 Rust가 정합니다. 화면은 번호와 입력만 주고받습니다.
  - 칸에서 초점이 떠날 때, WordSuggest가 단어를 채울 때, Enter를 누를 때 setup_check_word로 확인합니다.
    치는 중에는 확인하지 않습니다("act"처럼 다른 단어의 앞부분인 단어가 있기 때문입니다).
  - WordSuggest: 마지막으로 초점을 받은 칸에서 두 글자 이상 쳤을 때 그 글자로 시작하는 단어를 보여 줍니다. 후보가
    하나면 바로 채우고, 없으면 칸 아래 오류("목록에 없는 단어입니다")로 알립니다. 한 글자에는 단어가 너무 많아
    (a로 시작하는 단어 136개) 묶음을 보여 주지 않습니다.
  - 세 칸이 모두 맞아야 "볼트 만들기"를 누를 수 있습니다(Button 비활성 규칙). 누르면 setup_finish로 볼트를
    저장합니다. 실패하면 버튼 위 Notice로 알립니다.
  - 입력 칸의 글자는 WordSuggest가 값을 바인딩하므로 이 화면의 상태에 둡니다. 화면이 사라지면 함께 버려집니다.
  - 복구 키 재발급(desktop-reissue-verify)도 이 화면을 씁니다. 부르는 쪽이 확인·끝내는 명령, 버튼 이름, 끝내지 못했을
    때의 문구, 순서가 어긋났을 때의 오류 코드, 단계 표시를 넘깁니다.
-->
<script lang="ts">
  import {
    Button,
    Notice,
    TextField,
    WordSuggest,
    lastWord,
    messages,
    type Locale,
  } from '@passvault/ui';
  import { untrack } from 'svelte';
  import { wordsStartingWith } from '../lib/bip39English';
  import { errorCode, type CommandError, type WordCheck } from '../lib/ipc';
  import type { Viewport } from '../lib/viewport.svelte';
  import StepLayout from './StepLayout.svelte';

  interface Props {
    viewport: Viewport;
    locale: Locale;
    /** 물을 번호 셋(setup_recovery_words의 verify)입니다. */
    verify: readonly number[];
    onback: () => void;
    /** position번 단어가 맞는지 묻는 명령입니다. */
    check: (position: number, word: string) => Promise<WordCheck>;
    /** 세 단어를 맞게 입력한 뒤 주요 버튼이 부르는 명령입니다(볼트 저장, 키 교체). */
    finish: () => Promise<void>;
    /** 주요 버튼 이름입니다. */
    action: string;
    /** finish가 실패했을 때 버튼 위 Notice 문구입니다. */
    failed: string;
    /** 확인할 것이 사라졌을 때의 오류 코드입니다(setup_state, rotate_state). 받으면 앞 단계로 돌아갑니다. */
    lost: CommandError['code'];
    /** 단계 표시("3 / 3")입니다. 재발급은 두지 않습니다. */
    step?: { n: number; total: number } | undefined;
  }

  let {
    viewport,
    locale,
    verify,
    onback,
    check: ask,
    finish: send,
    action,
    failed,
    lost,
    step,
  }: Props = $props();

  /** 후보 묶음을 보여 주는 가장 짧은 글자 수입니다. */
  const MIN_SUGGEST = 2;

  const t = $derived(messages[locale]);

  interface Slot {
    position: number;
    value: string;
    /** 마지막 확인 결과입니다. 글자를 고치면 지웁니다. */
    result: WordCheck | undefined;
  }

  // 번호는 이 화면이 만들어질 때 한 번 받습니다(설정을 다시 하면 화면을 새로 만듭니다).
  let slots = $state<Slot[]>(
    untrack(() => verify.map((position) => ({ position, value: '', result: undefined }))),
  );
  /**
   * 마지막으로 초점을 받은 칸입니다. 초점이 떠나도 지우지 않습니다. WebKit은 단추를 눌러도 단추에 초점을 주지
   * 않아(relatedTarget이 없음) 떠날 때 묶음을 지우면 누른 단추가 사라지기 때문입니다.
   */
  let focused = $state<number>();
  let busy = $state(false);
  /** 버튼 위 Notice 하나입니다(한 화면에 하나): 저장 실패나 단어 확인 실패. */
  let notice = $state<'save' | 'check'>();

  const allCorrect = $derived(slots.every((slot) => slot.result === 'correct'));

  function idOf(position: number): string {
    return `pv-word-${position}`;
  }

  /** 칸마다 지금 친 글자로 시작하는 단어입니다. 후보 묶음과 "목록에 없음" 오류가 함께 씁니다. */
  const matches = $derived(slots.map((slot) => wordsStartingWith(lastWord(slot.value))));

  async function check(slot: Slot) {
    const word = slot.value.trim();
    if (word === '') {
      slot.result = undefined;
      return;
    }
    const sent = slot.value;
    let result: WordCheck | undefined;
    try {
      result = await ask(slot.position, word);
    } catch (reason) {
      // 설정이 사라졌으면(setup_state) 이 단어로는 끝낼 수 없으므로 1/3으로 돌아갑니다. 그 밖은 버튼 위
      // Notice로 알립니다.
      if (errorCode(reason) === lost) {
        onback();
        return;
      }
      notice = 'check';
    }
    // 기다리는 동안 글자를 고쳤으면 이 결과를 버립니다.
    if (slot.value === sent) slot.result = result;
  }

  // 글자가 바뀌면(치기, WordSuggest가 채우기) 앞의 결과를 지웁니다. WordSuggest가 단어를 채우면(끝에
  // 띄어쓰기가 붙음) 바로 확인합니다.
  // WORKAROUND: WordSuggest에 고름 알림(onselect)이 없고 채우기는 input 이벤트도 없어 값의 변화로 봅니다.
  // 컴포넌트에 알림이 생기면 이 $effect를 지웁니다.
  let previous = slots.map(() => '');
  $effect(() => {
    slots.forEach((slot, index) => {
      const value = slot.value;
      const before = previous[index] ?? '';
      if (value === before) return;
      previous[index] = value;
      untrack(() => {
        notice = undefined;
        slot.result = undefined;
        if (value.length > before.length && /\S\s$/.test(value)) void check(slot);
      });
    });
  });

  /** 친 글자로 시작하는 단어가 없으면 확인 전에도 오류입니다(WordSuggest 규칙). */
  function errorOf(slot: Slot, found: readonly string[]): string | undefined {
    const typed = lastWord(slot.value) !== '';
    if (
      slot.result === 'not_in_list' ||
      (slot.result === undefined && typed && found.length === 0)
    ) {
      return t.setup.wordNotInList;
    }
    if (slot.result === 'wrong') return t.setup.wordWrong;
    return undefined;
  }

  async function finish() {
    if (!allCorrect || busy) return;
    busy = true;
    notice = undefined;
    try {
      await send();
    } catch {
      notice = 'save';
    } finally {
      busy = false;
    }
  }
</script>

<StepLayout
  {viewport}
  {locale}
  step={step?.n}
  total={step?.total}
  title={t.setup.verifyTitle}
  body={t.setup.verifyBody}
  {onback}
  backDisabled={busy}
>
  {#each slots as slot, index (slot.position)}
    {@const found = matches[index] ?? []}
    {@const error = errorOf(slot, found)}
    <div
      class="word"
      role="presentation"
      onfocusin={() => (focused = slot.position)}
      onfocusout={(event) => {
        // 후보 단추로 옮기는 동안은 칸을 떠난 것이 아닙니다.
        const next = event.relatedTarget;
        if (next instanceof Node && event.currentTarget.contains(next)) return;
        void check(slot);
      }}
      onkeydown={(event) => {
        if (event.key !== 'Enter' || event.isComposing) return;
        event.preventDefault();
        void check(slot);
      }}
    >
      <TextField
        id={idOf(slot.position)}
        label={t.setup.wordLabel(slot.position)}
        mono
        bind:value={slot.value}
        {...error === undefined ? {} : { error }}
        confirmed={slot.result === 'correct'}
      />
      {#if focused === slot.position}
        <WordSuggest
          bind:value={slot.value}
          words={lastWord(slot.value).length >= MIN_SUGGEST ? found : []}
          inputId={idOf(slot.position)}
        />
      {/if}
    </div>
  {/each}
  {#snippet footer()}
    {#if notice !== undefined}
      <Notice role="note" text={notice === 'save' ? failed : t.setup.checkFailed} />
    {/if}
    <Button
      type="button"
      variant="primary"
      size="lg"
      disabled={!allCorrect || busy}
      onclick={() => void finish()}
    >
      {action}
    </Button>
  {/snippet}
</StepLayout>

<style>
  .word {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }
</style>
