<!--
  복구 키를 입력할 때 지금 치고 있는 글자로 시작하는 단어를 보여 주는 단추 묶음입니다.

  소비자는 입력 칸의 값(value)과, 그 마지막 단어로 시작하는 후보(words)를 넘깁니다. 단어 목록과
  후보 계산은 소비자가 합니다. 단추를 누르면 마지막 단어를 그 단어로 바꾸고 띄어쓰기를 붙인 뒤
  입력 칸(inputId)으로 초점을 돌려줍니다. 후보가 하나만 남으면 묶음을 보여 주지 않고 바로 채웁니다.
  바로 채우는 것은 글자를 더 쳤을 때만입니다. 지울 때 다시 채우면 지울 수 없게 되기 때문입니다.
  후보가 없을 때의 안내는 TextField의 오류 문구로 소비자가 적습니다.
-->
<script lang="ts" module>
  /** 입력 칸 값에서 지금 치고 있는 마지막 단어입니다. 소비자가 후보를 고를 때도 씁니다. */
  export function lastWord(value: string): string {
    return /\S*$/.exec(value)?.[0] ?? '';
  }
</script>

<script lang="ts">
  import { untrack } from 'svelte';
  import { useMessages } from '../i18n/context';

  interface Props {
    /** 입력 칸의 전체 값입니다. */
    value: string;
    /** 마지막 단어로 시작하는 단어 목록의 단어들입니다. */
    words: readonly string[];
    /** 단어를 고른 뒤 초점을 돌려줄 입력 칸의 id입니다. */
    inputId: string;
  }

  let { value = $bindable(), words, inputId }: Props = $props();

  const t = useMessages();
  const headingId = $props.id();
  const typed = $derived(lastWord(value));

  function fill(word: string) {
    value = value.replace(/\S*$/, `${word} `);
  }

  function pick(word: string) {
    fill(word);
    document.getElementById(inputId)?.focus();
  }

  let previous = untrack(() => value);
  $effect(() => {
    const grew = value.length > previous.length;
    previous = value;
    const only = words.length === 1 ? words[0] : undefined;
    if (grew && typed !== '' && only !== undefined) fill(only);
  });
</script>

{#if typed !== '' && words.length > 1}
  <div class="suggest">
    <span class="heading" id={headingId}>{t().field.suggestions(typed)}</span>
    <div role="group" aria-labelledby={headingId}>
      {#each words as word (word)}
        <button type="button" aria-controls={inputId} onclick={() => pick(word)}>{word}</button>
      {/each}
    </div>
  </div>
{/if}

<style>
  .suggest {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  .heading {
    font-size: 13px;
    font-weight: 500;
    color: var(--text-2);
  }

  [role='group'] {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }

  button {
    min-height: var(--touch-min);
    padding: 0 14px;
    border: 1px solid var(--line-3);
    border-radius: var(--radius-lg);
    background: var(--raised);
    font-family: var(--font-mono);
    font-size: 14px;
    color: var(--text);
    cursor: pointer;
  }
</style>
