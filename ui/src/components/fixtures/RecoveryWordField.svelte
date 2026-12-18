<!--
  테스트용 조립입니다. 복구 키 칸(TextField)과 WordSuggest를 소비자처럼 이어 붙입니다.
  단어 목록은 테스트용 몇 개뿐이고, 실제 목록과 후보 계산은 화면을 만들 때 소비자가 둡니다.
-->
<script lang="ts">
  import { untrack } from 'svelte';
  import { setLocale } from '../../i18n/context';
  import type { Locale } from '../../i18n/index';
  import TextField from '../TextField.svelte';
  import WordSuggest, { lastWord } from '../WordSuggest.svelte';

  let { locale = 'ko', value = '' }: { locale?: Locale; value?: string } = $props();

  setLocale(() => locale);

  const LIST = ['able', 'access', 'accident', 'account', 'accuse', 'zoo'];
  // 처음 값만 씁니다. 그 뒤로는 칸이 값을 가집니다.
  let text = $state(untrack(() => value));
  const typed = $derived(lastWord(text));
  const words = $derived(typed === '' ? [] : LIST.filter((word) => word.startsWith(typed)));
</script>

<TextField id="words" label="복구 키" mono bind:value={text} />
<WordSuggest bind:value={text} {words} inputId="words" />
