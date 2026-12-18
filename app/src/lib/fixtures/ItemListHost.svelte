<!-- 테스트 전용: ItemList에 언어 context를 씌웁니다(루트 App의 setLocale 대신). -->
<script lang="ts">
  import { setLocale, type Locale } from '@passvault/ui';
  import type { ComponentProps } from 'svelte';
  import ItemList from '../../screens/main/ItemList.svelte';

  let { locale, ...rest }: { locale: Locale } & ComponentProps<typeof ItemList> = $props();
  setLocale(() => locale);
</script>

<ItemList {...rest} />
