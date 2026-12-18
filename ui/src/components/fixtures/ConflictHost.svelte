<!-- 테스트용 조립입니다. 충돌한 SecretRow를 컨트롤러와 함께 놓습니다. -->
<script lang="ts">
  import { RevealController, setReveal } from '../../reveal.svelte';
  import SecretRow from '../SecretRow.svelte';

  let { onpick, oncopy }: { onpick?: (id: string) => void; oncopy?: () => void } = $props();
  setReveal(new RevealController());
</script>

<SecretRow
  id="API_KEY"
  name="API_KEY"
  showLabel="API_KEY 값 보기"
  copyLabel="API_KEY 값 복사"
  conflict={[
    {
      id: 'mac',
      device: 'dev의 MacBook Pro',
      when: '2일 전',
      value: 'sk_live_••••••••4f2a',
      useLabel: 'dev의 MacBook Pro 값 사용',
    },
    {
      id: 'iphone',
      device: 'dev의 iPhone',
      when: '어제',
      value: 'sk_live_••••••••9c71',
      useLabel: 'dev의 iPhone 값 사용',
    },
  ]}
  {onpick}
  {oncopy}
/>
