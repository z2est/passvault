<!--
  테스트용 조립입니다. 화면이 하는 일을 흉내 냅니다: RevealController를 만들어 setReveal하고,
  보기를 누르면 값을 받아 두었다가(Rust를 대신해 고정 문자열) 칸이 다시 가려지면 버립니다.
-->
<script lang="ts">
  import { onDestroy } from 'svelte';
  import { RevealController, setReveal } from '../../reveal.svelte';
  import DetailField from '../DetailField.svelte';
  import SecretRow from '../SecretRow.svelte';

  let { recording = false, oncopy }: { recording?: boolean; oncopy?: (name: string) => void } =
    $props();

  const SECRETS: Record<string, string> = {
    DATABASE_URL: 'postgres://user:hunter2-A@db.example.com/app',
    JWT_SECRET: 'jwt-secret-value-B',
    password: 'pa55-word-C',
  };

  let values = $state<Record<string, string | undefined>>({});
  const reveal = new RevealController((key) => {
    values[key] = undefined;
  });
  setReveal(reveal);
  onDestroy(() => reveal.destroy());

  const show = (key: string) => () => {
    values[key] = SECRETS[key] ?? '';
  };
</script>

{#each ['DATABASE_URL', 'JWT_SECRET'] as name (name)}
  <SecretRow
    id={name}
    {name}
    value={values[name]}
    showLabel="{name} 값 보기"
    copyLabel="{name} 값 복사"
    {recording}
    onshow={show(name)}
    oncopy={() => oncopy?.(name)}
  />
{/each}
<DetailField
  id="password"
  secret
  label="비밀번호"
  value={values['password']}
  show={{ label: '비밀번호 보기' }}
  copy={{ label: '비밀번호 복사', oncopy: () => oncopy?.('password') }}
  {recording}
  onshow={show('password')}
/>
<DetailField id="user" label="아이디" value="dev@example.com" copy={{ label: '아이디 복사' }} />
<DetailField id="tags" label="태그" value="#work #infra" />
