<!--
  테스트용 조립입니다. Dialog를 여는 버튼을 두어 닫을 때 초점이 돌아오는 곳을 확인합니다.
-->
<script lang="ts">
  import Dialog from '../Dialog.svelte';
  import TextField from '../TextField.svelte';

  let {
    kind,
    onrun,
    oncancel,
  }: {
    kind: 'confirm' | 'delete' | 'risk' | 'input';
    onrun?: () => void;
    oncancel?: () => void;
  } = $props();

  let open = $state(false);

  function close() {
    open = false;
  }
</script>

<button type="button" onclick={() => (open = true)}>열기</button>
<button type="button">다른 버튼</button>

{#if open}
  <Dialog
    aria-labelledby="dlg-title"
    title="GitHub 항목을 삭제하시겠습니까?"
    body="다음 동기화 때 다른 기기에서도 삭제됩니다."
    {kind}
    secondary={{
      label: '왼쪽',
      onclick: () => {
        oncancel?.();
        close();
      },
    }}
    primary={{
      label: '오른쪽',
      onclick: () => {
        onrun?.();
        close();
      },
    }}
    onclose={close}
  >
    {#if kind === 'input'}
      <TextField id="pw" label="새 비밀번호" kind="secret" revealLabel="비밀번호 보기" />
    {/if}
  </Dialog>
{/if}
