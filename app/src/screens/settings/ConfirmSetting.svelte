<!--
  보안 설정을 약하게 바꿀 때의 본인 확인 대화상자입니다. 시간 고르기(SettingChoice)와 브라우저 확장 묶음(Extension)이 함께 씁니다.

  - 제목은 바꾸는 내용마다 다르고 본문은 한 줄로 같습니다. "변경"을 누르면 칸을 그 자리에서 읽고 곧바로 비운 뒤
    apply에 넘깁니다(상태에 담지 않음).
  - 확인하는 동안 "변경"만 비활성입니다. 비밀번호가 틀리면(unlock_failed, password_too_long) 칸 아래 오류를 적고
    초점을 칸에 둡니다. 그 밖의 오류는 onfail로 넘기고, 부른 쪽이 대화상자를 닫습니다.
  - 취소(버튼, Esc)는 확인 중이 아니면 oncancel입니다.
-->
<script lang="ts">
  import { Dialog, TextField, messages, type Locale } from '@passvault/ui';
  import { tick } from 'svelte';
  import { MAX_SECRET_INPUT, errorCode } from '../../lib/ipc';

  interface Props {
    locale: Locale;
    title: string;
    /** 확인한 비밀번호로 적용합니다. 성공하면 부른 쪽이 대화상자를 닫습니다. */
    apply: (password: string) => Promise<void>;
    oncancel: () => void;
    /** 비밀번호 밖의 이유로 적용하지 못했습니다(저장 실패 등). */
    onfail: () => void;
  }

  let { locale, title, apply, oncancel, onfail }: Props = $props();

  const t = $derived(messages[locale]);
  const titleId = $props.id();
  let field = $state<HTMLFormElement>();
  let wrong = $state(false);
  let busy = $state(false);

  async function send(password: string) {
    busy = true;
    try {
      await apply(password);
    } catch (reason) {
      const code = errorCode(reason);
      if (code === 'unlock_failed' || code === 'password_too_long') {
        wrong = true;
        await tick();
        field?.querySelector('input')?.focus();
      } else {
        onfail();
      }
    } finally {
      busy = false;
    }
  }

  /** 칸의 값을 읽고 곧바로 비웁니다. */
  function confirm() {
    if (busy) return;
    const input = field?.elements.namedItem('password');
    if (!(input instanceof HTMLInputElement)) return;
    const password = input.value;
    input.value = '';
    if (password === '') return;
    if (password.length > MAX_SECRET_INPUT) {
      wrong = true;
      return;
    }
    void send(password);
  }

  function cancel() {
    if (!busy) oncancel();
  }
</script>

<Dialog
  aria-labelledby={titleId}
  kind="input"
  {title}
  body={t.settings.confirmBody}
  secondary={{ label: t.action.cancel, onclick: cancel }}
  primary={{ label: t.settings.apply, onclick: confirm, disabled: busy }}
  onclose={cancel}
>
  <form
    bind:this={field}
    class="field"
    onsubmit={(event) => {
      event.preventDefault();
      confirm();
    }}
  >
    <TextField
      kind="master"
      size="desk"
      id="pv-confirm-setting"
      name="password"
      label={t.settings.passwordLabel}
      {...wrong ? { error: t.settings.wrongPassword } : {}}
    />
  </form>
</Dialog>

<style>
  .field {
    /* 본문과 칸 사이는 Dialog의 내용 간격(space-2)에 더해 16px가 되게 합니다. */
    margin-top: var(--space-2);
  }
</style>
