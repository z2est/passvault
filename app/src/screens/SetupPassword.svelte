<!--
  최초 설정 1/3: 마스터 비밀번호 만들기.
  복구 키로 연 뒤의 새 비밀번호(복구 키 화면 다음 단계)도 이 화면을 씁니다. 그 단계는 같은 문구와
  배치에 "1 / 3"만 빼고(step 없음), 넘기는 명령(submit)과 그 명령의 오류 문구(failure)만 바꿉니다.

  비밀번호 처리:
  - 두 칸은 TextField kind="master"입니다. 항상 type=password이고 "보기"가 없으며 값을 바인딩하지 않습니다.
  - 값은 Svelte 상태·스토어·로그에 담지 않습니다. 필요할 때 폼에서 그 자리에서 읽어 지역 변수로만 씁니다.
    상태에는 강도 단계, 받아들일 수 있는지, 두 칸이 같은지(참·거짓), 오류 코드만 둡니다.
  - 강도: 입력을 잠깐 멈추면 칸의 값을 읽어 setup_password_strength에 넘기고 점수만(lib/newPassword.svelte.ts)
    받습니다. zxcvbn은 Rust에만 있습니다(JS 패키지 없음).
  - "다음"을 누르면 두 값을 읽고 곧바로 두 칸을 비운 뒤 setup_begin에 넘깁니다. 받아들일지는 Rust가 다시 정합니다.

  두 칸이 다름은 둘째 칸에서 초점이 떠날 때 오류로 알립니다(TextField 오류 규칙).
  만드는 중에는 "다음"을 비활성으로 둡니다(Button 비활성 규칙).
-->
<script lang="ts">
  import { Button, TextField, messages, type Locale } from '@passvault/ui';
  import { errorCode, type Backend, type CommandError } from '../lib/ipc';
  import { NewPassword, type PasswordField } from '../lib/newPassword.svelte';
  import type { Viewport } from '../lib/viewport.svelte';
  import StepLayout from './StepLayout.svelte';

  interface Props {
    backend: Backend;
    viewport: Viewport;
    locale: Locale;
    onback: () => void;
    /** submit이 끝났습니다(처음 설정은 setup_begin으로 볼트 키와 복구 키가 생김). */
    onnext: () => void;
    /** 단계 번호입니다. 기본은 처음 설정의 1/3이고, null이면 "1 / 3"을 두지 않습니다. */
    step?: { n: number; total: number } | null;
    /** 두 칸의 값을 넘기는 명령입니다. 기본은 setup_begin입니다. */
    submit?: ((password: string, confirm: string) => Promise<void>) | undefined;
    /** submit의 오류 가운데 이 화면이 따로 알릴 문구입니다. undefined면 기본 문구(createFailed)입니다. */
    failure?: ((code: CommandError['code'] | 'unknown') => string | undefined) | undefined;
  }

  let {
    backend,
    viewport,
    locale,
    onback,
    onnext,
    step = { n: 1, total: 3 },
    submit: send = (password, confirm) => backend.setupBegin(password, confirm),
    failure = () => undefined,
  }: Props = $props();

  const t = $derived(messages[locale]);

  let form: HTMLFormElement;
  let error = $state<CommandError['code'] | 'unknown'>();
  let busy = $state(false);

  /** 칸의 값을 그 자리에서 읽습니다. 돌려준 값을 상태에 담지 않습니다. */
  function read(name: PasswordField): string {
    const field = form.elements.namedItem(name);
    return field instanceof HTMLInputElement ? field.value : '';
  }

  const pair = new NewPassword(
    (password) => backend.setupPasswordStrength(password),
    read,
    () => (error = 'password_too_long'),
  );

  function clear() {
    for (const name of ['password', 'confirm'] as const) {
      const field = form.elements.namedItem(name);
      if (field instanceof HTMLInputElement) field.value = '';
    }
  }

  function oninput(event: Event) {
    error = undefined;
    pair.compare();
    if ((event.target as HTMLInputElement | null)?.name === 'password') pair.changed();
  }

  function onfocusout(event: FocusEvent) {
    if ((event.target as HTMLInputElement | null)?.name === 'confirm') pair.confirmLeft();
  }

  const ready = $derived(pair.acceptable && pair.same && !busy);

  /** 두 칸이 있는 폼은 제출 버튼이 없으면 Enter로 제출되지 않으므로 직접 받습니다. */
  function onkeydown(event: KeyboardEvent) {
    if (event.key !== 'Enter' || event.isComposing) return;
    event.preventDefault();
    void submit();
  }

  async function submit() {
    if (busy) return;
    if (!(await pair.settle()) || busy) return;
    const password = read('password');
    const confirm = read('confirm');
    clear();
    pair.reset();
    busy = true;
    try {
      await send(password, confirm);
      onnext();
    } catch (reason) {
      error = errorCode(reason) ?? 'unknown';
    } finally {
      busy = false;
    }
  }

  $effect(() => () => pair.stop());

  // 오류는 고칠 칸 아래에 적습니다. 다름은 둘째 칸, 나머지는 첫 칸입니다.
  const passwordError = $derived.by(() => {
    switch (error) {
      case undefined:
      case 'password_mismatch':
        return undefined;
      case 'password_weak':
        return t.setup.passwordHint;
      case 'password_unassigned':
        return t.setup.passwordUnassigned;
      case 'password_too_long':
        return t.setup.passwordTooLong;
      default:
        return failure(error) ?? t.setup.createFailed;
    }
  });
  const confirmError = $derived(
    error === 'password_mismatch' || pair.showMismatch ? t.setup.confirmMismatch : undefined,
  );
</script>

<StepLayout
  {viewport}
  {locale}
  step={step?.n}
  total={step?.total}
  title={t.setup.passwordTitle}
  body={t.setup.passwordBody}
  {onback}
  backDisabled={busy}
>
  <!-- Enter는 칸에서 올라오는 키를 받습니다(폼에 제출 버튼이 없어 브라우저가 제출하지 않음). -->
  <div role="presentation" {onkeydown}>
    <form class="fields" bind:this={form} {oninput} {onfocusout}>
      <TextField
        kind="master"
        id="pv-new-pw"
        name="password"
        label={t.setup.passwordLabel}
        hint={t.setup.passwordHint}
        {...passwordError === undefined ? {} : { error: passwordError }}
        {...pair.level === 0 ? {} : { strength: pair.level }}
      />
      <TextField
        kind="master"
        id="pv-new-pw2"
        name="confirm"
        label={t.setup.confirmLabel}
        confirmedText={t.setup.confirmMatch}
        {...confirmError === undefined ? {} : { error: confirmError }}
        confirmed={pair.same}
      />
    </form>
  </div>
  {#snippet footer()}
    <Button
      type="button"
      variant="primary"
      size="lg"
      disabled={!ready}
      onclick={() => void submit()}
    >
      {t.setup.next}
    </Button>
  {/snippet}
</StepLayout>

<style>
  .fields {
    display: flex;
    flex-direction: column;
    gap: var(--space-5);
  }
</style>
