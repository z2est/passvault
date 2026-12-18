<!--
  마스터 비밀번호 변경.
  지금 비밀번호, 새 비밀번호(강도), 한 번 더 입력, 체크 상자 "유출이 의심됩니다", Notice, 주요 버튼 순서입니다.

  - 꺼짐: password_change(키는 그대로)로 바꾸고 설정으로 돌아가 결과 Notice를 보입니다. Notice의 기기 문장은 연결된
    기기가 없는 동안(동기화 4단계 전) 백업 문장입니다.
  - 켜짐: Notice와 버튼 이름이 바뀌고 rotate_begin(키 교체)으로 시작해 새 24단어와 세 단어 확인으로 이어집니다.
    옛 키 4개면(rotateBlocked) Notice를 막힘 문구로 바꾸고 주요 버튼을 막습니다(복구 키 재발급의 막힘 문구와 같음).
    "기기 동기화" 버튼은 동기화(4단계)가 생길 때 둡니다(누를 곳이 없는 버튼을 두지 않음).
  - 비밀번호 처리는 처음 설정과 같습니다(SetupPassword): 세 칸은 TextField kind="master"이고 값을 상태에 담지 않으며,
    누르면 세 칸을 읽고 곧바로 비운 뒤 명령에 넘깁니다. 강도는 입력을 멈췄을 때 Rust에 묻습니다.
  - 오류: 지금 비밀번호가 틀리면 그 칸 아래(초점은 그 칸), 새 비밀번호 규칙은 처음 설정 표, 저장 실패·파일 바뀜은 주요
    버튼 위 Notice입니다.
-->
<script lang="ts">
  import { Button, Notice, TextField, messages, type Locale } from '@passvault/ui';
  import { tick } from 'svelte';
  import {
    MAX_SECRET_INPUT,
    errorCode,
    type Backend,
    type CommandError,
    type RotateBlocked,
  } from '../../lib/ipc';
  import { NewPassword } from '../../lib/newPassword.svelte';
  import type { Viewport } from '../../lib/viewport.svelte';
  import StepLayout from '../StepLayout.svelte';

  interface Props {
    backend: Backend;
    viewport: Viewport;
    locale: Locale;
    /** 옛 키 4개라 키 교체를 할 수 없습니다. */
    /** 옛 키 4개로 키 교체가 막힌 까닭입니다(막히지 않았으면 null). */
    blocked: RotateBlocked | null;
    onback: () => void;
    /** 키는 그대로 비밀번호만 바꿨습니다. */
    onchanged: () => void;
    /** "유출이 의심됩니다": 키 교체를 시작했습니다(새 24단어로). */
    onrotate: () => void;
  }

  let { backend, viewport, locale, blocked, onback, onchanged, onrotate }: Props = $props();

  const t = $derived(messages[locale]);

  type Name = 'current' | 'password' | 'confirm';

  let form: HTMLFormElement;
  let leaked = $state(false);
  let busy = $state(false);
  /** 지금 비밀번호가 틀림(그 칸 아래). 그 칸을 고치면 지웁니다. */
  let wrongCurrent = $state(false);
  /** 새 비밀번호 규칙(그 칸 아래)이나 저장 실패(주요 버튼 위). 새 비밀번호 칸을 고치면 지웁니다. */
  let error = $state<CommandError['code'] | 'unknown'>();
  /** rotate_begin이 옛 키 4개로 거부했습니다(설정을 연 뒤 바뀐 경우). */
  let refused = $state(false);

  function input(name: Name): HTMLInputElement | undefined {
    const field = form.elements.namedItem(name);
    return field instanceof HTMLInputElement ? field : undefined;
  }

  /** 칸의 값을 그 자리에서 읽습니다. 돌려준 값을 상태에 담지 않습니다. */
  function read(name: Name): string {
    return input(name)?.value ?? '';
  }

  const pair = new NewPassword(
    (password) => backend.setupPasswordStrength(password),
    read,
    () => (error = 'password_too_long'),
  );

  function oninput(event: Event) {
    const name = (event.target as HTMLInputElement | null)?.name;
    if (name === 'leaked') return;
    if (name === 'current') {
      wrongCurrent = false;
      return;
    }
    error = undefined;
    pair.compare();
    if (name === 'password') pair.changed();
  }

  function onfocusout(event: FocusEvent) {
    if ((event.target as HTMLInputElement | null)?.name === 'confirm') pair.confirmLeft();
  }

  /** 막혔으면 그 까닭입니다. 시작할 때 거부됐는데 까닭을 모르면 동기화 안내입니다. */
  const stopped = $derived<RotateBlocked | null>(
    leaked ? (blocked ?? (refused ? 'sync' : null)) : null,
  );
  const ready = $derived(pair.acceptable && pair.same && !busy && stopped === null);

  function onkeydown(event: KeyboardEvent) {
    if (event.key !== 'Enter' || event.isComposing) return;
    if ((event.target as HTMLInputElement | null)?.type === 'checkbox') return;
    event.preventDefault();
    void submit();
  }

  async function submit() {
    if (busy || stopped !== null) return;
    if (!(await pair.settle()) || busy || stopped !== null) return;
    const current = read('current');
    const password = read('password');
    const confirm = read('confirm');
    for (const name of ['current', 'password', 'confirm'] as const) {
      const field = input(name);
      if (field !== undefined) field.value = '';
    }
    pair.reset();
    error = undefined;
    if (current.length > MAX_SECRET_INPUT) {
      wrongCurrent = true;
      return;
    }
    busy = true;
    try {
      if (leaked) {
        await backend.rotateBegin(current, password, confirm);
        onrotate();
      } else {
        await backend.passwordChange(current, password, confirm);
        onchanged();
      }
    } catch (reason) {
      const code = errorCode(reason) ?? 'unknown';
      if (code === 'unlock_failed') {
        wrongCurrent = true;
        await tick();
        input('current')?.focus();
      } else if (code === 'rotate_blocked') {
        refused = true;
      } else {
        error = code;
      }
    } finally {
      busy = false;
    }
  }

  $effect(() => () => pair.stop());

  const passwordError = $derived.by(() => {
    switch (error) {
      case 'password_weak':
        return t.setup.passwordHint;
      case 'password_unassigned':
        return t.setup.passwordUnassigned;
      case 'password_too_long':
        return t.setup.passwordTooLong;
      default:
        return undefined;
    }
  });
  const confirmError = $derived(
    error === 'password_mismatch' || pair.showMismatch ? t.setup.confirmMismatch : undefined,
  );
  /** 주요 버튼 위 Notice입니다(저장 실패, 파일 바뀜, 키 교체 시작 실패). */
  const failure = $derived.by(() => {
    if (error === undefined || passwordError !== undefined || error === 'password_mismatch') {
      return undefined;
    }
    if (error === 'vault_changed') return t.settings.vaultChanged;
    return leaked ? t.settings.rotateFailed : t.settings.vaultSaveFailed;
  });
  const notice = $derived(
    stopped !== null
      ? t.settings.blocked[stopped]
      : leaked
        ? t.settings.leakedNotice
        : t.settings.changeNotice,
  );
</script>

<StepLayout
  {viewport}
  {locale}
  title={t.settings.changeTitle}
  body={t.settings.changeBody}
  {onback}
  backDisabled={busy}
>
  <div role="presentation" {onkeydown}>
    <form class="fields" bind:this={form} {oninput} {onfocusout}>
      <TextField
        kind="master"
        id="pv-cur-pw"
        name="current"
        label={t.settings.currentLabel}
        {...wrongCurrent ? { error: t.settings.wrongPassword } : {}}
      />
      <TextField
        kind="master"
        id="pv-chg-pw"
        name="password"
        label={t.settings.newLabel}
        {...passwordError === undefined ? {} : { error: passwordError }}
        {...pair.level === 0 ? {} : { strength: pair.level }}
      />
      <TextField
        kind="master"
        id="pv-chg-pw2"
        name="confirm"
        label={t.setup.confirmLabel}
        confirmedText={t.setup.confirmMatch}
        {...confirmError === undefined ? {} : { error: confirmError }}
        confirmed={pair.same}
      />
      <label class="check">
        <input type="checkbox" name="leaked" bind:checked={leaked} disabled={busy} />
        <span>{t.settings.leaked}</span>
      </label>
      <Notice role="note" text={notice} />
    </form>
  </div>
  {#snippet footer()}
    {#if failure !== undefined}
      <Notice role="note" text={failure} />
    {/if}
    <Button
      type="button"
      variant="primary"
      size="lg"
      disabled={!ready}
      onclick={() => void submit()}
    >
      {leaked ? t.settings.leakedAction : t.settings.changeAction}
    </Button>
  {/snippet}
</StepLayout>

<style>
  .fields {
    display: flex;
    flex-direction: column;
    gap: var(--space-5);
  }

  .check {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    min-height: var(--touch-min);
    padding: 0 2px;
    font-size: 15px;
    cursor: pointer;
  }

  .check input {
    flex: 0 0 18px;
    width: 18px;
    height: 18px;
    margin: 0;
    accent-color: var(--primary);
  }
</style>
