<!--
  복구 키 재발급의 첫 화면.
  마스터 비밀번호를 다시 받고 rotate_begin(키 교체, 새 비밀번호 없음)을 부릅니다. 새 키는 세 단어 확인을 마친 뒤에야
  디스크에 쓰므로 그 전에 나가면 이전 복구 키가 그대로입니다(Notice가 먼저 알림).

  - 옛 키 4개면(rotateBlocked) Notice를 막힘 문구로 바꾸고 주요 버튼을 막습니다. 여러 기기 볼트는 동기화 안내,
    혼자 쓰는 볼트는 첨부 안내입니다. "기기 동기화" 버튼은 동기화(4단계)가
    생길 때 둡니다.
  - 비밀번호가 틀리면 칸을 비우고 칸 아래 오류(초점은 칸), 그 밖의 시작 실패는 주요 버튼 위 Notice "키를 교체하지
    못했습니다"입니다.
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
  import type { Viewport } from '../../lib/viewport.svelte';
  import StepLayout from '../StepLayout.svelte';

  interface Props {
    backend: Backend;
    viewport: Viewport;
    locale: Locale;
    /** 옛 키 4개로 키 교체가 막힌 까닭입니다(막히지 않았으면 null). */
    blocked: RotateBlocked | null;
    onback: () => void;
    /** 키 교체를 시작했습니다(새 24단어로). */
    onnext: () => void;
  }

  let { backend, viewport, locale, blocked, onback, onnext }: Props = $props();

  const t = $derived(messages[locale]);

  let form: HTMLFormElement;
  let filled = $state(false);
  let busy = $state(false);
  let error = $state<CommandError['code'] | 'unknown'>();
  /** rotate_begin이 옛 키 4개로 거부했습니다(설정을 연 뒤 바뀐 경우). */
  let refused = $state(false);
  /** 막혔으면 그 까닭입니다. 시작할 때 거부됐는데 까닭을 모르면 동기화 안내입니다. */
  const stopped = $derived<RotateBlocked | null>(blocked ?? (refused ? 'sync' : null));

  function field(): HTMLInputElement | undefined {
    const input = form.elements.namedItem('password');
    return input instanceof HTMLInputElement ? input : undefined;
  }

  async function submit(event?: SubmitEvent) {
    event?.preventDefault();
    if (busy || stopped !== null || !filled) return;
    const input = field();
    const password = input?.value ?? '';
    if (input !== undefined) input.value = '';
    filled = false;
    error = undefined;
    if (password.length > MAX_SECRET_INPUT) {
      error = 'unlock_failed';
      return;
    }
    busy = true;
    try {
      await backend.rotateBegin(password, null, null);
      onnext();
    } catch (reason) {
      error = errorCode(reason) ?? 'unknown';
      if (error === 'rotate_blocked') refused = true;
      if (error === 'unlock_failed') {
        await tick();
        field()?.focus();
      }
    } finally {
      busy = false;
    }
  }
</script>

<StepLayout
  {viewport}
  {locale}
  title={t.settings.reissueTitle}
  body={t.settings.reissueBody}
  {onback}
  backDisabled={busy}
>
  <form
    class="fields"
    bind:this={form}
    onsubmit={submit}
    oninput={() => {
      filled = (field()?.value ?? '') !== '';
      if (error === 'unlock_failed') error = undefined;
    }}
  >
    <TextField
      kind="master"
      id="pv-reissue-pw"
      name="password"
      label={t.settings.passwordLabel}
      {...error === 'unlock_failed' ? { error: t.settings.wrongPassword } : {}}
    />
    <Notice
      role="note"
      text={stopped === null ? t.settings.reissueNotice : t.settings.blocked[stopped]}
    />
  </form>
  {#snippet footer()}
    {#if error !== undefined && error !== 'unlock_failed' && error !== 'rotate_blocked'}
      <Notice role="note" text={t.settings.rotateFailed} />
    {/if}
    <Button
      type="button"
      variant="primary"
      size="lg"
      disabled={stopped !== null || !filled || busy}
      onclick={() => void submit()}
    >
      {t.settings.reissueAction}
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
