<!--
  복구 키로 열기.
  1. 24단어: 단계 화면(StepLayout, "1 / 3" 없음)에 복구 키 칸, 안내 줄("단어 사이는 띄어 씁니다."와 단어 수), Notice,
     "다음"입니다. 24단어가 되어야 "다음"을 누를 수 있습니다(Button 비활성 규칙). 누르면 칸의 값을 그 자리에서 읽고 곧바로
     비운 뒤 recover_check에 넘깁니다. 상태에는 단어 수만 둡니다. 맞으면 Rust가 복구 키를 들고 있습니다.
  2. 새 마스터 비밀번호: 최초 설정 1/3(SetupPassword)을 "1 / 3" 없이 그대로 씁니다.
     recover_reset이 새 비밀번호를 정하고 저장한 뒤 엽니다. "이전"은 Rust가 든 복구 키를 버리고 1로 돌아갑니다.

  백업 복원도 이 화면을 씁니다. words와 copy를 주면 recover_check 대신 words에 24단어를 넘기고(그 뒤의 화면은 부른
  쪽이 정함), 제목·본문·Notice·"복구 키가 아님" 문구를 백업에 맞게 바꿉니다.

  복구 키 칸은 높이 220px의 여러 줄 모노스페이스 칸입니다. 맞는 공용 컴포넌트가 없어(TextField는 한 줄)
  이 화면에 두고 TextField와 같은 토큰을 씁니다. 맞춤법 검사·자동 완성·자동 대문자·자동 고침을 끕니다.
  오류(복구 키 형식, 다른 볼트의 키)는 TextField 오류 규칙(테두리 danger, error 아이콘과 문구)으로 적습니다.
-->
<script lang="ts">
  import { Button, Icon, Notice, messages, type Locale } from '@passvault/ui';
  import {
    MAX_SECRET_INPUT,
    errorCode,
    type Backend,
    type UnlockOpened,
    type UnlockOutdated,
  } from '../lib/ipc';
  import { unlockMessage, type UnlockFailure } from '../lib/unlockMessage';
  import type { Viewport } from '../lib/viewport.svelte';
  import SetupPassword from './SetupPassword.svelte';
  import StepLayout from './StepLayout.svelte';

  interface Props {
    backend: Backend;
    viewport: Viewport;
    locale: Locale;
    /** 잠금 화면으로 돌아갑니다. */
    onback: () => void;
    /** 볼트가 요구하는 버전보다 앱이 낮습니다. */
    onoutdated?: (result: UnlockOutdated) => void;
    /** 새 비밀번호로 저장하고 열었습니다. */
    onunlocked?: (result: UnlockOpened) => void;
    /** 백업 복원: 24단어를 넘기는 명령입니다. 오류는 던지면 칸 아래에 적습니다(unlock_failed, recovery_invalid). */
    words?: ((words: string) => Promise<void>) | undefined;
    /** 백업 복원: 이 화면의 문구입니다. notice가 null이면 Notice를 두지 않습니다. */
    copy?: { title: string; body: string; notice: string | null; wrong: string } | undefined;
  }

  let {
    backend,
    viewport,
    locale,
    onback,
    onoutdated = () => undefined,
    onunlocked = () => undefined,
    words: sendWords,
    copy,
  }: Props = $props();

  /** 복구 키 단어 수입니다. */
  const WORDS = 24;

  const t = $derived(messages[locale]);

  let field: HTMLTextAreaElement | undefined = $state();
  /** 칸에 친 단어 수입니다. 단어 자체는 상태에 두지 않습니다. */
  let count = $state(0);
  let busy = $state(false);
  let error = $state<UnlockFailure>();
  let verified = $state(false);
  /** recover_reset이 연 결과입니다. SetupPassword의 onnext에서 넘깁니다. */
  let opened: UnlockOpened | undefined;

  function oninput() {
    error = undefined;
    const value = field?.value ?? '';
    count = value.split(/\s+/u).filter((word) => word !== '').length;
  }

  async function next() {
    if (busy || count !== WORDS || field === undefined) return;
    const words = field.value;
    field.value = '';
    count = 0;
    // 훅이 받지 않는 길이는 보내지 않습니다. 24단어로 이 길이를 넘으면 복구 키가 아닙니다.
    if (words.length > MAX_SECRET_INPUT) {
      error = 'recovery_invalid';
      return;
    }
    busy = true;
    error = undefined;
    try {
      if (sendWords !== undefined) {
        await sendWords(words);
        return;
      }
      const result = await backend.recoverCheck(words);
      if (result.result === 'recovery_verified') verified = true;
      else if (result.result === 'app_too_old') onoutdated(result);
    } catch (reason) {
      error = errorCode(reason) ?? 'unknown';
    } finally {
      busy = false;
    }
  }

  async function reset(password: string, confirm: string) {
    const result = await backend.recoverReset(password, confirm);
    if (result.result === 'unlocked') opened = result;
  }

  function restart() {
    verified = false;
    // Rust가 든 복구 키를 버립니다. 실패해도 다음 recover_check가 바꿉니다.
    backend.unlockCancel().catch(() => undefined);
  }

  const message = $derived(
    error === undefined
      ? undefined
      : unlockMessage(t, error, {
          recovery_invalid: t.recover.invalid,
          unlock_failed: copy?.wrong ?? t.recover.wrong,
        }),
  );

  /** 새 비밀번호 단계의 recover_reset 오류 가운데 최초 설정과 다른 것입니다. */
  function resetFailure(code: UnlockFailure): string {
    return unlockMessage(t, code, {
      unlock_failed: t.recover.wrong,
      vault_changed: t.recover.changed,
    });
  }
</script>

{#if verified}
  <SetupPassword
    {backend}
    {viewport}
    {locale}
    step={null}
    submit={reset}
    failure={resetFailure}
    onback={restart}
    onnext={() => {
      if (opened) onunlocked(opened);
    }}
  />
{:else}
  <StepLayout
    {viewport}
    {locale}
    title={copy?.title ?? t.recover.title}
    body={copy?.body ?? t.recover.body}
    {onback}
    backDisabled={busy}
  >
    <div class="field">
      <label for="pv-recovery">{t.recover.label}</label>
      <textarea
        id="pv-recovery"
        bind:this={field}
        class={{ error: message !== undefined }}
        rows="8"
        spellcheck="false"
        autocomplete="off"
        autocapitalize="off"
        autocorrect="off"
        aria-invalid={message === undefined ? undefined : 'true'}
        aria-describedby="pv-recovery-message"
        {oninput}></textarea>
      {#if message === undefined}
        <span class="message" id="pv-recovery-message">
          <span>{t.recover.hint}</span>
          <span class="count">{t.recover.count(count)}</span>
        </span>
      {:else}
        <span class="message error" id="pv-recovery-message">
          <Icon name="error" size={16} />{message}
        </span>
      {/if}
    </div>
    {#if copy === undefined || copy.notice !== null}
      <Notice role="note" text={copy?.notice ?? t.recover.notice} />
    {/if}
    {#snippet footer()}
      <Button
        type="button"
        variant="primary"
        size="lg"
        disabled={busy || count !== WORDS}
        onclick={() => void next()}
      >
        {t.setup.next}
      </Button>
    {/snippet}
  </StepLayout>
{/if}

<style>
  .field {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  label {
    font-size: 13px;
    font-weight: 500;
    color: var(--text-2);
  }

  /* 220px, 안쪽 여백 12px 14px, radius-lg, 모노스페이스 16px/24px(모바일과 단계 화면의 입력은 16px). */
  textarea {
    display: block;
    width: 100%;
    height: 220px;
    padding: 12px 14px;
    border: 1px solid var(--field-line);
    border-radius: var(--radius-lg);
    background: var(--field);
    font-family: var(--font-mono);
    font-size: 16px;
    line-height: 24px;
    color: var(--text);
    resize: none;
  }

  textarea:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: 2px;
  }

  textarea.error {
    border-color: var(--danger);
  }

  /* 안내와 단어 수는 한 줄 양 끝입니다. 단어 수는 줄을 바꾸지 않습니다. */
  .message {
    display: flex;
    justify-content: space-between;
    gap: var(--space-3);
    font-size: 13px;
    color: var(--muted);
  }

  .count {
    flex: 0 0 auto;
    font-variant-numeric: tabular-nums;
    color: var(--text-2);
  }

  /* TextField 오류와 같습니다(error 아이콘과 문구, danger). */
  .message.error {
    justify-content: flex-start;
    align-items: flex-start;
    gap: 6px;
    color: var(--danger);
  }

  .message.error :global(svg) {
    flex: 0 0 auto;
    margin-top: 1px;
  }
</style>
