<!--
  잠금 화면과 잠금 해제.
  - 배치는 스플래시·시작 화면과 같은 LaunchLayout이고, 제목·마스터 비밀번호 칸과 "열기"·복구 키 링크만 둡니다.
  - 비밀번호: 칸은 TextField kind="master"(항상 type=password, 보기 없음)이고 값을
    상태에 담지 않습니다. "열기"나 Enter를 누르면 칸의 값을 그 자리에서 읽고 곧바로 비운 뒤 unlock_password에 넘깁니다.
  - 무거운 KDF 확인: Rust가 비밀번호를 들고 있고 화면은 비용만 받아
    Dialog로 묻습니다. 이 파일의 메모리·반복·병렬·예상 시간 표와 이 기기에서 마지막으로 연 설정 한 줄을 보입니다.
    "계속"이 왼쪽, 안전한 쪽 "취소"가 오른쪽 primary이고 처음 초점입니다. 열린 동안 뒤 화면은 inert입니다.
  - 앱 버전이 낮음: 같은 배치에 제목, 두 문장, "업데이트 방법" 링크만 둡니다. 버튼이 없습니다.
  - 오류는 칸 아래에 적습니다(TextField 오류 규칙). 틀린 비밀번호는 연속 두 번째부터
    앱 업데이트 안내와 "업데이트 방법"을 더합니다. 연속 횟수는 이 화면에만 둡니다(잠그면
    창을 새로 만들어 지워짐). 틀린 입력은 넘긴 즉시 칸에서 비웁니다.
  - "비밀번호를 잊으셨습니까? 복구 키 사용"은 복구 키 화면(Recover)으로 갑니다.
-->
<script lang="ts">
  import { memoryText } from '../lib/format';
  import { Button, Dialog, TextField, messages, type Locale } from '@passvault/ui';
  import {
    MAX_SECRET_INPUT,
    errorCode,
    type Backend,
    type UnlockHeavy,
    type UnlockOpened,
    type UnlockOutdated,
    type UnlockResult,
  } from '../lib/ipc';
  import { unlockMessage, type UnlockFailure } from '../lib/unlockMessage';
  import type { Viewport } from '../lib/viewport.svelte';
  import LaunchLayout from './LaunchLayout.svelte';
  import { APP_VERSION } from '../lib/version';
  import Recover from './Recover.svelte';
  import UpdateHelp from './settings/UpdateHelp.svelte';

  interface Props {
    backend: Backend;
    viewport: Viewport;
    locale: Locale;
    /** 볼트가 열렸습니다. */
    onunlocked: (result: UnlockOpened) => void;
  }

  let { backend, viewport, locale, onunlocked }: Props = $props();

  const t = $derived(messages[locale]);

  let form: HTMLFormElement | undefined = $state();
  let busy = $state(false);
  let error = $state<UnlockFailure>();
  /** 무거운 KDF 확인을 묻는 중입니다(비용만 둡니다). */
  let heavy = $state<UnlockHeavy>();
  let outdated = $state<UnlockOutdated>();
  /** 연속으로 틀린 횟수입니다. 두 번째부터 앱 업데이트 안내를 보입니다. */
  let failures = $state(0);
  let recovering = $state(false);
  /** "업데이트 방법" 대화상자를 열었습니다(desktop-update-help). */
  let helping = $state(false);

  /** 칸의 값을 그 자리에서 읽고 곧바로 비웁니다. 돌려준 값을 상태에 담지 않습니다. */
  function take(): string {
    const field = form?.elements.namedItem('password');
    if (!(field instanceof HTMLInputElement)) return '';
    const value = field.value;
    field.value = '';
    return value;
  }

  /** 잠금 해제 명령의 결과를 화면에 옮깁니다. */
  function settle(result: UnlockResult) {
    if (result.result === 'unlocked') onunlocked(result);
    else if (result.result === 'confirm_kdf') heavy = result;
    else if (result.result === 'app_too_old') outdated = result;
  }

  async function run(send: () => Promise<UnlockResult>) {
    busy = true;
    error = undefined;
    try {
      settle(await send());
      failures = 0;
    } catch (reason) {
      error = errorCode(reason) ?? 'unknown';
      failures = error === 'unlock_failed' ? failures + 1 : 0;
    } finally {
      busy = false;
    }
  }

  function onsubmit(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    const password = take();
    if (password === '') return;
    // 훅이 받지 않는 길이는 보내지 않고 그 자리에서 알립니다(보내면 응답이 오지 않음).
    if (password.length > MAX_SECRET_INPUT) {
      error = 'password_too_long';
      failures = 0;
      return;
    }
    void run(() => backend.unlockPassword(password));
  }

  /** 이 볼트의 무거운 설정과 마지막으로 연 설정의 표입니다. */
  const heavyRows = $derived(
    heavy && [
      [t.unlock.heavyMemory, memoryText(heavy.cost.memoryMib)],
      [t.unlock.heavyPasses, t.unlock.passes(heavy.cost.iterations)],
      [t.unlock.heavyThreads, t.unlock.threads(heavy.cost.parallelism)],
      [t.unlock.heavyTime, t.unlock.about(heavy.estimatedSecs)],
    ],
  );

  /** 기준값이 없어 기본 설정과 비교했으면 "마지막으로 연"이라고 적지 않는 문구를 씁니다. */
  const heavyCopy = $derived(
    heavy?.baselineIsDefault
      ? { body: t.unlock.heavyBodyDefault, baseline: t.unlock.heavyBaselineDefault }
      : { body: t.unlock.heavyBody, baseline: t.unlock.heavyBaseline },
  );

  function confirmHeavy() {
    heavy = undefined;
    void run(() => backend.unlockConfirmKdf());
  }

  function declineHeavy() {
    heavy = undefined;
    // Rust가 들고 있던 비밀번호를 버립니다. 실패해도 다음 잠금 해제가 바꿉니다.
    backend.unlockCancel().catch(() => undefined);
  }

  const message = $derived(
    error === undefined
      ? undefined
      : unlockMessage(t, error, {
          unlock_failed: t.unlock.wrongPassword,
          password_too_long: t.setup.passwordTooLong,
        }),
  );
</script>

{#snippet openButton()}
  <Button type="submit" variant="primary" size="desk-lg" disabled={busy}>{t.action.unlock}</Button>
{/snippet}

{#snippet lockContent()}
  <h1 class="t-title-lock">{t.launch.lockTitle}</h1>
  <form bind:this={form} {onsubmit}>
    <TextField
      kind="master"
      size="desk"
      id="pv-lock-pw"
      name="password"
      label={t.unlock.passwordLabel}
      action={openButton}
      {...message === undefined ? {} : { error: message }}
    />
    {#if error === 'unlock_failed' && failures >= 2}
      <span class="repeat">{t.unlock.wrongRepeat}</span>
      <!-- 앱 안의 대화상자로 방법을 알립니다. 앱은 원격 주소를 열지 않습니다. -->
      <button
        type="button"
        class={['link', { touch: viewport.tier !== 'wide' }]}
        onclick={() => (helping = true)}
      >
        {t.unlock.howToUpdate}
      </button>
    {/if}
  </form>
  <button
    type="button"
    class={['link', { touch: viewport.tier !== 'wide' }]}
    onclick={() => (recovering = true)}
  >
    {t.unlock.forgot}
  </button>
{/snippet}

{#snippet outdatedContent()}
  <div class="outdated">
    <div class="intro">
      <h1 class="t-title-lock">{t.unlock.outdatedTitle}</h1>
      <p>{t.unlock.outdatedBody(outdated?.required ?? '', outdated?.current ?? '')}</p>
    </div>
    <!-- 앱 안의 대화상자로 방법을 알립니다. 앱은 원격 주소를 열지 않습니다. -->
    <button
      type="button"
      class={['link', 'strong', { touch: viewport.tier !== 'wide' }]}
      onclick={() => (helping = true)}
    >
      {t.unlock.howToUpdate}
    </button>
  </div>
{/snippet}

{#if recovering && outdated === undefined}
  <Recover
    {backend}
    {viewport}
    {locale}
    onback={() => (recovering = false)}
    onoutdated={(result) => (outdated = result)}
    {onunlocked}
  />
{:else}
  <div class="host" inert={heavy !== undefined || helping}>
    <LaunchLayout {viewport} content={outdated ? outdatedContent : lockContent} />
  </div>
  {#if helping}
    <!-- 앱 버전 안내 화면은 볼트가 요구하는 버전을 알고, 잠금 해제 거듭 실패는 모릅니다(그 줄을 뺌). -->
    <UpdateHelp
      {locale}
      current={outdated?.current ?? APP_VERSION}
      required={outdated?.required}
      onclose={() => (helping = false)}
    />
  {/if}
  {#if heavy}
    <Dialog
      aria-labelledby="pv-heavy-title"
      kind="risk"
      title={t.unlock.heavyTitle}
      body={heavyCopy.body}
      secondary={{ label: t.unlock.continue, onclick: confirmHeavy }}
      primary={{ label: t.action.cancel, onclick: declineHeavy }}
      onclose={declineHeavy}
    >
      <div class="heavy">
        <dl>
          {#each heavyRows ?? [] as [name, value] (name)}
            <div>
              <dt>{name}</dt>
              <dd>{value}</dd>
            </div>
          {/each}
        </dl>
        <span class="baseline">
          {heavyCopy.baseline(
            memoryText(heavy.baseline.memoryMib),
            heavy.baseline.iterations,
            heavy.baseline.parallelism,
          )}
        </span>
      </div>
    </Dialog>
  {/if}
{/if}

<style>
  .host {
    height: 100%;
  }

  /* 칸, 오류, 연속 실패 안내와 링크가 한 묶음입니다. */
  form {
    display: flex;
    flex-direction: column;
    gap: 6px;
    margin: 0;
  }

  .repeat {
    margin-top: 6px;
    font-size: 13px;
    color: var(--text-2);
    white-space: pre-line;
  }

  /* 무거운 설정 대화상자의 표와 기준 한 줄. 본문과 16px(대화상자 안 간격 8px에 더함). */
  .heavy {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    /* 대화상자는 520px(dialog-width)입니다. Dialog는 내용 너비를 따르므로 안쪽 너비(520 − 좌우
       여백 48)를 여기서 둡니다. 좁은 창에서는 줄어듭니다. */
    width: 472px;
    max-width: 100%;
    margin-top: var(--space-2);
  }

  dl {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    margin: 0;
    padding: 12px 14px;
    border: 1px solid var(--line);
    border-radius: var(--radius-md);
    background: var(--bg);
    font-size: 13px;
  }

  dl div {
    display: flex;
    justify-content: space-between;
    gap: var(--space-4);
  }

  dt {
    color: var(--muted);
  }

  dd {
    margin: 0;
    font-variant-numeric: tabular-nums;
  }

  .baseline {
    font-size: 13px;
    color: var(--muted);
  }

  h1,
  p {
    margin: 0;
  }

  /* 문장 밖 별도 줄 링크입니다. 화면을 바꾸는 동작이라 button입니다. 좁음·중간 구간은 누름 영역이
     touch-min 이상이고, 넓음 구간의 마우스 화면은 글자 줄 높이 그대로입니다. */
  .link {
    align-self: flex-start;
    display: inline-flex;
    align-items: center;
    padding: 0;
    border: 0;
    background: transparent;
    font: inherit;
    font-size: 13px;
    color: var(--text-2);
    text-align: left;
    text-decoration: underline;
    text-underline-offset: 3px;
    cursor: pointer;
  }

  .link.touch {
    min-height: var(--touch-min);
  }

  .link.strong {
    font-size: 14px;
    color: var(--text);
  }

  .outdated {
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
  }

  .intro {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  p {
    font-size: 15px;
    line-height: 21px;
    color: var(--text-2);
    white-space: pre-line;
  }
</style>
