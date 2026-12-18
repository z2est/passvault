<!--
  백업 복원(시작 화면, 볼트가 없는 폴더에 통째로)과 가져오기(설정, 열린 볼트로 합치기나 골라서 가져오기)의 흐름입니다.
  마운트되면 start에 따라 restore_open(Rust의 파일 열기 대화상자),
  restore_open_copy(볼트 폴더에 남긴 사본, 앱 밖 변경 Notice의 "항목 골라서 가져오기"), restore_pick(합칠 수 없다는 Notice의 "골라서
  가져오기")을 부르고, 단계는 Rust가 정해 돌려주며 이 화면은 받은 단계를 그립니다. 경로는 화면에 오지 않습니다.
  - 단계: 스냅샷이 남은 폴더(remnants) → 무거운 설정(heavy) → 비밀번호(password, "복구 키로 열기" → 복구 키 화면 →
    통째 복원이면 새 마스터 비밀번호) → 같은 볼트 백업이면 합치기·골라서 가져오기 고르기(mode) → 확인 중(verify) →
    열 수 없는 첨부(blobs) → 통째 복원 확인(whole), 합치기 요약(merge)이나 고르기 목록(pick) → 쓰는 중 → 결과(done).
  - 고르기 목록은 전체 화면이라 부른 화면 위를 덮습니다(복구 키 화면과 같음). 줄은 공개 칸과 상태만
    옵니다. 볼트에 없는 항목만 고른 채 시작합니다.
  - 합칠 수 없음(backup_cannot_merge)과 새로 더할 것 없음(backup_nothing_new)은 Rust가 복원을 남겨 두므로 버리지 않고
    onerror로 넘깁니다. 부른 화면의 Notice "골라서 가져오기"가 start="pick"으로 이 컴포넌트를 다시 띄웁니다.
  - 위험한 쪽이 "계속"·"복원"·"열기"인 대화상자(remnants, heavy, blobs)는 안전한 쪽이 오른쪽 primary이고 처음 초점입니다
    (Dialog risk). 처리하는 동안은 누른 버튼만 비활성이고 취소는 그대로입니다. 취소하면 늦게 오는 응답은 버립니다.
  - 파일을 쓰는 확인·쓰기는 일하는 대화상자(Working)로 닫을 수 없게 합니다.
  - 비밀번호·복구 키·새 비밀번호는 칸에서 그 자리에서 읽고 곧바로 비웁니다. 상태·스토어에 담지 않습니다.
  - 아무것도 쓰지 못하고 끝난 오류는 onerror로 코드를 넘기고(부른 화면이 Notice를 둠) 이 컴포넌트는 사라집니다.
    틀린 비밀번호(unlock_failed)와 복구 키 오류는 그 칸 아래에 적고 머뭅니다. restore_state(순서가 어긋남)는 아무것도
    보이지 않고 버립니다.
  - 복구 키 화면과 새 비밀번호 화면은 전체 화면이라 부른 화면 위를 덮습니다(부른 화면의 상태를 지키려 따로 이동하지 않음).
-->
<script lang="ts">
  import {
    Button,
    CheckRow,
    Dialog,
    Notice,
    RadioRow,
    TextField,
    messages,
    type Locale,
  } from '@passvault/ui';
  import { onDestroy, onMount, tick } from 'svelte';
  import { SvelteSet } from 'svelte/reactivity';
  import { memoryText, titleText } from '../../lib/format';
  import {
    MAX_SECRET_INPUT,
    errorCode,
    type Backend,
    type CommandError,
    type RestoreDone,
    type RestoreStep,
  } from '../../lib/ipc';
  import { offersPick } from '../../lib/backupNotice';
  import SettingsHeader from '../settings/SettingsHeader.svelte';
  import type { Viewport } from '../../lib/viewport.svelte';
  import Recover from '../Recover.svelte';
  import SetupPassword from '../SetupPassword.svelte';
  import AttachmentList from './AttachmentList.svelte';
  import FileBox from './FileBox.svelte';
  import Stack from './Stack.svelte';
  import Working from './Working.svelte';

  interface Props {
    backend: Backend;
    viewport: Viewport;
    locale: Locale;
    /** 부른 화면이 볼트가 없는 폴더에 통째로 복원하는 화면입니다(시작 화면). 복구 키 화면의 Notice 문구만 바꿉니다. */
    whole: boolean;
    /**
     * 무엇으로 시작하는지입니다. open은 파일 열기 대화상자(기본), copy는 볼트 폴더에 남긴 사본, pick은 합칠 수
     * 없다는 Notice의 "골라서 가져오기"(Rust가 남겨 둔 복원)입니다.
     */
    start?: 'open' | 'copy' | 'pick';
    /** 고르기 목록의 돌아가기 버튼 문구입니다(설정에서 "설정으로 돌아가기", 볼트에서 "볼트로 돌아가기"). */
    back?: string;
    /** 아무것도 보이지 않고 끝났습니다(파일 열기 대화상자를 닫음, 취소, 순서가 어긋남). */
    onclose: () => void;
    /** 아무것도 쓰지 못하고 끝났습니다. 부른 화면이 Notice를 둡니다. */
    onerror: (code: CommandError['code'] | 'unknown') => void;
    /** 결과 대화상자의 "완료"입니다. 통째 복원이면 부른 화면이 복원한 볼트를 엽니다. */
    ondone: (result: RestoreDone) => void;
  }

  let {
    backend,
    viewport,
    locale,
    whole,
    start = 'open',
    back,
    onclose,
    onerror,
    ondone,
  }: Props = $props();

  const t = $derived(messages[locale]);
  const titleId = $props.id();

  type Heavy = Extract<RestoreStep, { step: 'heavy' }>;
  type Password = Extract<RestoreStep, { step: 'password' }>;
  type Blobs = Extract<RestoreStep, { step: 'blobs' }>;
  type Whole = Extract<RestoreStep, { step: 'whole' }>;
  type Merge = Extract<RestoreStep, { step: 'merge' }>;
  type Mode = Extract<RestoreStep, { step: 'mode' }>;
  type Pick = Extract<RestoreStep, { step: 'pick' }>;
  type View =
    /** 파일 열기 대화상자가 열려 있습니다. 보일 것이 없습니다. */
    | { name: 'opening' }
    | { name: 'remnants' }
    | { name: 'heavy'; step: Heavy }
    | { name: 'password'; step: Password }
    | { name: 'recovery'; step: Password }
    | { name: 'new_password'; step: Password }
    | { name: 'working'; task: 'verify' | 'restore' | 'import' }
    | { name: 'blobs'; step: Blobs }
    | { name: 'whole'; step: Whole }
    | { name: 'merge'; step: Merge }
    | { name: 'mode'; step: Mode }
    | { name: 'pick'; step: Pick }
    | { name: 'done'; result: RestoreDone };
  // 단계는 늘 통째로 바꾸므로(고르기 목록 2만 줄을 깊은 반응형으로 두지 않게) raw입니다.
  let view = $state.raw<View>({ name: 'opening' });
  /** 처리 중입니다. 누른 버튼만 비활성으로 둡니다. */
  let busy = $state(false);
  /** 틀린 비밀번호 줄입니다. */
  let passwordError = $state<'wrong' | 'long'>();
  /** 취소하면 오릅니다. 앞 단계에서 늦게 오는 응답을 버립니다. */
  let round = 0;
  /** Rust가 복원 상태를 들고 있는 동안입니다. 사라질 때 버립니다. */
  let active = true;
  /** 통째 복원의 새 비밀번호를 받은 결과의 다음 단계입니다. */
  let afterNewPassword: RestoreStep | undefined;
  let form: HTMLFormElement | undefined = $state();
  /** 마지막으로 받은 비밀번호 단계입니다(복구 키 화면에서 돌아올 곳). */
  let lastPassword: Password | undefined;
  /** 합치기·골라서 가져오기 중 고른 것입니다. 처음에는 아무것도 고르지 않습니다. */
  let mode = $state<'merge' | 'pick'>();
  /** 고르기 목록에서 고른 줄(id)입니다. */
  const picked = new SvelteSet<string>();

  /** 복구 키가 맞고 틀림은 그 칸 아래에 적습니다(Recover). 이 두 코드만 화면에 머뭅니다. */
  const STAY = ['unlock_failed', 'recovery_invalid', 'password_too_long'] as const;

  function quit() {
    active = false;
    round += 1;
    onclose();
  }

  /** 취소: 늦게 오는 응답을 버리고 Rust의 복원 상태를 버립니다. */
  function cancel() {
    if (active) backend.restoreCancel().catch(() => undefined);
    quit();
  }

  function fail(code: CommandError['code'] | 'unknown', phase: 'read' | 'write') {
    if (code === 'restore_state') {
      quit();
      return;
    }
    // 읽는 동안의 파일 오류는 백업이 아니거나 손상된 것으로 알립니다. 쓰는 동안은 저장 실패입니다.
    const shown = code === 'file_failed' && phase === 'read' ? 'backup_invalid' : code;
    // 합칠 수 없음·새로 더할 것 없음은 Rust가 복원을 남겨 둡니다(Notice의 "골라서 가져오기"가 이어 감).
    if (active && !offersPick(code)) backend.restoreCancel().catch(() => undefined);
    active = false;
    round += 1;
    onerror(shown);
  }

  function handle(step: RestoreStep) {
    switch (step.step) {
      case 'cancelled':
        quit();
        break;
      case 'remnants':
        view = { name: 'remnants' };
        break;
      case 'heavy':
        view = { name: 'heavy', step };
        break;
      case 'password':
        passwordError = undefined;
        view = { name: 'password', step };
        break;
      case 'new_password':
        // 통째 복원이 복구 키로 열렸습니다. 직전 비밀번호 단계는 복구 키 화면 때의 것입니다.
        view = {
          name: 'new_password',
          step: lastPassword ?? { step: 'password', fileName: '', createdAt: 0 },
        };
        break;
      case 'verify':
        view = { name: 'working', task: 'verify' };
        void advance(() => backend.restoreVerify());
        break;
      case 'blobs':
        view = { name: 'blobs', step };
        break;
      case 'whole':
        view = { name: 'whole', step };
        break;
      case 'merge':
        view = { name: 'merge', step };
        break;
      case 'mode':
        mode = undefined;
        view = { name: 'mode', step };
        break;
      case 'pick':
        picked.clear();
        for (const row of step.rows) if (row.picked) picked.add(row.id);
        view = { name: 'pick', step };
        break;
    }
  }

  /** 명령 하나를 보내고 돌아온 단계를 그립니다. 취소로 버려진 응답은 무시합니다. */
  async function advance(send: () => Promise<RestoreStep>, phase: 'read' | 'write' = 'read') {
    const mine = round;
    busy = true;
    try {
      const step = await send();
      if (mine !== round) return;
      if (step.step === 'password') lastPassword = step;
      handle(step);
    } catch (reason) {
      if (mine !== round) return;
      const code = errorCode(reason) ?? 'unknown';
      if (view.name === 'password' && (code === 'unlock_failed' || code === 'password_too_long')) {
        passwordError = code === 'unlock_failed' ? 'wrong' : 'long';
        await tick();
        form?.querySelector('input')?.focus();
      } else {
        fail(code, phase);
      }
    } finally {
      if (mine === round) busy = false;
    }
  }

  onMount(
    () =>
      void advance(() =>
        start === 'copy'
          ? backend.restoreOpenCopy()
          : start === 'pick'
            ? backend.restorePick()
            : backend.restoreOpen(),
      ),
  );

  onDestroy(() => {
    if (active) backend.restoreCancel().catch(() => undefined);
  });

  /** 비밀번호 칸의 값을 읽고 곧바로 비웁니다. */
  function submitPassword() {
    if (busy || view.name !== 'password') return;
    const input = form?.elements.namedItem('password');
    if (!(input instanceof HTMLInputElement)) return;
    const password = input.value;
    input.value = '';
    if (password === '') return;
    // 훅이 받지 않는 길이는 보내지 않고 그 자리에서 알립니다(보내면 응답이 오지 않음).
    if (password.length > MAX_SECRET_INPUT) {
      passwordError = 'long';
      return;
    }
    passwordError = undefined;
    void advance(() => backend.restorePassword(password));
  }

  /** 복구 키 24단어를 넘깁니다. 맞고 틀림은 Recover가 칸 아래에 적고, 그 밖의 오류는 흐름을 끝냅니다. */
  async function sendWords(words: string) {
    const mine = round;
    try {
      const step = await backend.restoreRecovery(words);
      if (mine !== round) return;
      handle(step);
    } catch (reason) {
      if (mine !== round) return;
      const code = errorCode(reason) ?? 'unknown';
      if ((STAY as readonly string[]).includes(code)) throw reason;
      fail(code, 'read');
    }
  }

  /** 통째 복원의 새 비밀번호를 넘깁니다. 규칙 오류는 SetupPassword가 칸 아래에 적습니다. */
  async function sendNewPassword(password: string, confirm: string) {
    const mine = round;
    try {
      const step = await backend.restoreNewPassword(password, confirm);
      if (mine !== round) return;
      afterNewPassword = step;
    } catch (reason) {
      if (mine !== round) return;
      const code = errorCode(reason);
      const rule =
        code === 'password_weak' ||
        code === 'password_mismatch' ||
        code === 'password_unassigned' ||
        code === 'password_too_long';
      if (rule) throw reason;
      fail(code ?? 'unknown', 'read');
    }
  }

  /** 쓰기를 시작합니다(통째 복원·합치기의 restore_finish, 고르기 목록의 restore_import). */
  async function write(task: 'restore' | 'import', send: () => Promise<RestoreDone>) {
    if (busy) return;
    const mine = round;
    view = { name: 'working', task };
    try {
      const result = await send();
      if (mine !== round) return;
      active = false;
      view = { name: 'done', result };
    } catch (reason) {
      if (mine !== round) return;
      fail(errorCode(reason) ?? 'unknown', 'write');
    }
  }

  const finish = () =>
    write(view.name === 'whole' ? 'restore' : 'import', () => backend.restoreFinish());

  /** 고른 줄의 id로 가져옵니다. */
  function importPicked() {
    if (picked.size === 0) return;
    const ids = [...picked];
    void write('import', () => backend.restoreImport(ids));
  }

  function done(result: RestoreDone) {
    active = false;
    ondone(result);
  }

  const created = (seconds: number) => t.backup.madeOn(new Date(seconds * 1000));

  /** 고르기 목록 줄의 제목입니다. 제목이 없으면 파일 이름, 그것도 없으면 "제목 없음"입니다(목록과 같음). */
  function toggle(id: string, checked: boolean) {
    if (checked) picked.add(id);
    else picked.delete(id);
  }

  /** 합치기·골라서 가져오기를 골랐습니다("계속"). */
  function chooseMode() {
    if (mode === undefined) return;
    const pick = mode === 'pick';
    void advance(() => backend.restoreMode(pick));
  }

  const recoverCopy = $derived({
    title: t.backup.recover.title,
    body: t.backup.recover.body,
    notice: whole ? t.recover.notice : null,
    wrong: t.backup.password.wrongRecovery,
  });
</script>

{#snippet counts(rows: [string, string][])}
  <dl class="counts">
    {#each rows as [name, value] (name)}
      <div>
        <dt>{name}</dt>
        <dd>{value}</dd>
      </div>
    {/each}
  </dl>
{/snippet}

{#if view.name === 'remnants'}
  <Dialog
    aria-labelledby={titleId}
    kind="risk"
    title={t.backup.remnants.title}
    body={t.backup.remnants.body}
    secondary={{
      label: t.backup.remnants.restore,
      onclick: () => void advance(() => backend.restoreRemnants()),
      disabled: busy,
    }}
    primary={{ label: t.action.cancel, onclick: cancel }}
    onclose={cancel}
  />
{:else if view.name === 'heavy'}
  {@const step = view.step}
  <Dialog
    aria-labelledby={titleId}
    kind="risk"
    title={t.backup.heavy.title}
    body={t.backup.heavy.body(memoryText(step.memoryMib))}
    secondary={{
      label: t.backup.heavy.open,
      onclick: () => void advance(() => backend.restoreConfirmKdf()),
      disabled: busy,
    }}
    primary={{ label: t.backup.heavy.decline, onclick: cancel }}
    onclose={cancel}
  >
    <Stack>
      <FileBox name={step.fileName} sub={t.backup.heavy.usual(memoryText(step.baselineMib))} />
    </Stack>
  </Dialog>
{:else if view.name === 'password'}
  {@const step = view.step}
  <Dialog
    aria-labelledby={titleId}
    kind="input"
    title={t.backup.password.title}
    body={t.backup.password.body}
    secondary={{ label: t.action.cancel, onclick: cancel }}
    primary={{ label: t.backup.password.open, onclick: submitPassword, disabled: busy }}
    onclose={cancel}
  >
    <Stack>
      <FileBox name={step.fileName} sub={created(step.createdAt)} />
      <form
        bind:this={form}
        onsubmit={(event) => {
          event.preventDefault();
          submitPassword();
        }}
      >
        <TextField
          kind="master"
          size="desk"
          id="pv-restore-pw"
          name="password"
          label={t.unlock.passwordLabel}
          {...passwordError === undefined
            ? {}
            : {
                error: passwordError === 'wrong' ? t.unlock.wrongPassword : t.setup.passwordTooLong,
              }}
        />
      </form>
      <button
        type="button"
        class={['link', { touch: viewport.tier !== 'wide' }]}
        onclick={() => (view = { name: 'recovery', step })}
      >
        {t.backup.password.recoveryLink}
      </button>
    </Stack>
  </Dialog>
{:else if view.name === 'working'}
  <Working {backend} {locale} title={t.backup.working[view.task]} />
{:else if view.name === 'blobs'}
  {@const step = view.step}
  <Dialog
    aria-labelledby={titleId}
    kind="risk"
    title={t.backup.blobs.title(step.failed.length)}
    body={t.backup.blobs.body(step.whole)}
    secondary={{
      label: t.unlock.continue,
      onclick: () => void advance(() => backend.restoreContinue()),
      disabled: busy,
    }}
    primary={{ label: t.action.cancel, onclick: cancel }}
    onclose={cancel}
  >
    <Stack>
      <AttachmentList items={step.failed} label={t.backup.blobs.title(step.failed.length)} />
      {#if step.unreferenced > 0}
        <span class="muted">{t.backup.blobs.unreferenced(step.unreferenced, step.whole)}</span>
      {/if}
    </Stack>
  </Dialog>
{:else if view.name === 'whole'}
  {@const step = view.step}
  <Dialog
    aria-labelledby={titleId}
    kind="confirm"
    title={t.backup.whole.title}
    secondary={{ label: t.action.cancel, onclick: cancel }}
    primary={{ label: t.backup.whole.restore, onclick: () => void finish(), disabled: busy }}
    onclose={cancel}
  >
    <Stack>
      <FileBox name={step.fileName} sub={created(step.createdAt)} />
      {@render counts([
        [t.backup.whole.items, t.backup.count(step.entries)],
        [t.backup.whole.attachments, t.backup.count(step.attachments)],
      ])}
      <Notice role="note" tone="bg" text={t.backup.whole.notice} />
    </Stack>
  </Dialog>
{:else if view.name === 'merge'}
  {@const step = view.step}
  <Dialog
    aria-labelledby={titleId}
    kind="confirm"
    title={t.backup.merge.title(step.added + step.modified + step.deleted)}
    body={t.backup.merge.body}
    secondary={{ label: t.action.cancel, onclick: cancel }}
    primary={{ label: t.backup.merge.merge, onclick: () => void finish(), disabled: busy }}
    onclose={cancel}
  >
    <Stack>
      {@render counts(
        (
          [
            [t.backup.merge.deleted, step.deleted],
            [t.backup.merge.modified, step.modified],
            [t.backup.merge.added, step.added],
          ] as const
        )
          .filter(([, n]) => n > 0)
          .map(([name, n]) => [name, t.backup.count(n)]),
      )}
      {#if step.titles.length > 0}
        <ul class="titles" aria-label={t.backup.merge.titles}>
          {#each step.titles as title, index (index)}
            <li>{title === '' ? t.backup.merge.untitled : title}</li>
          {/each}
        </ul>
      {/if}
      <Notice role="note" tone="bg" text={t.backup.merge.notice} />
    </Stack>
  </Dialog>
{:else if view.name === 'mode'}
  {@const step = view.step}
  <!-- 처음에는 아무것도 고르지 않고 "계속"이 비활성이라 처음 초점은 첫 선택지입니다(Dialog input). -->
  <Dialog
    aria-labelledby={titleId}
    kind="input"
    title={t.backup.mode.title}
    body={t.backup.mode.body}
    secondary={{ label: t.action.cancel, onclick: cancel }}
    primary={{
      label: t.backup.mode.next,
      onclick: chooseMode,
      disabled: busy || mode === undefined,
    }}
    onclose={cancel}
  >
    <Stack>
      <FileBox name={step.fileName} sub={created(step.createdAt)} />
      <!-- 선택지 묶음의 위아래에도 구분선을 둡니다. -->
      <div class="choices">
        <RadioRow
          label={t.backup.mode.title}
          bind:value={mode}
          options={[
            {
              value: 'merge' as const,
              title: t.backup.mode.merge,
              description: t.backup.mode.mergeBody,
            },
            {
              value: 'pick' as const,
              title: t.backup.mode.pick,
              description: t.backup.mode.pickBody,
            },
          ]}
        />
      </div>
    </Stack>
  </Dialog>
{:else if view.name === 'pick'}
  {@const step = view.step}
  {@const reason = step.copy || step.reason === 'chosen' ? undefined : step.reason}
  <div class="screen pick">
    <SettingsHeader
      back={back ?? t.settings.backToSettings}
      title={step.copy ? t.backup.pick.copyTitle : t.settings.backupImport}
      onback={cancel}
      backDisabled={busy}
    >
      {#snippet actions()}
        <Button
          type="button"
          variant="primary"
          disabled={busy || picked.size === 0}
          onclick={importPicked}
        >
          {t.import.action(picked.size)}
        </Button>
      {/snippet}
    </SettingsHeader>
    <div class="pick-body">
      <div class="meta">
        {#if !step.copy}
          <span class="file-name">{step.fileName}</span>
          <span>{created(step.createdAt)}</span>
        {/if}
        <span>{t.backup.pick.entries(step.entries)}</span>
      </div>
      {#if reason !== undefined}
        <Notice role="note" text={t.backup.pick.reason[reason]} />
      {/if}
      <div class="rows" role="group" aria-label={t.backup.pick.list}>
        {#each step.rows as row (row.id)}
          <CheckRow
            kind={row.kind ?? 'note'}
            title={titleText(t, row)}
            state={t.backup.pick.status[row.status]}
            checked={picked.has(row.id)}
            onchange={(checked) => toggle(row.id, checked)}
          />
        {/each}
      </div>
    </div>
  </div>
{:else if view.name === 'done'}
  {@const result = view.result}
  {@const restored = result.kind === 'restored'}
  <Dialog
    aria-labelledby={titleId}
    kind="confirm"
    title={restored
      ? t.backup.result.restored
      : result.kind === 'imported'
        ? t.backup.result.imported(result.count)
        : t.backup.result.merged(result.count)}
    {...result.failed.length === 0
      ? {}
      : { body: t.backup.result.failed(result.failed.length, restored) }}
    primary={{ label: t.backup.done, onclick: () => done(result) }}
    onclose={() => done(result)}
  >
    {#if result.failed.length > 0}
      <Stack>
        <AttachmentList
          items={result.failed}
          label={t.backup.result.failed(result.failed.length, restored)}
        />
      </Stack>
    {/if}
  </Dialog>
{:else if view.name === 'recovery'}
  {@const step = view.step}
  <div class="screen">
    <Recover
      {backend}
      {viewport}
      {locale}
      words={sendWords}
      copy={recoverCopy}
      onback={() => (view = { name: 'password', step })}
    />
  </div>
{:else if view.name === 'new_password'}
  {@const step = view.step}
  <div class="screen">
    <SetupPassword
      {backend}
      {viewport}
      {locale}
      step={null}
      submit={sendNewPassword}
      failure={() => undefined}
      onback={() => (view = { name: 'recovery', step })}
      onnext={() => {
        const next = afterNewPassword;
        afterNewPassword = undefined;
        if (next !== undefined) handle(next);
      }}
    />
  </div>
{/if}

<style>
  .choices {
    border-top: 1px solid var(--rule);
    border-bottom: 1px solid var(--rule);
  }

  /* 복구 키·새 비밀번호 화면은 부른 화면 전체를 덮습니다. 부른 화면은 그대로 두어 상태를 지킵니다. */
  .screen {
    position: fixed;
    inset: 0;
    z-index: 1;
    overflow-y: auto;
    background: var(--bg);
  }

  /* 고르기 목록: 바탕 글자 14px, 줄 높이 1.45, 본문은 최대 820px입니다. */
  .pick {
    font-size: 14px;
    line-height: 1.45;
  }

  .pick-body {
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    width: 100%;
    max-width: 820px;
    padding: var(--space-6) 28px 28px;
  }

  .meta {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-1) var(--space-4);
    font-size: 13px;
    color: var(--muted);
  }

  /* 모노는 환경변수 이름과 비밀값에만 쓰므로 파일 이름은 모노로 적지 않습니다. */
  .file-name {
    color: var(--text-2);
    overflow-wrap: anywhere;
  }

  .rows {
    display: flex;
    flex-direction: column;
    overflow: hidden;
    border: 1px solid var(--line);
    border-radius: var(--radius-lg);
    background: var(--bg);
  }

  /* 값 표: 이름은 muted 13px, 값은 tabular-nums입니다. */
  .counts {
    display: flex;
    flex-direction: column;
    margin: 0;
    border: 1px solid var(--line);
    border-radius: var(--radius-md);
    background: var(--bg);
  }

  .counts > div {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: var(--space-4);
    min-height: 40px;
    padding: 10px 14px;
  }

  .counts > div + div {
    border-top: 1px solid var(--rule);
  }

  dt {
    font-size: 13px;
    color: var(--muted);
  }

  dd {
    margin: 0;
    font-variant-numeric: tabular-nums;
  }

  .muted {
    font-size: 13px;
    color: var(--muted);
  }

  /* 합치기로 바뀌는 항목의 이름입니다. 많으면 목록 안에서 스크롤합니다. */
  .titles {
    display: flex;
    flex-direction: column;
    max-height: 200px;
    margin: 0;
    padding: 0;
    overflow-y: auto;
    border: 1px solid var(--line);
    border-radius: var(--radius-md);
    background: var(--bg);
    list-style: none;
  }

  .titles li {
    min-height: 40px;
    padding: 10px 14px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .titles li + li {
    border-top: 1px solid var(--rule);
  }

  /* 문장 밖 별도 줄 링크입니다(Lock의 링크와 같음). 좁음·중간 구간은 누름 영역이 touch-min 이상입니다. */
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
</style>
