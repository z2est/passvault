<!--
  백업 내보내기입니다. 마운트되면 backup_export를 불러 Rust의 저장 대화상자를 열고 흐름을 끝까지 이끕니다.
  - 부르는 동안 일하는 대화상자(Working)를 띄웁니다. 저장 대화상자가 열린 동안에는 띄우지 않고, backup_progress가
    null이 아니게 되면(Rust가 일을 시작함) 띄웁니다. 파일 이름은 Rust가 정하고 경로는 화면에 오지 않습니다.
  - 동기화 폴더·다운로드 폴더면 쓰기 전에 경고(risk): "여기에 저장"이 왼쪽, "다른 폴더 선택"이 오른쪽 primary이고
    처음 초점입니다. 첨부 내보내기의 경고(Main)와 같은 규칙입니다. "다른 폴더 선택"은 묻던 일을 버리고 저장 대화상자를
    다시 엽니다. Esc는 안전한 쪽(버림)입니다.
  - 끝나면 결과 대화상자: 파일 이름, 항목 수·크기·저장한 곳, 넣지 못한 첨부(있으면), 암호화 Notice, "폴더에서 보기"와
    "완료"입니다. "폴더에서 보기"는 대화상자를 닫지 않습니다.
  - 실패는 대화상자가 아니라 부른 화면의 Notice입니다. onerror로 코드를 넘기고 이 컴포넌트는 사라집니다.
  - 저장 대화상자를 닫으면(cancelled) 아무것도 보이지 않고 onclose입니다.
-->
<script lang="ts">
  import { Dialog, Notice, messages, type Locale } from '@passvault/ui';
  import { onMount } from 'svelte';
  import { fileSizeText } from '../../lib/format';
  import {
    errorCode,
    type Backend,
    type BackupExportResult,
    type CommandError,
  } from '../../lib/ipc';
  import AttachmentList from './AttachmentList.svelte';
  import FileBox from './FileBox.svelte';
  import Stack from './Stack.svelte';
  import Working from './Working.svelte';

  interface Props {
    backend: Backend;
    locale: Locale;
    /** 아무것도 보이지 않고 끝났습니다(저장 대화상자를 닫음, 결과 대화상자의 "완료"). */
    onclose: () => void;
    /** 저장하지 못했습니다. */
    onerror: (code: CommandError['code'] | 'unknown') => void;
  }

  let { backend, locale, onclose, onerror }: Props = $props();

  const t = $derived(messages[locale]);
  const titleId = $props.id();

  type Confirm = Extract<BackupExportResult, { result: 'confirm' }>;
  type Saved = Extract<BackupExportResult, { result: 'saved' }>;
  type View =
    { name: 'working' } | { name: 'confirm'; ask: Confirm } | { name: 'saved'; saved: Saved };
  let view = $state<View>({ name: 'working' });
  /** Rust가 일을 시작했습니다(저장 대화상자가 닫힘). 그 전에는 일하는 대화상자를 보이지 않습니다. */
  let started = $state(false);

  /** 저장 대화상자가 닫히고 일을 시작할 때까지 진행을 묻습니다. */
  function waitForWork() {
    started = false;
    const timer = setInterval(() => {
      backend.backupProgress().then(
        (next) => {
          if (next !== null) {
            started = true;
            clearInterval(timer);
          }
        },
        () => undefined,
      );
    }, 250);
    return () => clearInterval(timer);
  }

  function show(result: BackupExportResult) {
    if (result.result === 'cancelled') onclose();
    else if (result.result === 'confirm') view = { name: 'confirm', ask: result };
    else view = { name: 'saved', saved: result };
  }

  /** `panel`이면 저장 대화상자가 열리므로 일을 시작할 때까지 일하는 대화상자를 미룹니다. */
  async function run(send: () => Promise<BackupExportResult>, panel: boolean) {
    view = { name: 'working' };
    const stop = panel ? waitForWork() : undefined;
    if (!panel) started = true;
    try {
      show(await send());
    } catch (reason) {
      onerror(errorCode(reason) ?? 'unknown');
    } finally {
      stop?.();
    }
  }

  onMount(() => void run(() => backend.backupExport(), true));

  /** 경고에 답합니다. again이면 버리고 저장 대화상자를 다시 엽니다. */
  async function answer(save: boolean, again = false) {
    if (save) return run(() => backend.backupExportConfirm(true), false);
    view = { name: 'working' };
    try {
      await backend.backupExportConfirm(false);
    } catch (reason) {
      onerror(errorCode(reason) ?? 'unknown');
      return;
    }
    if (again) return run(() => backend.backupExport(), true);
    onclose();
  }

  function reveal() {
    backend.backupReveal().catch(() => undefined);
  }
</script>

{#if view.name === 'working'}
  {#if started}
    <Working {backend} {locale} title={t.backup.working.export} />
  {/if}
{:else if view.name === 'confirm'}
  {@const { folder, fileName, location } = view.ask}
  <Dialog
    aria-labelledby={titleId}
    kind="risk"
    title={t.backup.export.warnTitle[folder]}
    body={`${t.backup.export.warnBody[folder]}\n${t.saveWarning.outside}`}
    secondary={{ label: t.saveWarning.saveHere, onclick: () => void answer(true) }}
    primary={{ label: t.saveWarning.chooseOther, onclick: () => void answer(false, true) }}
    onclose={() => void answer(false)}
  >
    <Stack>
      <FileBox name={fileName} sub={[t.saveWarning.root[folder], ...location].join(' › ')} />
    </Stack>
  </Dialog>
{:else}
  {@const saved = view.saved}
  <Dialog
    aria-labelledby={titleId}
    kind="confirm"
    title={t.backup.export.title}
    secondary={{ label: t.backup.export.showInFolder, onclick: reveal }}
    primary={{ label: t.backup.done, onclick: onclose }}
    {onclose}
  >
    <Stack>
      <FileBox
        name={saved.fileName}
        sub={t.backup.export.summary(saved.entries, fileSizeText(saved.size), saved.location)}
      />
      {#if saved.skipped.length > 0}
        <div class="skipped">
          <h3>{t.backup.export.partialTitle(saved.skipped.length)}</h3>
          <AttachmentList
            items={saved.skipped}
            label={t.backup.export.partialTitle(saved.skipped.length)}
          />
          <span class="note">{t.backup.export.partialNote}</span>
        </div>
      {/if}
      <Notice role="note" tone="bg" text={t.backup.export.notice} />
    </Stack>
  </Dialog>
{/if}

<style>
  .skipped {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  h3 {
    margin: 0;
    font-size: 13px;
    font-weight: 500;
    color: var(--text-2);
  }

  .note {
    font-size: 13px;
    color: var(--muted);
  }
</style>
