<!--
  메모장 가져오기.

  - 왼쪽 칸에 붙여 넣거나 "파일 열기"로 고른 텍스트 파일의 글을 넣으면, 입력을 멈춘 뒤 import_preview로 나눈 줄을
    오른쪽에 보입니다. 로그인과 환경변수 묶음은 고른 채, 인식하지 못한 줄은 고르지 않은 채 시작합니다. 줄마다 종류나
    칸을 고치는 입력은 두지 않습니다. 잘못 나뉘었으면 왼쪽 글을 고칩니다(다시 나눔).
  - "항목 N개 가져오기"는 같은 글과 고른 줄의 번호·제목을 import_save로 보냅니다. Rust가 글을 다시 나눠 씁니다. 값은
    화면으로 오지 않습니다. 끝나면 칸을 비우고 흔적 정리 안내(desktop-cleanup)를 띄웁니다. 닫으면 볼트로 갑니다.
  - 오류(import_*)는 칸 테두리를 danger로 바꾸고 칸 아래 안내 자리에 문장 하나를 적습니다. 어느 줄인지와 내용 일부는
    적지 않습니다. 오른쪽은 빈 상태이고 주요 버튼은 비활성입니다. 저장 실패는 오른쪽 목록 위 Notice이고 글은 그대로
    둡니다.
  - 붙여 넣은 글의 수명: 칸은 Svelte 상태에 묶지 않고 보낼 때 칸에서 읽습니다. 미리보기 줄(제목, 아이디, 변수 이름)도
    비밀값처럼 다룹니다. 화면을 나가거나 잠그면(창이 바뀜) 칸과 줄을 비웁니다. 나갈 때 확인 대화상자는 두지 않습니다.
  - "파일 열기"로 연 파일의 글은 Rust가
    들고 있고 화면에는 파일 이름과 미리보기 줄만 옵니다. 칸은 비운 채 아래에 연 파일 이름을 적고, 저장은
    글 없이(null) 보냅니다. 칸에 입력하거나 화면을 떠나면 연 파일을 버립니다(import_close_file).
-->
<script lang="ts">
  import { Button, CheckRow, Dialog, Icon, Notice, messages, type Locale } from '@passvault/ui';
  import { onDestroy } from 'svelte';
  import { MAX_IMPORT_TEXT, errorCode, type Backend, type ImportRow } from '../lib/ipc';
  import { isWindows } from '../lib/platform';
  import SettingsHeader from './settings/SettingsHeader.svelte';

  interface Props {
    backend: Backend;
    locale: Locale;
    /** 볼트로 돌아갑니다(돌아가기 버튼, 흔적 정리 안내를 닫음). */
    onback: () => void;
  }

  let { backend, locale, onback }: Props = $props();

  const t = $derived(messages[locale]);
  /** Windows면 흔적 정리 안내에 메모장 탭 줄을 더합니다. */
  const windows = isWindows();

  /** 입력을 멈춘 뒤 다시 나누기까지의 시간입니다. */
  const PREVIEW_DELAY_MS = 300;

  let source: HTMLTextAreaElement;
  /** 미리보기 줄입니다. 늘 통째로 바꾸므로 깊은 반응형으로 두지 않습니다. 화면을 나가면 비웁니다. */
  let rows = $state.raw<ImportRow[]>([]);
  let picked = $state<boolean[]>([]);
  /** 칸 아래 오류 문장입니다(import_*, 파일을 읽지 못함). */
  let inputError = $state<string>();
  /** 오른쪽 목록 위 Notice입니다(저장 실패). */
  let saveError = $state<string>();
  /** 미리보기를 기다립니다(입력을 멈추기 전 포함). 이동안 주요 버튼은 비활성입니다. */
  let pending = $state(false);
  let saving = $state(false);
  /** 파일 열기로 연 파일의 이름입니다. 있으면 저장할 글은 Rust가 들고 있습니다. */
  let opened = $state<string>();
  /** 가져온 뒤의 흔적 정리 안내입니다. 줄 조건에 쓸 것만 담습니다. 체크 상자는 사용자가 한
      일을 표시할 뿐 저장하지 않습니다. */
  let cleanup = $state<{ count: number; keys: string[]; passwords: number }>();

  let timer: ReturnType<typeof setTimeout> | undefined;
  /** 미리보기 요청 번호입니다. 늦게 온 앞의 응답을 버립니다. */
  let round = 0;

  /**
   * 줄마다 보이는 제목과 보조 줄, 체크 상자 이름입니다. 제목 없는 환경변수 묶음과 제목으로 쓰지 않는 메모(첫 줄이
   * 비밀값처럼 보임)는 번호를 붙입니다. 가져오지 않는 주석은 보조 줄에 적습니다.
   */
  const shown = $derived.by(() => {
    let envNumber = 0;
    let noteNumber = 0;
    return rows.map((row) => {
      switch (row.kind) {
        case 'login': {
          const title = row.title ?? row.url ?? row.username;
          return {
            row,
            title: title ?? t.main.untitled,
            save: title ?? '',
            detail: title === row.username ? '' : (row.username ?? ''),
            label: undefined,
          };
        }
        case 'env': {
          const title = row.title ?? t.import.envSet((envNumber += 1));
          const variables = t.count.variables(row.names.length);
          const detail =
            row.comments > 0 ? t.import.commentsSkipped(variables, row.comments) : variables;
          return { row, title, save: title, detail, label: undefined };
        }
        case 'note': {
          const title = row.title ?? t.import.noteNumber((noteNumber += 1));
          return {
            row,
            title,
            save: title,
            detail: t.import.unrecognised,
            label: row.title === null ? undefined : t.import.noteLabel(row.title),
          };
        }
      }
    });
  });

  const recognised = $derived(rows.filter((row) => row.kind !== 'note').length);
  const pickedCount = $derived(picked.filter(Boolean).length);
  const canSave = $derived(pickedCount > 0 && !pending && !saving && inputError === undefined);

  function clearRows() {
    rows = [];
    picked = [];
  }

  function showRows(next: ImportRow[]) {
    inputError = undefined;
    rows = next;
    picked = next.map((row) => row.kind !== 'note');
  }

  /** 오류 코드의 칸 아래 문장입니다. import_* 밖이면 fallback입니다. */
  function failure(error: unknown, fallback: string | undefined): string | undefined {
    const code = errorCode(error);
    return code !== undefined && code in t.import.failed
      ? t.import.failed[code as keyof typeof t.import.failed]
      : fallback;
  }

  async function preview() {
    const text = source.value;
    const mine = (round += 1);
    saveError = undefined;
    if (text.trim() === '') {
      inputError = undefined;
      pending = false;
      clearRows();
      return;
    }
    // isolation 훅이 거부하는 길이는 보내지 않습니다(거부된 invoke는 끝나지 않음). 바이트 상한은 Rust가 봅니다.
    if (text.length > MAX_IMPORT_TEXT) {
      pending = false;
      clearRows();
      inputError = t.import.failed.import_too_large;
      return;
    }
    try {
      const result = await backend.importPreview(text);
      if (mine === round) showRows(result.rows);
    } catch (error) {
      if (mine !== round) return;
      clearRows();
      inputError = failure(error, undefined);
    } finally {
      if (mine === round) pending = false;
    }
  }

  /** 연 파일을 버립니다(Rust가 들고 있는 글). */
  function closeFile() {
    if (opened === undefined) return;
    opened = undefined;
    backend.importCloseFile().catch(() => undefined);
  }

  function oninput() {
    // 칸에 입력하면 연 파일 대신 칸의 글을 가져옵니다.
    closeFile();
    pending = true;
    clearTimeout(timer);
    timer = setTimeout(() => void preview(), PREVIEW_DELAY_MS);
  }

  /** 고른 파일을 Rust가 읽어 둡니다. 칸을 비우고 파일 이름과 미리보기 줄만 보입니다. */
  async function openFile() {
    try {
      const file = await backend.importOpenFile();
      if (file === null) return;
      clearTimeout(timer);
      round += 1;
      pending = false;
      saveError = undefined;
      source.value = '';
      opened = file.name;
      showRows(file.rows);
    } catch (error) {
      if (errorCode(error) === 'vault_locked') return;
      clearRows();
      inputError = failure(error, t.edit.failed.file_failed);
    }
  }

  async function save() {
    if (!canSave) return;
    saving = true;
    saveError = undefined;
    const chosen = shown
      .map((view, index) => ({ index, view }))
      .filter(({ index }) => picked[index] === true);
    const picks = chosen.map(({ index, view }) => ({ index, title: view.save }));
    try {
      const text = opened === undefined ? source.value : null;
      const result = await backend.importSave(text, picks, rows.length);
      // 볼트로 옮긴 글은 칸에서 지웁니다(원본 정리는 아래 안내). 연 파일은 Rust가 저장하며 버렸습니다.
      source.value = '';
      opened = undefined;
      const names = chosen.flatMap(({ view }) => (view.row.kind === 'env' ? view.row.names : []));
      const passwords = chosen.filter(
        ({ view }) => view.row.kind === 'login' && view.row.password,
      ).length;
      clearRows();
      cleanup = { count: result.count, keys: [...new Set(names)].sort(), passwords };
    } catch (error) {
      const code = errorCode(error);
      if (code === 'vault_locked') return;
      // 볼트 상한·바뀐 볼트 파일은 편집 화면과 같은 문장, 그 밖은 저장 실패 문장입니다.
      saveError =
        code === 'limit_exceeded' || code === 'vault_changed'
          ? t.edit.failed[code]
          : t.import.saveFailed;
    } finally {
      saving = false;
    }
  }

  /** 흔적 정리 안내의 줄입니다. 가져온 것에 따라 달라집니다. */
  const cleanupRows = $derived.by(() => {
    if (cleanup === undefined) return [];
    const list: { text: string; sub?: string; mono?: boolean }[] = [{ text: t.cleanup.file }];
    if (windows) list.push({ text: t.cleanup.tabs, sub: t.cleanup.tabsSub });
    if (cleanup.keys.length > 0) {
      list.push({
        text: t.cleanup.keys(cleanup.keys.length),
        sub: cleanup.keys.join(', '),
        mono: true,
      });
    }
    if (cleanup.passwords > 0) list.push({ text: t.cleanup.passwords(cleanup.passwords) });
    return list;
  });

  function finish() {
    cleanup = undefined;
    onback();
  }

  onDestroy(() => {
    closeFile();
    clearTimeout(timer);
    round += 1;
    if (source !== undefined) source.value = '';
    clearRows();
  });
</script>

<div class="screen" inert={cleanup !== undefined}>
  <SettingsHeader back={t.settings.backToVault} title={t.import.title} {onback}>
    {#snippet actions()}
      <div class="actions">
        <Button type="button" variant="secondary" disabled={saving} onclick={openFile}>
          {t.import.openFile}
        </Button>
        <Button type="button" variant="primary" disabled={!canSave} onclick={save}>
          {t.import.action(pickedCount)}
        </Button>
      </div>
    {/snippet}
  </SettingsHeader>
  <div class="body">
    <section class="source">
      <label for="pv-import-src">{t.import.source}</label>
      <textarea
        id="pv-import-src"
        bind:this={source}
        spellcheck="false"
        autocomplete="off"
        autocapitalize="off"
        placeholder={t.import.placeholder}
        aria-invalid={inputError === undefined ? undefined : 'true'}
        aria-describedby="pv-import-msg"
        {oninput}></textarea>
      {#if inputError === undefined}
        <span id="pv-import-msg" class="hint">
          {opened === undefined ? t.import.hint : t.import.fileOpened(opened)}
        </span>
      {:else}
        <span id="pv-import-msg" class="hint error">
          <Icon name="error" size={16} />{inputError}
        </span>
      {/if}
    </section>
    <section class="found" aria-live="polite">
      <h2>{t.import.recognised(recognised)}</h2>
      {#if saveError !== undefined}
        <Notice role="note" tone="bg" text={saveError} />
      {/if}
      {#if rows.length === 0}
        <p class="empty">{t.import.emptyList}</p>
      {:else}
        <div class="list">
          {#each shown as view, index (index)}
            <CheckRow
              kind={view.row.kind}
              title={view.title}
              detail={view.detail}
              label={view.label}
              checked={picked[index] === true}
              onchange={(checked) => (picked[index] = checked)}
            />
          {/each}
        </div>
      {/if}
      {#if saveError === undefined}
        <Notice role="note" tone="bg" text={t.import.notice} />
      {/if}
    </section>
  </div>
</div>

{#if cleanup !== undefined}
  <Dialog
    aria-labelledby="pv-cleanup-title"
    kind="confirm"
    title={t.cleanup.title}
    body={t.cleanup.body(cleanup.count)}
    secondary={{ label: t.cleanup.later, onclick: finish }}
    primary={{ label: t.cleanup.done, onclick: finish }}
    onclose={finish}
  >
    <div class="steps">
      {#each cleanupRows as step (step.text)}
        <label class="step">
          <input type="checkbox" />
          <span class="step-text">
            <span>{step.text}</span>
            {#if step.sub !== undefined}
              <span class={['step-sub', { mono: step.mono }]}>{step.sub}</span>
            {/if}
          </span>
        </label>
      {/each}
    </div>
  </Dialog>
{/if}

<style>
  /* 바탕 글자는 14px, 줄 높이 1.45입니다(이름표와 제목은 이 줄 높이를 이어받음). */
  .screen {
    display: flex;
    flex-direction: column;
    min-height: 100%;
    background: var(--bg);
    font-size: 14px;
    line-height: 1.45;
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
  }

  /* 두 열: 왼쪽 붙여넣은 내용, 오른쪽 인식한 항목(panel). 좁으면 줄을 바꿔 쌓습니다. */
  .body {
    flex: 1;
    display: flex;
    flex-wrap: wrap;
    align-items: stretch;
  }

  section {
    flex: 1 1 520px;
    min-width: 0;
    display: flex;
    flex-direction: column;
    padding: var(--space-6) 28px 28px;
  }

  .source {
    gap: var(--space-2);
  }

  .found {
    gap: var(--space-4);
    background: var(--panel);
    border-left: 1px solid var(--line);
  }

  .source > label,
  h2 {
    margin: 0;
    font-size: 13px;
    font-weight: 500;
    color: var(--text-2);
  }

  textarea {
    flex: 1;
    display: block;
    width: 100%;
    min-height: 420px;
    padding: 14px var(--space-4);
    border: 1px solid var(--field-line);
    border-radius: var(--radius-lg);
    background: var(--field);
    color: var(--text);
    font-family: var(--font-mono);
    font-size: 13px;
    line-height: 22px;
    resize: none;
  }

  textarea::placeholder {
    color: inherit;
    opacity: 0.68;
  }

  textarea:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: 2px;
  }

  textarea[aria-invalid='true'] {
    border-color: var(--danger);
  }

  .hint {
    font-size: 13px;
    color: var(--muted);
  }

  .hint.error {
    display: flex;
    align-items: flex-start;
    gap: 6px;
    color: var(--danger);
  }

  .hint.error > :global(svg) {
    flex: 0 0 auto;
    margin-top: 1px;
  }

  .empty {
    margin: 0;
    padding: var(--space-6) 0;
    font-size: 13px;
    line-height: 19px;
    color: var(--muted);
  }

  .list {
    display: flex;
    flex-direction: column;
    border: 1px solid var(--line);
    border-radius: var(--radius-lg);
    background: var(--bg);
    overflow: hidden;
  }

  /* 흔적 정리 안내의 줄: 줄 위마다 rule 선, 묶음 아래에도 rule 선입니다. */
  .steps {
    display: flex;
    flex-direction: column;
    /* 제목·본문 묶음과 줄 사이는 16px입니다(대화상자 안 간격 8px에 더함). */
    margin-top: var(--space-2);
    border-bottom: 1px solid var(--rule);
  }

  .step {
    display: flex;
    gap: var(--space-3);
    padding: var(--space-3) 0;
    border-top: 1px solid var(--rule);
    cursor: pointer;
  }

  .step > input {
    margin-top: 2px;
  }

  .step-text {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .step-sub {
    font-size: 13px;
    color: var(--muted);
  }

  .step-sub.mono {
    font-family: var(--font-mono);
  }
</style>
