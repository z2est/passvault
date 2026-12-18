<!--
  항목 추가·편집 화면입니다.
  메인 화면의 상세 열 자리에 놓입니다.

  - 머리: "항목 편집"(새 항목은 "새 항목"), 보조 줄(수정 시각, 편집만), "취소"(secondary)와 "저장"(primary).
  - 공개 칸(제목, 태그, 아이디, URL)은 처음 보인 값에서 바뀐 것만 보냅니다(그대로면 null). 태그는 쉼표로 나눕니다.
  - 비밀 칸(비밀번호, 메모·본문, 환경변수 값)은 SecretInput입니다. 기존 값을 미리 받지 않고 "바꾸지 않음"이 기본이며,
    eye로 한 칸씩 vault_reveal로 불러옵니다. 값은 Svelte 상태에 담지 않고 저장할 때 칸에서 읽습니다.
  - 환경변수: 이름 칸(공개)과 값 칸, 줄 삭제, "변수 추가", ".env 붙여넣기"(저장할 때 Rust가 나눔). 충돌한 변수는 고르기
    전에는 이름·값을 바꿀 수 없습니다(상세의 "이 값 사용").
  - 파일: 고른 파일 이름과 크기, "다른 파일로 바꾸기"(vault_pick_file, Rust가 대화상자를 엶), "파일로 저장"(vault_export_file).
    동기화 폴더를 고르면 Main이 저장 경고 대화상자를 띄웁니다(onexport).
  - 새 항목은 머리 아래 종류 칩을 두고 "항목 삭제"를 두지 않습니다.
  - "항목 삭제"는 ondelete로 Main에 알리고 Main이 삭제 확인 대화상자를 띄웁니다(뒤 화면 inert도 Main).
  - 저장이 실패하면 칸을 그대로 두고 본문 맨 위에 Notice로 알립니다(편집 내용을 조용히 잃지 않음).
  - 드러낸 값은 이 화면의 RevealController가 관리하고 사라질 때 destroy합니다. 가릴 때 불러온 값을 고치지 않았으면 버립니다.
-->
<script lang="ts">
  import {
    Button,
    Icon,
    Notice,
    RevealController,
    TextField,
    getTier,
    type Messages,
  } from '@passvault/ui';
  import { onDestroy } from 'svelte';
  import {
    KIND_ORDER,
    changed,
    envNameErrors,
    envRows,
    hasSecret,
    parseTags,
    sameTags,
    tagsText,
    textOf,
    type EnvRow,
  } from '../../lib/editForm';
  import { editedText, fileSizeText } from '../../lib/format';
  import {
    MAX_ENV_PASTE,
    MAX_ENV_VARS,
    MAX_PUBLIC_INPUT,
    MAX_SECRET_FIELD,
    MAX_TAGS,
    errorCode,
    type Backend,
    type EntryDetail,
    type EntryEdit,
    type EntryKind,
    type ExportResult,
    type PickedFile,
  } from '../../lib/ipc';
  import SecretInput from './SecretInput.svelte';

  interface Props {
    t: Messages;
    backend: Backend;
    /** 고칠 항목의 상세입니다. 없으면 새 항목입니다. */
    detail?: EntryDetail | undefined;
    /** 새 항목의 처음 종류입니다. */
    kind?: EntryKind;
    /** 수정 시각을 적을 때의 "지금"(밀리초)입니다. */
    now: number;
    onsaved: (id: string) => void;
    oncancel: () => void;
    ondelete: () => void;
    /** 내보내기가 동기화 폴더라 묻습니다(Main이 저장 경고 대화상자를 띄움). */
    onexport: (result: Extract<ExportResult, { result: 'confirm' }>) => void;
  }

  let {
    t,
    backend,
    detail,
    kind: initialKind = 'login',
    now,
    onsaved,
    oncancel,
    ondelete,
    onexport,
  }: Props = $props();

  // 편집을 여는 순간의 값으로 칸을 채웁니다(뒤의 상세 갱신이 친 값을 덮지 않게).
  // svelte-ignore state_referenced_locally
  const initial = {
    title: detail?.title ?? '',
    tags: detail?.tags ?? [],
    username: textOf(detail, 'username'),
    url: textOf(detail, 'url'),
    fileName: detail?.fileName ?? null,
    fileSize: textOf(detail, 'file_size'),
  };
  // svelte-ignore state_referenced_locally
  const editing = detail;
  // svelte-ignore state_referenced_locally
  let kind = $state<EntryKind>(detail?.kind ?? initialKind);
  let title = $state(initial.title);
  let tags = $state(tagsText(initial.tags));
  let username = $state(initial.username);
  let url = $state(initial.url);
  const initialRows = envRows(editing);
  let rows = $state<EnvRow[]>(initialRows);
  let nextRow = initialRows.length;
  let picked = $state<PickedFile>();
  let saving = $state(false);
  let error = $state<string>();

  let password = $state<SecretInput>();
  let notes = $state<SecretInput>();
  const values: Record<number, SecretInput | undefined> = $state({});
  let paste = $state<HTMLTextAreaElement>();

  const base = $props.id();
  const tier = getTier();
  // 중간·좁음 구간은 누르는 영역을 44px 이상으로 키운 칸(52px)과 버튼을 씁니다.
  const size = $derived(tier() === 'wide' ? 'desk' : 'touch');
  const reveal = new RevealController(() => {
    // 가릴 때 불러온 값을 고치지 않았으면 버립니다(드러난 칸은 하나뿐이라 모두에 알려도 같음).
    password?.onhide();
    notes?.onhide();
    for (const input of Object.values(values)) input?.onhide();
  });

  const isNew = editing === undefined;
  const fileName = $derived(picked?.name ?? initial.fileName);
  const fileSize = $derived(fileSizeText(picked?.size ?? initial.fileSize));
  const nameErrors = $derived(envNameErrors(rows));
  // 새 항목은 제목이 있어야 하고, 파일 항목은 제목 대신 고른 파일이 있어야 합니다(제목은 파일 이름).
  const canSave = $derived(
    !saving &&
      nameErrors.every((e) => e === undefined) &&
      (!isNew || (kind === 'file' ? picked !== undefined : title.trim() !== '')),
  );
  const edited = $derived(
    editing === undefined ? undefined : editedText(t.main, editing.updatedAt, now),
  );

  /** 그 칸의 기존 값을 받아 옵니다(eye, vault_reveal). */
  const loader = (path: string[]) =>
    editing === undefined
      ? undefined
      : () =>
          backend.vaultReveal(editing.id, path).then(
            (result) => result.value,
            () => undefined,
          );

  function addRow() {
    rows.push({ key: nextRow, name: '', from: null, conflict: false });
    nextRow += 1;
  }

  function removeRow(row: EnvRow) {
    // 줄이 사라지면 bind:this가 그 칸을 비웁니다.
    values[row.key]?.clear();
    rows = rows.filter((other) => other !== row);
  }

  /** 환경변수 목록이 처음과 다르면 저장 뒤의 전체를, 같으면 null입니다. 값은 칸에서 읽습니다. */
  function varsEdit(): EntryEdit['vars'] {
    const vars = rows.map((row) => ({
      name: row.name,
      from: row.from,
      // 새 줄에 값을 치지 않았으면 빈 값(EMPTY='')입니다.
      value: values[row.key]?.read() ?? (row.from === null ? '' : null),
    }));
    const same =
      vars.length === initialRows.length &&
      vars.every((v) => v.from !== null && v.from === v.name && v.value === null);
    return same ? null : vars;
  }

  /** 칸에서 편집을 만듭니다. 상한을 넘으면 undefined(오류를 보임)입니다. */
  function build(): EntryEdit | undefined {
    const tagList = parseTags(tags);
    const fileTitle =
      isNew && kind === 'file' && title.trim() === '' ? (picked?.name ?? '') : title;
    const edit: EntryEdit = {
      id: editing?.id ?? null,
      kind,
      title: changed(initial.title, fileTitle.trim()),
      tags: sameTags(initial.tags, tagList) ? null : tagList,
      username: kind === 'login' ? changed(initial.username, username.trim()) : null,
      url: kind === 'login' ? changed(initial.url, url.trim()) : null,
      password: kind === 'login' ? (password?.read() ?? null) : null,
      notes: kind === 'login' || kind === 'note' ? (notes?.read() ?? null) : null,
      vars: kind === 'env' ? varsEdit() : null,
      envPaste:
        kind === 'env' && paste !== undefined && paste.value.trim() !== '' ? paste.value : null,
      file: kind === 'file' && picked !== undefined,
    };
    const publicTexts = [edit.title, edit.username, edit.url, ...(edit.tags ?? [])];
    const tooLong =
      publicTexts.some((text) => text !== null && text.length > MAX_PUBLIC_INPUT) ||
      (edit.tags?.length ?? 0) > MAX_TAGS ||
      [edit.password, edit.notes, ...(edit.vars ?? []).map((v) => v.value)].some(
        (text) => text !== null && text.length > MAX_SECRET_FIELD,
      ) ||
      (edit.vars?.length ?? 0) > MAX_ENV_VARS ||
      (edit.envPaste?.length ?? 0) > MAX_ENV_PASTE;
    if (tooLong) {
      error = t.edit.tooLong;
      return undefined;
    }
    return edit;
  }

  function failedText(code: string | undefined): string {
    const failed = t.edit.failed;
    return code !== undefined && code in failed
      ? failed[code as keyof typeof failed]
      : failed.other;
  }

  /** 명령 하나를 부르고, 실패하면 칸을 그대로 둔 채 본문 맨 위에 알립니다. */
  async function attempt(run: () => Promise<void>) {
    error = undefined;
    try {
      await run();
    } catch (failure) {
      error = failedText(errorCode(failure));
    }
  }

  async function save() {
    if (!canSave) return;
    reveal.hide();
    error = undefined;
    const edit = build();
    if (edit === undefined) return;
    saving = true;
    await attempt(async () => onsaved((await backend.vaultSaveEntry(edit)).id));
    saving = false;
  }

  const pickFile = () =>
    attempt(async () => {
      picked = (await backend.vaultPickFile()) ?? picked;
    });

  const exportFile = () =>
    attempt(async () => {
      if (editing === undefined) return;
      const result = await backend.vaultExportFile(editing.id);
      if (result.result === 'confirm') onexport(result);
    });

  onDestroy(() => {
    reveal.destroy();
    if (paste !== undefined) paste.value = '';
    // 고른 첨부를 저장하지 않고 떠나면 Rust가 들고 있는 평문을 버립니다.
    if (picked !== undefined) void backend.vaultUnpickFile().catch(() => undefined);
  });
</script>

<form
  class={['edit', tier()]}
  aria-labelledby={`${base}-title`}
  onsubmit={(event) => {
    event.preventDefault();
    void save();
  }}
>
  <header class="head">
    <div class="titles">
      <h1 id={`${base}-title`} class="t-title-detail">
        {isNew ? t.edit.headingNew : t.edit.headingEdit}
      </h1>
      {#if edited !== undefined}<span class="meta">{edited}</span>{/if}
    </div>
    <div class="actions">
      <Button type="button" variant="secondary" size="desk" onclick={oncancel}>
        {t.action.cancel}
      </Button>
      <Button type="submit" variant="primary" size="desk" disabled={!canSave}>
        {t.action.save}
      </Button>
    </div>
  </header>

  <div class="body">
    {#if error !== undefined}
      <Notice role="note" text={error} tone="bg" />
    {/if}

    {#if isNew}
      <div class="kinds" role="group" aria-label={t.edit.kind}>
        {#each KIND_ORDER as option (option)}
          <button
            type="button"
            class={['chip', { on: kind === option }]}
            aria-pressed={kind === option}
            onclick={() => (kind = option)}
          >
            {t.edit.kinds[option]}
          </button>
        {/each}
      </div>
    {/if}

    <div class="grid">
      <TextField id={`${base}-name`} label={t.main.field.title} {size} bind:value={title} />
      <TextField
        id={`${base}-tags`}
        label={t.main.field.tags}
        {size}
        hint={t.edit.tagsHint}
        bind:value={tags}
      />
      {#if kind === 'login'}
        <TextField id={`${base}-user`} label={t.main.field.username} {size} bind:value={username} />
        <TextField id={`${base}-url`} label={t.main.field.url} {size} bind:value={url} />
      {/if}
    </div>

    {#if kind === 'login'}
      <SecretInput
        bind:this={password}
        id={`${base}-pw`}
        label={t.main.field.password}
        revealLabel={t.label.showPassword}
        hideLabel={t.label.hideField(t.main.fieldInline.password)}
        existing={hasSecret(editing, ['password'])}
        {size}
        {reveal}
        onload={loader(['password'])}
      />
    {/if}
    {#if kind === 'login' || kind === 'note'}
      <!-- 로그인의 메모와 메모 항목의 본문은 같은 칸(["notes"])입니다. 본문은 남는 높이를 채웁니다. -->
      {@const label = kind === 'note' ? t.edit.body : t.main.field.notes}
      {@const inline = kind === 'note' ? t.edit.body : t.main.fieldInline.notes}
      <SecretInput
        bind:this={notes}
        id={`${base}-notes`}
        {label}
        revealLabel={t.main.showField(inline)}
        hideLabel={t.label.hideField(inline)}
        existing={hasSecret(editing, ['notes'])}
        {size}
        multiline
        tall={kind === 'note'}
        {reveal}
        onload={loader(['notes'])}
      />
    {/if}
    {#if kind === 'env'}
      <div class="vars">
        <span class="label">{t.edit.variables}</span>
        {#each rows as row, n (row.key)}
          {@const nameError = nameErrors[n]}
          {@const shownName = row.name === '' ? t.edit.variableName(n + 1) : row.name}
          <div class="var">
            <input
              class="name"
              type="text"
              aria-label={t.edit.variableName(n + 1)}
              aria-invalid={nameError !== undefined ? 'true' : undefined}
              spellcheck="false"
              autocomplete="off"
              autocapitalize="off"
              disabled={row.conflict}
              bind:value={row.name}
            />
            {#if row.conflict}
              <!-- 충돌한 변수는 고르기 전에는 값을 바꿀 수 없습니다(상세의 "이 값 사용"). -->
              <span class="conflicted">{t.conflict.needsChoice(2)}</span>
            {:else}
              <SecretInput
                bind:this={values[row.key]}
                id={`${base}-env-${row.key}`}
                ariaLabel={t.edit.variableValue(shownName)}
                revealLabel={t.label.showValue(shownName)}
                hideLabel={t.label.hideValue(shownName)}
                existing={row.from !== null}
                {size}
                mono
                {reveal}
                onload={row.from === null ? undefined : loader(['env', row.from])}
              />
            {/if}
            <button
              type="button"
              class="icon"
              aria-label={t.edit.deleteVariable(shownName)}
              onclick={() => removeRow(row)}
            >
              <Icon name="trash" size={16} />
            </button>
          </div>
          {#if nameError !== undefined}
            <span class="error">
              <Icon name="error" size={16} />
              {nameError === 'invalid' ? t.edit.nameInvalid : t.edit.nameDuplicate}
            </span>
          {/if}
        {/each}
        <button type="button" class="add" onclick={addRow}>
          <Icon name="add" size={16} />{t.edit.addVariable}
        </button>
      </div>
      <div class="paste">
        <label for={`${base}-paste`}>{t.edit.pasteEnv}</label>
        <textarea
          bind:this={paste}
          id={`${base}-paste`}
          rows="3"
          spellcheck="false"
          autocomplete="off"
          autocapitalize="off"
          placeholder={t.edit.pastePlaceholder}></textarea>
        <span class="hint">{t.edit.pasteHint}</span>
      </div>
    {:else if kind === 'file'}
      <div class="file-field">
        <span class="label">{t.edit.file}</span>
        <div class="file">
          <span class="file-icon"><Icon name="file" size={20} /></span>
          <span class="file-text">
            {#if fileName !== null}
              <span class="file-name">{fileName}</span>
              <span class="file-size">{fileSize}</span>
            {/if}
          </span>
          <Button type="button" variant="secondary" size="desk" onclick={pickFile}>
            {fileName === null ? t.edit.chooseFile : t.edit.replaceFile}
          </Button>
          {#if !isNew}
            <Button type="button" variant="secondary" size="desk" onclick={exportFile}>
              {t.edit.exportFile}
            </Button>
          {/if}
        </div>
        <span class="hint">{t.edit.fileLimit}</span>
      </div>
      {#if !isNew}
        <Notice role="note" text={t.edit.exportNotice} tone="bg" />
      {/if}
    {/if}

    {#if !isNew}
      <div class="foot">
        <Button type="button" variant="danger-quiet" size="desk" icon="trash" onclick={ondelete}>
          {t.edit.deleteItem}
        </Button>
      </div>
    {/if}
  </div>
</form>

<style>
  /* 데스크톱 편집 영역의 글자(줄 높이 1.45)입니다. */
  .edit {
    display: flex;
    flex-direction: column;
    min-height: 100%;
    background: var(--panel);
    font-size: 14px;
    line-height: 1.45;
  }

  .head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-4);
    padding: var(--space-6) 28px var(--space-5);
    border-bottom: 1px solid var(--line);
  }

  .titles {
    flex: 1 1 260px;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
  }

  h1 {
    margin: 0;
  }

  .meta {
    font-size: 13px;
    color: var(--muted);
  }

  .actions {
    display: flex;
    gap: var(--space-2);
  }

  .body {
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 18px;
    padding: var(--space-6) 28px 28px;
  }

  .grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 18px var(--space-4);
  }

  .kinds {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }

  .chip {
    min-height: var(--touch-min);
    padding: 0 var(--space-3);
    border: 1px solid var(--line-3);
    border-radius: var(--radius-full);
    background: transparent;
    font: inherit;
    font-size: 14px;
    color: var(--text-2);
    cursor: pointer;
  }

  .chip:hover {
    background: var(--raised);
  }

  .chip.on {
    border-color: var(--sel-line);
    background: var(--raised);
    font-weight: 600;
    color: var(--text);
  }

  .label,
  label {
    font-size: 13px;
    font-weight: 500;
    color: var(--text-2);
  }

  .vars {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  .var {
    display: grid;
    grid-template-columns: minmax(0, 220px) minmax(0, 1fr) var(--touch-min);
    gap: var(--space-2);
  }

  .name {
    min-width: 0;
    height: var(--touch-min);
    padding: 0 var(--space-3);
    border: 1px solid var(--field-line);
    border-radius: var(--radius-md);
    background: var(--field);
    font-family: var(--font-mono);
    font-size: 13px;
    font-weight: 500;
    color: var(--text);
  }

  .name:focus-visible,
  textarea:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: 2px;
  }

  .name[aria-invalid='true'] {
    border-color: var(--danger);
  }

  .name:disabled {
    background: var(--raised);
    color: var(--muted);
  }

  .conflicted {
    display: flex;
    align-items: center;
    min-width: 0;
    padding: 0 var(--space-3);
    font-size: 13px;
    color: var(--warn);
  }

  .icon {
    display: flex;
    align-items: center;
    justify-content: center;
    width: var(--touch-min);
    height: var(--touch-min);
    padding: 0;
    border: 0;
    border-radius: var(--radius-md);
    background: transparent;
    color: var(--text-2);
    cursor: pointer;
  }

  .icon:hover {
    background: var(--raised);
  }

  .error {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 13px;
    color: var(--danger);
  }

  .add {
    align-self: flex-start;
    display: flex;
    align-items: center;
    gap: 6px;
    min-height: var(--control-desk);
    padding: 0 var(--space-3) 0 var(--space-2);
    border: 1px solid var(--line-2);
    border-radius: var(--radius-sm);
    background: transparent;
    font: inherit;
    font-size: 13px;
    font-weight: 500;
    color: var(--text-2);
    cursor: pointer;
  }

  .add:hover {
    background: var(--raised);
  }

  .paste,
  .file-field {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  textarea {
    display: block;
    width: 100%;
    height: 84px;
    padding: 10px var(--space-3);
    border: 1px solid var(--field-line);
    border-radius: var(--radius-md);
    background: var(--field);
    font-family: var(--font-mono);
    font-size: 13px;
    line-height: 20px;
    color: var(--text);
    resize: none;
  }

  textarea::placeholder {
    color: inherit;
    opacity: 0.68;
  }

  .hint {
    font-size: 13px;
    color: var(--muted);
    white-space: pre-line;
  }

  .file {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-3);
    min-height: 64px;
    padding: var(--space-2) 10px var(--space-2) 14px;
    border: 1px solid var(--line);
    border-radius: var(--radius-md);
    background: var(--bg);
  }

  .file-icon {
    flex: 0 0 20px;
    display: flex;
    justify-content: center;
    color: var(--muted);
  }

  .file-text {
    flex: 1 1 160px;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 1px;
  }

  .file-name {
    font-weight: 500;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .file-size {
    font-size: 13px;
    color: var(--muted);
  }

  /* 중간·좁음 구간: 열 안쪽 여백을 줄이고, 누르는 영역을 44px 이상으로 둡니다. */
  .medium .head,
  .narrow .head {
    padding: var(--space-5) var(--space-5) var(--space-4);
  }

  .medium .body,
  .narrow .body {
    padding: var(--space-5) var(--space-5) var(--space-6);
  }

  .narrow .grid {
    grid-template-columns: minmax(0, 1fr);
  }

  /* 중간·좁음 구간은 열이 좁아 이름 칸(220px 고정)이 값 칸을 누르지 않게 비율로 나눕니다. */
  .medium .var,
  .narrow .var {
    grid-template-columns: minmax(0, 2fr) minmax(0, 3fr) var(--touch-min);
  }

  .medium .name,
  .narrow .name {
    height: 52px;
    border-radius: var(--radius-lg);
    font-size: 16px;
  }

  .medium .add,
  .narrow .add {
    min-height: var(--touch-min);
  }

  .medium textarea,
  .narrow textarea {
    font-size: 16px;
  }

  .foot {
    margin-top: auto;
    padding-top: 18px;
    border-top: 1px solid var(--line);
  }
</style>
