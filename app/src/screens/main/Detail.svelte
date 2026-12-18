<!--
  메인 화면의 상세 열입니다.
  - 머리: 제목(title-detail), 보조 줄(넓음: 환경변수 수, 수정 시각, 태그 / 중간: 수정 시각), 동작 버튼(".env 전체 복사"는
    환경변수만, "편집"). "편집"은 onedit으로 Main에 알립니다. 충돌한 항목은 ".env 전체 복사"를 비활성으로 둡니다(값을
    고르기 전에는 복사되지 않음).
  - 복사: 칸의 복사는 oncopy(경로, Toast에 적을 이름), ".env 전체 복사"는 oncopyenv(변수 수)로 Main에 알립니다.
    Rust가 클립보드에 넣고 값은 오지 않습니다. 충돌한 칸(기기별 줄, 값이 둘 이상인 공개 칸)과 제목·크기에는 복사가
    없습니다.
  - 충돌이면 Banner 하나를 맨 위에 둡니다. 기기 이름은 4단계가 정할 때까지 "기기 1"처럼 적습니다.
  - 환경변수는 SecretRow 표, 그 밖의 항목은 DetailField 묶음입니다. 가린 값은 고정 표시이고 실제 값과 상관없습니다.
    "보기"를 누르면 onreveal로 그 칸 하나만 Rust에서 받아 옵니다(Main이 RevealController로 관리).
  - 충돌한 비밀 칸은 SecretRow의 기기별 줄로 펼칩니다. 값은 Rust가 준 끝 네 글자뿐입니다. "이 값 사용"은 onresolve로
    Main에 알리고 Main이 vault_resolve로 고른 값을 새 도트로 씁니다.
  - 공개 칸이 충돌하면(제목 포함) 같은 이름표 아래 기기별 줄(값, "이 값 사용")을 둡니다. 고르기 전에는 복사가 없습니다.
  - 넓음 구간은 상세 내용을 detail-max(880px)까지 늘리고 왼쪽에 붙입니다. 머리 아래 구분선만 열 끝까지 긋습니다.
  - Toast(toast)는 중간 구간은 열 맨 아래, 넓음 구간은 내용 아래에 둡니다.
-->
<script lang="ts">
  import {
    Banner,
    Button,
    DetailField,
    Notice,
    SecretRow,
    Toast,
    getTier,
    type Messages,
  } from '@passvault/ui';
  import {
    classifyWhen,
    editedText,
    fieldLabel,
    fileSizeText,
    titleText,
    whenText,
  } from '../../lib/format';
  import type { ConflictValue, EntryDetail, FieldView, TextConflictValue } from '../../lib/ipc';

  interface Props {
    t: Messages;
    detail: EntryDetail;
    now: number;
    /** 드러낸 칸의 값입니다. 가려진 칸은 undefined입니다. */
    revealed: (key: string) => string | undefined;
    onreveal: (key: string, path: string[]) => void;
    /** 칸 하나를 복사합니다. name은 Toast 문장의 대상("비밀번호", "DATABASE_URL")입니다. */
    oncopy: (path: string[], name: string) => void;
    /** 환경변수 전체를 .env 형식으로 복사합니다. count는 변수 수입니다. */
    oncopyenv: (count: number) => void;
    toast?: { name: string; seconds: number; source?: 'app' | 'extension' } | undefined;
    /** "편집"을 눌렀습니다. */
    onedit?: (() => void) | undefined;
    /** 충돌한 칸에서 "이 값 사용"을 눌렀습니다. install과 counter는 고른 값의 도트입니다. */
    onresolve?: ((path: string[], install: string, counter: number) => void) | undefined;
  }

  let { t, detail, now, revealed, onreveal, oncopy, oncopyenv, toast, onedit, onresolve }: Props =
    $props();

  const tier = getTier();
  const wide = $derived(tier() === 'wide');

  const keyOf = (path: string[]) => `${detail.id}/${path.join('/')}`;
  const isEnv = $derived(detail.kind === 'env');
  const title = $derived(titleText(t, detail));

  type ConflictedSecret = Extract<FieldView, { class: 'secret' }> & { conflict: ConflictValue[] };

  /** 충돌한 비밀 칸(값이 둘 이상)입니다. */
  function isConflictedSecret(field: FieldView): field is ConflictedSecret {
    return field.class === 'secret' && field.conflict !== null;
  }

  /** 추가 칸 ID 순서(이름표 번호)입니다. */
  const extras = $derived([
    ...new Set(detail.fields.filter((f) => f.path[0] === 'extra').map((f) => f.path[1] ?? '')),
  ]);

  const envRows = $derived(detail.fields.filter((f) => f.path[0] === 'env'));
  const conflicted = $derived(
    detail.fields.filter(
      (f) => isConflictedSecret(f) || (f.class === 'text' && f.values.length > 1),
    ),
  );

  /** 충돌 값을 쓴 설치마다 번호를 붙입니다(설치 ID 순서). 비밀 칸과 공개 칸의 충돌을 함께 셉니다. */
  const devices = $derived(
    [
      ...new Set(
        detail.fields.flatMap((f) =>
          f.class !== 'file' && f.conflict !== null ? f.conflict.map((v) => v.install) : [],
        ),
      ),
    ].sort(),
  );
  const deviceName = (install: string) => t.main.device(devices.indexOf(install) + 1);

  const banner = $derived.by(() => {
    if (!detail.conflict || conflicted.length === 0) return undefined;
    const first = conflicted[0];
    const name =
      conflicted.length === 1 && first !== undefined
        ? fieldLabel(t.main, first.path, extras)
        : t.main.banner.fields(conflicted.length);
    const values = Math.max(
      ...conflicted.map((f) =>
        isConflictedSecret(f) ? f.conflict.length : f.class === 'text' ? f.values.length : 0,
      ),
    );
    return {
      what: t.main.banner.what(name, Math.max(devices.length, 2)),
      safe: isEnv ? t.main.banner.safeEnv(values) : t.main.banner.safe(values),
    };
  });

  const edited = $derived(editedText(t.main, detail.updatedAt, now));
  const tagLine = $derived(detail.tags.map(t.main.tag).join(' '));

  /** "이 값 사용"이 넘긴 줄 ID(`설치 ID:카운터`)를 Main에 알립니다. */
  function pick(path: string[], optionId: string) {
    const [install, counter] = optionId.split(':');
    if (install !== undefined && counter !== undefined) onresolve?.(path, install, Number(counter));
  }

  /** 충돌 값 하나의 기기별 줄입니다. value는 보일 값(비밀 칸은 끝 네 글자만 보이게 가린 값)입니다. */
  function deviceRow(conflict: ConflictValue | TextConflictValue, value: string) {
    const device = deviceName(conflict.install);
    return {
      id: `${conflict.install}:${conflict.counter}`,
      device,
      when:
        conflict.updatedAt === null ? '' : whenText(t.main, classifyWhen(conflict.updatedAt, now)),
      value,
      useLabel: t.label.useDeviceValue(device),
    };
  }

  /** 충돌한 공개 칸의 기기별 줄입니다. 값은 가리지 않습니다. */
  const textOptions = (values: TextConflictValue[]) => values.map((v) => deviceRow(v, v.value));

  /** 충돌한 비밀 칸의 기기별 줄입니다. 넓음 구간은 점 여덟, 중간·좁음은 넷이고 점의 수는 실제 값과 상관없습니다. */
  function options(values: ConflictValue[]) {
    const dots = wide ? '••••••••' : '••••';
    return values.map((v) => deviceRow(v, `${dots}${v.tail}`));
  }

  /** 상세 묶음에 둘 칸입니다(환경변수 밖). */
  const ORDER = [
    'title',
    'username',
    'password',
    'url',
    'file_name',
    'file_size',
    'extra',
    'notes',
  ];
  const groupFields = $derived(
    detail.fields
      .filter((f) => f.path[0] !== 'env' && f.class !== 'file')
      // 제목은 머리에 있으므로 충돌했을 때만 줄로 둡니다.
      .filter((f) => !(f.path[0] === 'title' && f.class === 'text' && f.values.length < 2))
      .sort((a, b) => ORDER.indexOf(a.path[0] ?? '') - ORDER.indexOf(b.path[0] ?? '')),
  );
  const tagsAfter = $derived(
    groupFields.findIndex((f) => f.path[0] === 'notes' || f.path[0] === 'extra'),
  );
</script>

{#snippet tagsRow()}
  {#if detail.tags.length > 0}
    <DetailField id={`${detail.id}/tags`} label={t.main.field.tags} value={tagLine} />
  {/if}
{/snippet}

<div class={['detail', tier()]}>
  <header class="head">
    <div class={['inner', 'head-inner', { stacked: !wide && isEnv }]}>
      <div class="titles">
        <h1 class="t-title-detail">{title}</h1>
        <div class="meta">
          {#if wide && isEnv}<span>{t.main.envCount(envRows.length)}</span>{/if}
          {#if edited !== undefined}<span>{edited}</span>{/if}
          {#if wide && tagLine !== ''}<span>{tagLine}</span>{/if}
        </div>
      </div>
      <div class="actions">
        {#if isEnv}
          <!-- 충돌을 해결하기 전에는 비활성입니다. -->
          <Button
            type="button"
            variant="primary"
            size="desk"
            disabled={detail.conflict}
            onclick={() => oncopyenv(envRows.length)}
          >
            {t.main.copyEnv}
          </Button>
        {/if}
        <Button type="button" variant="secondary" size="desk" onclick={() => onedit?.()}>
          {t.action.edit}
        </Button>
      </div>
    </div>
  </header>

  <div class="inner body">
    {#if banner !== undefined}
      <Banner role="status" what={banner.what} safe={banner.safe} />
    {/if}
    {#if detail.fields.some((f) => f.class === 'file' && f.unreadable)}
      <!-- 키 교체 뒤 새 키로 옮기지 못한 첨부입니다. -->
      <Notice role="note" text={t.main.fileUnreadable} />
    {/if}

    {#if isEnv}
      <div class="detail-group table">
        {#each envRows as field (field.path.join('/'))}
          {@const name = field.path[1] ?? ''}
          {@const key = keyOf(field.path)}
          <SecretRow
            id={key}
            {name}
            value={revealed(key)}
            showLabel={t.label.showValue(name)}
            copyLabel={t.label.copyValue(name)}
            conflict={isConflictedSecret(field) ? options(field.conflict) : undefined}
            onshow={() => onreveal(key, field.path)}
            oncopy={() => oncopy(field.path, name)}
            onpick={(id) => pick(field.path, id)}
          />
        {/each}
        {#if wide}
          <!-- 변수 추가와 .env 붙여넣기는 편집 화면에서 합니다. -->
          <button type="button" class="add" onclick={() => onedit?.()}>{t.main.addVariable}</button>
        {/if}
      </div>
    {:else if groupFields.length > 0 || detail.tags.length > 0}
      <div class="detail-group group">
        {#each groupFields as field, n (field.path.join('/'))}
          {@const label = fieldLabel(t.main, field.path, extras)}
          {@const inline = fieldLabel(t.main, field.path, extras, true)}
          {@const key = keyOf(field.path)}
          {#if n === tagsAfter}{@render tagsRow()}{/if}
          {#if field.class === 'text' && field.conflict !== null}
            <DetailField
              id={key}
              {label}
              value=""
              conflict={textOptions(field.conflict)}
              onpick={(id) => pick(field.path, id)}
            />
          {:else if field.class === 'text'}
            {#each field.values as value, i (i)}
              <DetailField
                id={`${key}#${i}`}
                {label}
                value={field.path[0] === 'file_size' ? fileSizeText(value) : value}
                copy={field.path[0] === 'file_size' ||
                field.path[0] === 'title' ||
                field.values.length > 1
                  ? undefined
                  : { label: t.main.copyField(inline), oncopy: () => oncopy(field.path, label) }}
              />
            {/each}
          {:else if field.class === 'secret' && field.conflict === null}
            <DetailField
              id={key}
              {label}
              secret
              value={revealed(key)}
              show={{ label: t.main.showField(inline) }}
              copy={{ label: t.main.copyField(inline), oncopy: () => oncopy(field.path, label) }}
              onshow={() => onreveal(key, field.path)}
            />
          {/if}
        {/each}
        {#if tagsAfter === -1}{@render tagsRow()}{/if}
      </div>
      {#each groupFields.filter(isConflictedSecret) as field (field.path.join('/'))}
        {@const inline = fieldLabel(t.main, field.path, extras, true)}
        <div class="detail-group table">
          <SecretRow
            id={keyOf(field.path)}
            name={fieldLabel(t.main, field.path, extras)}
            showLabel={t.main.showField(inline)}
            copyLabel={t.main.copyField(inline)}
            conflict={options(field.conflict)}
            onpick={(id) => pick(field.path, id)}
          />
        </div>
      {/each}
    {/if}

    {#if toast !== undefined}
      <div class="toast">
        <Toast
          name={toast.name}
          seconds={toast.seconds}
          source={toast.source ?? 'app'}
          size={wide ? 'desk' : 'touch'}
        />
      </div>
    {/if}
  </div>
</div>

<style>
  .detail {
    display: flex;
    flex-direction: column;
    min-height: 100%;
  }

  /* 넓음: 내용은 detail-max(안쪽 여백 포함)까지, 열의 왼쪽에 붙입니다. */
  .wide .inner {
    width: 100%;
    max-width: var(--detail-max);
  }

  .head {
    flex: 0 0 auto;
  }

  .wide .head {
    border-bottom: 1px solid var(--line);
  }

  .head-inner {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-start;
    gap: var(--space-4);
  }

  .wide .head-inner {
    padding: var(--space-6) 28px var(--space-5);
  }

  .medium .head-inner,
  .narrow .head-inner {
    flex-wrap: nowrap;
    gap: var(--space-3);
    padding: var(--space-5) var(--space-5) 0;
  }

  .head-inner.stacked {
    flex-direction: column;
  }

  .titles {
    flex: 1 1 260px;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  .medium .titles,
  .narrow .titles {
    flex: 1 1 auto;
    gap: var(--space-1);
  }

  .stacked .titles {
    flex: 0 0 auto;
  }

  h1 {
    margin: 0;
    overflow-wrap: anywhere;
  }

  .meta {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-1) 14px;
    font-size: 13px;
    color: var(--muted);
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
  }

  .body {
    flex: 1 1 auto;
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
  }

  .wide .body {
    padding: var(--space-5) 28px 28px;
  }

  .medium .body,
  .narrow .body {
    padding: var(--space-4) var(--space-5) var(--space-6);
  }

  /* 환경변수 표(components.css .pv-table): base.css .detail-group에서 반경(lg)과 바탕(bg)만 다릅니다. */
  .table {
    border-radius: var(--radius-lg);
    background: var(--bg);
  }

  .group {
    background: var(--bg);
  }

  .add {
    min-height: var(--touch-min);
    padding: 0 14px;
    border: 0;
    background: transparent;
    font: inherit;
    font-size: 13px;
    color: var(--muted);
    text-align: left;
    cursor: pointer;
  }

  .add:hover {
    background: var(--raised);
  }

  .wide .toast {
    align-self: flex-start;
  }

  .medium .toast,
  .narrow .toast {
    margin-top: auto;
  }
</style>
