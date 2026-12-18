<!--
  이름표, 입력 칸, 안내 문구 한 줄로 이루어진 입력 필드입니다.

  kind
  - text: 보통 칸입니다.
  - secret: 비밀값 칸입니다. 가린 채로 두고 오른쪽 eye 버튼(revealLabel, 대상까지)으로 드러냅니다.
  - master: 마스터 비밀번호 칸입니다. 항상 type=password이고 eye 버튼을 둘 수 없습니다.
    값을 Svelte 상태에 담지 않도록 value를 받지 않습니다. 소비자는 name으로 폼에서 읽고 곧바로 비웁니다.

  비밀값을 치는 칸(secret, master, mono)은 맞춤법 검사·자동 완성·자동 대문자·자동 고침을 끕니다.
  오류는 테두리를 danger로 바꾸고 칸 아래에 error 아이콘과 문구를 적으며, aria-invalid와
  aria-describedby를 겁니다. 확인됨은 check 아이콘과 "맞습니다"(confirmedText로 바꿈)이고 초록색을 쓰지 않습니다.

  action: 칸 오른쪽에 같은 줄로 둘 버튼입니다. 이름표와 안내 문구는
  칸과 버튼 줄의 위아래에 그대로 둡니다. 버튼 사이 간격은 space-2입니다.
-->
<script lang="ts">
  import type { Snippet } from 'svelte';
  import type { HTMLInputAttributes } from 'svelte/elements';
  import Icon from '../icons/Icon.svelte';
  import { useMessages } from '../i18n/context';

  interface Common {
    id: string;
    label: string;
    /** desk 44px(데스크톱 편집 칸), touch 52px(모바일과 단계 화면) */
    size?: 'desk' | 'touch';
    /** 복구 키 단어, 환경변수 값처럼 비밀값을 그대로 치는 칸만 모노스페이스로 둡니다. */
    mono?: boolean;
    name?: string;
    hint?: string;
    /** 무엇이 틀렸고 어떻게 고치는지 한 줄로 적습니다. 있으면 hint 대신 보입니다. */
    error?: string;
    /** 입력이 맞으면 "맞습니다"를 보입니다. */
    confirmed?: boolean;
    /** 확인됨 문구를 바꿉니다. 없으면 "맞습니다"입니다. 예: "두 비밀번호가 같습니다" */
    confirmedText?: string;
    /** 비밀번호 강도 1~4단계입니다. 계산은 소비자가 합니다. */
    strength?: 1 | 2 | 3 | 4;
    /** 칸 오른쪽에 같은 줄로 둘 버튼입니다. */
    action?: Snippet;
  }

  interface Text extends Common {
    kind?: 'text';
    value?: string;
    revealLabel?: never;
  }

  interface Secret extends Common {
    kind: 'secret';
    value?: string;
    /** eye 버튼의 aria-label입니다. "비밀번호 보기", "DATABASE_URL 값 보기" */
    revealLabel: string;
  }

  interface Master extends Common {
    kind: 'master';
    name: string;
    value?: never;
    revealLabel?: never;
  }

  type Props = Text | Secret | Master;

  let {
    id,
    label,
    kind = 'text',
    size = 'touch',
    mono = false,
    name,
    hint,
    error,
    confirmed = false,
    confirmedText,
    strength,
    revealLabel,
    action,
    value = $bindable(''),
  }: Props = $props();

  const t = useMessages();
  let shown = $state(false);

  const secret = $derived(kind !== 'text' || mono);
  const type = $derived(kind === 'secret' && !shown ? 'password' : 'text');
  const messageId = $derived(`${id}-message`);
  // 칸 아래 한 줄은 오류, 확인됨, 안내 중 하나입니다.
  const message = $derived(
    error !== undefined ? 'error' : confirmed ? 'ok' : hint !== undefined ? 'hint' : undefined,
  );
  const attrs: HTMLInputAttributes = $derived({
    id,
    name,
    autocomplete: 'off',
    spellcheck: secret ? 'false' : undefined,
    autocapitalize: secret ? 'off' : undefined,
    autocorrect: secret ? 'off' : undefined,
    'aria-invalid': message === 'error' ? 'true' : undefined,
    'aria-describedby': message && messageId,
  });
</script>

{#snippet box()}
  <div class={['field-box', size, { mono, trail: kind === 'secret', error: message === 'error' }]}>
    {#if kind === 'master'}
      <input type="password" {...attrs} />
    {:else}
      <input {type} {...attrs} bind:value />
    {/if}
    {#if kind === 'secret'}
      <button
        type="button"
        aria-label={revealLabel}
        aria-pressed={shown}
        aria-controls={id}
        onclick={() => (shown = !shown)}
      >
        <Icon name={shown ? 'eye-off' : 'eye'} size={18} />
      </button>
    {/if}
  </div>
{/snippet}

<div class="field">
  <label for={id}>{label}</label>
  {#if action}
    <div class="row">
      {@render box()}
      {@render action()}
    </div>
  {:else}
    {@render box()}
  {/if}
  {#if strength !== undefined}
    {@const word = t().field.strength[strength]}
    <div class="meter" role="img" aria-label={t().field.strengthLabel(strength, word)}>
      <span class="bars">
        {#each [1, 2, 3, 4] as step (step)}
          <span class={{ on: step <= strength }}></span>
        {/each}
      </span>
      <span class="word" aria-hidden="true">{word}</span>
    </div>
  {/if}
  {#if message === 'error'}
    <span class="message error" id={messageId}><Icon name="error" size={16} />{error}</span>
  {:else if message === 'ok'}
    <span class="message ok" id={messageId}>
      <Icon name="check" size={16} />{confirmedText ?? t().field.confirmed}
    </span>
  {:else if message === 'hint'}
    <span class="message" id={messageId}>{hint}</span>
  {/if}
</div>

<style>
  .field {
    display: flex;
    flex-direction: column;
    gap: 6px;
    min-width: 0;
  }

  label {
    font-size: 13px;
    font-weight: 500;
    color: var(--text-2);
  }

  .row {
    display: flex;
    align-items: flex-start;
    gap: var(--space-2);
  }

  .row > .field-box {
    flex: 1;
    min-width: 0;
  }

  .field-box {
    gap: var(--space-1);
    min-height: 52px;
    padding: 0 14px;
    border-radius: var(--radius-lg);
  }

  .field-box.desk {
    min-height: var(--touch-min);
    border-radius: var(--radius-md);
  }

  .field-box.trail {
    padding-right: var(--space-1);
  }

  .field-box.desk.trail {
    padding-right: 0;
  }

  .field-box.error {
    border-color: var(--danger);
  }

  input {
    /* 터치·단계 화면 입력은 body-lg 16px입니다. iOS는 그보다 작은 칸에서 화면을 확대합니다. */
    font-size: 16px;
  }

  .desk input {
    font-size: 14px;
  }

  .mono input {
    font-family: var(--font-mono);
  }

  button {
    display: flex;
    flex: 0 0 var(--touch-min);
    align-items: center;
    justify-content: center;
    width: var(--touch-min);
    height: var(--touch-min);
    padding: 0;
    border: 0;
    border-radius: var(--radius-lg);
    background: transparent;
    color: var(--text-2);
    cursor: pointer;
  }

  .desk button {
    align-self: stretch;
    height: auto;
    border-radius: var(--radius-md);
  }

  button:hover {
    background: var(--raised);
  }

  .meter {
    display: flex;
    align-items: center;
    gap: var(--space-3);
  }

  .bars {
    display: flex;
    flex: 1;
    gap: var(--space-1);
  }

  /* 막대는 text 한 가지 색입니다. 빨강과 초록으로 구분하지 않습니다. */
  .bars span {
    flex: 1;
    height: 4px;
    border-radius: var(--radius-full);
    background: var(--line-3);
  }

  .bars span.on {
    background: var(--text);
  }

  .word {
    font-size: 13px;
    font-weight: 600;
  }

  /* 입력 칸 오류와 안내는 한 줄로 적습니다. 좁은 창에서는 자연스럽게 넘어갑니다. */
  .message {
    display: flex;
    align-items: flex-start;
    gap: 6px;
    font-size: 13px;
    color: var(--muted);
  }

  .message :global(svg) {
    flex: 0 0 auto;
    margin-top: 1px;
  }

  .message.ok :global(svg) {
    color: var(--text);
  }

  .message.error {
    color: var(--danger);
  }
</style>
