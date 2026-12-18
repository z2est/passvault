<!--
  시간 고르기 목록과 본인 확인 대화상자.

  - 한 줄에 값 하나이고 role="radio"입니다. 지금 값은 raised 바탕, 굵기 600, 오른쪽 check입니다. 기본값 줄에는 값
    옆에 "기본"을 muted로 적습니다. 파일에 목록 밖이지만 범위 안의 값이 있으면 크기 순서 자리에 한 줄을 더해 지금
    값으로 보입니다.
  - 키보드: 목록 하나가 Tab 한 자리입니다(지금 값에 초점). ↑↓로 줄을 옮기고 Enter·Space로 고릅니다(radiogroup).
  - 고르면 바로 적용하고 설정으로 돌아갑니다. 지금 값을 다시 고르면 그냥 돌아갑니다. 지금보다 길게(약하게) 고르면
    대화상자로 마스터 비밀번호를 받아 settings_set에 넘깁니다. 확인하는 동안 "변경"만 비활성이고, 틀리면 칸을 비우고
    칸 아래 오류를 적습니다(초점은 칸). 취소하면 이 목록에 머물고 값은 그대로입니다.
  - 비밀번호는 칸에서 그 자리에서 읽고 곧바로 비웁니다(상태에 담지 않음).
  - 저장하지 못하면 이 화면 맨 위에 Notice 하나("설정을 저장하지 못했습니다")를 두고 아래 안내 Notice는 숨깁니다(한
    화면에 Notice 하나).
-->
<script lang="ts">
  import { Icon, Notice, messages, type Locale } from '@passvault/ui';
  import type { SettingKey } from '../../lib/ipc';
  import ConfirmSetting from './ConfirmSetting.svelte';
  import { SETTING_VALUES, durationText } from './values';
  import SettingsHeader from './SettingsHeader.svelte';

  interface Props {
    locale: Locale;
    key: SettingKey;
    /** 지금 값(초)입니다. */
    current: number;
    /** 값을 적용합니다. 길게 바꿀 때만 password가 있습니다. */
    apply: (seconds: number, password: string | null) => Promise<void>;
    onback: () => void;
  }

  let { locale, key, current, apply, onback }: Props = $props();

  const choices = $derived(SETTING_VALUES[key].choices);
  const fallback = $derived(SETTING_VALUES[key].fallback);

  const t = $derived(messages[locale]);
  const name = $derived(key === 'auto_lock' ? t.settings.autoLock : t.settings.clipboard);
  const body = $derived(key === 'auto_lock' ? t.settings.autoLockBody : t.settings.clipboardBody);
  /** 목록: 고를 수 있는 값과, 목록 밖이면 지금 값(크기 순서 자리)입니다. */
  const values = $derived(
    choices.includes(current) ? [...choices] : [...choices, current].sort((a, b) => a - b),
  );

  let list: HTMLDivElement;
  /** 확인을 기다리는 값(길게 바꿈)입니다. */
  let asking = $state<number>();
  let busy = $state(false);
  let failed = $state(false);

  function choose(seconds: number) {
    if (busy) return;
    failed = false;
    if (seconds === current) {
      onback();
      return;
    }
    if (seconds > current) {
      asking = seconds;
      return;
    }
    void send(seconds);
  }

  /** 짧게(강하게) 바꿉니다. 비밀번호를 묻지 않습니다. */
  async function send(seconds: number) {
    busy = true;
    try {
      await apply(seconds, null);
      onback();
    } catch {
      failed = true;
    } finally {
      busy = false;
    }
  }

  /** 본인 확인 대화상자가 확인한 비밀번호로 길게(약하게) 바꿉니다. 틀린 비밀번호는 대화상자가 다룹니다. */
  async function confirmed(seconds: number, password: string) {
    await apply(seconds, password);
    asking = undefined;
    onback();
  }

  function onkeydown(event: KeyboardEvent) {
    if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return;
    event.preventDefault();
    const rows = [...list.querySelectorAll<HTMLButtonElement>('[role="radio"]')];
    const at = rows.indexOf(document.activeElement as HTMLButtonElement);
    const next =
      rows[Math.min(rows.length - 1, Math.max(0, at + (event.key === 'ArrowDown' ? 1 : -1)))];
    next?.focus();
  }

  const confirmTitle = $derived(
    asking === undefined
      ? ''
      : (key === 'auto_lock' ? t.settings.extendAutoLock : t.settings.extendClipboard)(
          durationText(t, asking, true),
        ),
  );
</script>

<div class="screen" inert={asking !== undefined}>
  <SettingsHeader back={t.settings.backToSettings} title={name} {onback} backDisabled={busy} />
  <div class="content">
    {#if failed}
      <Notice role="note" text={t.settings.saveFailed} />
    {/if}
    <p>{body}</p>
    <div
      bind:this={list}
      class="rows"
      role="radiogroup"
      aria-label={name}
      tabindex="-1"
      {onkeydown}
    >
      {#each values as seconds (seconds)}
        {@const checked = seconds === current}
        <button
          type="button"
          role="radio"
          aria-checked={checked}
          tabindex={checked ? 0 : -1}
          class={['row', { checked }]}
          onclick={() => choose(seconds)}
        >
          <span class="value">
            {durationText(t, seconds)}
            {#if seconds === fallback}<span class="default">{t.settings.default}</span>{/if}
          </span>
          {#if checked}<Icon name="check" size={20} />{:else}<span class="mark"></span>{/if}
        </button>
      {/each}
    </div>
    {#if !failed}
      <Notice role="note" text={t.settings.longerNotice} />
    {/if}
  </div>
</div>

{#if asking !== undefined}
  {@const seconds = asking}
  <ConfirmSetting
    {locale}
    title={confirmTitle}
    apply={(password) => confirmed(seconds, password)}
    oncancel={() => (asking = undefined)}
    onfail={() => {
      asking = undefined;
      failed = true;
    }}
  />
{/if}

<style>
  .screen {
    display: flex;
    flex-direction: column;
    min-height: 100%;
    background: var(--bg);
  }

  .content {
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    width: 100%;
    max-width: 640px;
    padding: 28px;
  }

  p {
    margin: 0;
    font-size: 13px;
    line-height: 19px;
    color: var(--text-2);
  }

  .rows {
    display: flex;
    flex-direction: column;
    border: 1px solid var(--line);
    border-radius: var(--radius-lg);
    background: var(--panel);
    overflow: hidden;
  }

  .row {
    display: flex;
    align-items: center;
    gap: 10px;
    width: 100%;
    min-height: 48px;
    padding: 0 14px;
    border: 0;
    background: transparent;
    font: inherit;
    font-size: 14px;
    color: var(--text);
    text-align: left;
    cursor: pointer;
  }

  .row + .row {
    border-top: 1px solid var(--rule);
  }

  .row:hover {
    background: var(--raised);
  }

  .row.checked {
    background: var(--raised);
    font-weight: 600;
  }

  .value {
    display: flex;
    flex: 1;
    align-items: baseline;
    gap: var(--space-2);
    min-width: 0;
  }

  .default {
    font-size: 13px;
    font-weight: 400;
    color: var(--muted);
  }

  .mark {
    width: 20px;
    height: 20px;
  }
</style>
