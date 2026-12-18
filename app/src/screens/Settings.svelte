<!--
  설정. 목록 열 없이 묶음을 둡니다.

  - 묶음: 보안(자동 잠금, 클립보드 자동 삭제, 마스터 비밀번호 변경, 복구 키 재발급)과 데이터(백업 내보내기, 백업에서
    가져오기)를 둡니다. 데이터의 "메모장에서 가져오기"는 메모장
    가져오기 화면(Import)을 엽니다(onimport, App이 띄움). 오른쪽 열의 "브라우저 확장" 묶음은 settings/Extension입니다.
    기기 묶음과 "동기화 되돌리기"는 그 기능이 생기는 단계에서 더하고 그 전에는 보이지 않습니다. 화면(화면 모드, 언어) 묶음도 같은
    원칙으로 그 기능이 생길 때(언어·테마 저장 위치) 더합니다(누를 곳이 없는 줄을 두지 않음).
  - 백업: "백업 내보내기"와 "백업에서 가져오기"는 흐름 컴포넌트(backup/Export, backup/Restore)를 띄웁니다. 흐름이
    떠 있는 동안 설정 화면은 inert입니다. 아무것도 쓰지 못하고 끝난 오류는 위 Notice 하나로 알립니다(보조 버튼: 다시 시도,
    다른 폴더 선택, 업데이트 방법, 골라서 가져오기). 합칠 수 없거나 새로 더할 것이 없으면 Rust가 복원을 남겨 두고, 그
    Notice의 "골라서 가져오기"가 같은 백업의 고르기 목록(Restore start="pick")을 엽니다. Notice가 사라지면(다른 일을
    시작함, 설정을 떠남) 남겨 둔 복원을 버립니다(restore_cancel).
  - 화면: 설정 → 시간 목록(SettingChoice), 비밀번호 변경(ChangePassword), 복구 키 재발급(Reissue) → 새 24단어
    (SetupRecovery 재사용) → 세 단어 확인(SetupVerify 재사용). "유출이 의심됩니다"를 켠 변경도 같은 24단어·확인으로
    이어집니다. 24단어·확인 화면의 "이전"은 키 교체를 버리고(rotate_cancel) 시작한 화면으로 돌아갑니다(단어를 다시
    보여 줄 수 없음, 처음 설정과 같음).
  - 결과는 설정 화면 맨 위 Notice 하나입니다. 새 결과가 앞의 것을 대신하고 설정을 나가면
    지웁니다. 보안 설정을 기본값으로 되돌렸다는 알림의 "설정 열기"로 들어오면 같은 문구를 이 자리에 둡니다.
  - 설정을 떠나거나 사라지면(잠금) 확인을 기다리는 키 교체를 버립니다.
  - 창이 초점을 다시 받으면 설정을 다시 읽습니다(시스템 설정에서 알림을 켜면 알림 줄이 사라짐, 등록 상태).
  - 브라우저 확장 묶음의 "다시 등록" 결과(시스템 폴더에 남음 + "폴더 열기", 실패)와 확장 설정 저장 실패도 위 Notice
    하나로 알립니다.
-->
<script lang="ts">
  import { Icon, Notice, messages, type Locale } from '@passvault/ui';
  import { onDestroy, onMount } from 'svelte';
  import {
    backupActionButton,
    backupNotice,
    offersPick,
    type BackupErrorCode,
  } from '../lib/backupNotice';
  import type { Backend, RotateResult, SettingKey, SettingsView } from '../lib/ipc';
  import { APP_VERSION } from '../lib/version';
  import type { Viewport } from '../lib/viewport.svelte';
  import Export from './backup/Export.svelte';
  import Restore from './backup/Restore.svelte';
  import SetupRecovery from './SetupRecovery.svelte';
  import SetupVerify from './SetupVerify.svelte';
  import ChangePassword from './settings/ChangePassword.svelte';
  import Extension, { type ExtensionNotice } from './settings/Extension.svelte';
  import Reissue from './settings/Reissue.svelte';
  import SettingChoice from './settings/SettingChoice.svelte';
  import SettingsHeader from './settings/SettingsHeader.svelte';
  import UpdateHelp from './settings/UpdateHelp.svelte';
  import { SETTING_VALUES, durationText } from './settings/values';

  interface Props {
    backend: Backend;
    viewport: Viewport;
    locale: Locale;
    /** 볼트로 돌아갑니다. */
    onback: () => void;
    /** 보안 설정을 기본값으로 되돌렸다는 알림에서 들어왔습니다. */
    reset?: boolean;
    /** 메모장 가져오기를 엽니다(데이터 묶음). */
    onimport: () => void;
  }

  let { backend, viewport, locale, onback, reset = false, onimport }: Props = $props();

  const t = $derived(messages[locale]);

  /** 키 교체를 시작한 화면입니다(24단어·확인의 "이전"이 돌아갈 곳, 끝난 뒤의 문구). */
  type Origin = 'leaked' | 'reissue';
  type View =
    | { name: 'home' }
    | { name: 'choice'; key: SettingKey }
    | { name: 'change' }
    | { name: 'reissue' }
    | { name: 'words'; origin: Origin }
    | { name: 'verify'; origin: Origin; verify: number[] };
  let view = $state<View>({ name: 'home' });
  let values = $state<SettingsView>();
  /** 설정 위 Notice입니다(한 화면에 하나). */
  type Done = 'reset' | 'password' | Origin | 'load';
  // svelte-ignore state_referenced_locally
  let done = $state<{ what: Done; blobs?: RotateResult } | undefined>(
    reset ? { what: 'reset' } : undefined,
  );
  let rotating = false;
  /** 떠 있는 백업 흐름입니다. round는 같은 흐름을 다시 시작할 때 오릅니다. */
  type Flow = 'export' | 'restore';
  let flow = $state<{ kind: Flow; round: number; pick?: boolean }>();
  let rounds = 0;
  /** 백업 흐름이 아무것도 쓰지 못하고 끝난 오류입니다(Notice 하나로 알림). */
  let backupError = $state<{ code: BackupErrorCode; kind: Flow }>();
  /** "업데이트 방법" 대화상자를 열었습니다. */
  let helping = $state(false);
  /** 브라우저 확장 묶음이 설정 위 Notice로 알린 것입니다. */
  let extNotice = $state<ExtensionNotice>();

  async function load() {
    try {
      values = await backend.settingsGet();
    } catch {
      done = { what: 'load' };
    }
  }

  onMount(() => {
    const reload = () => void load();
    window.addEventListener('focus', reload);
    void load();
    return () => window.removeEventListener('focus', reload);
  });

  /** 확인을 기다리는 키 교체를 버립니다(없어도 됨). */
  function dropRotation() {
    if (!rotating) return;
    rotating = false;
    backend.rotateCancel().catch(() => undefined);
  }

  onDestroy(dropRotation);

  /** 24단어·확인 화면의 "이전": 키 교체를 버리고 시작한 화면으로 돌아갑니다(단어를 다시 보여 줄 수 없음). */
  function restart(origin: Origin) {
    dropRotation();
    view = { name: origin === 'leaked' ? 'change' : 'reissue' };
  }

  /** 키 교체를 시작했습니다(새 24단어로). */
  function rotated(origin: Origin) {
    rotating = true;
    view = { name: 'words', origin };
  }

  function home(result?: Done, blobs?: RotateResult) {
    if (result !== undefined)
      done = blobs === undefined ? { what: result } : { what: result, blobs };
    view = { name: 'home' };
    void load();
  }

  /** 앞의 백업 오류 Notice를 지웁니다. "골라서 가져오기"를 보인 Notice였으면 Rust가 남겨 둔 복원도 버립니다. */
  function clearBackupError(keep = false) {
    if (backupError !== undefined && offersPick(backupError.code) && !keep) {
      backend.restoreCancel().catch(() => undefined);
    }
    backupError = undefined;
  }

  onDestroy(() => clearBackupError());

  /** 설정 줄을 누르면 앞의 결과 Notice를 지우고 그 화면을 엽니다. */
  function open(next: View) {
    done = undefined;
    extNotice = undefined;
    clearBackupError();
    view = next;
  }

  /** 백업 흐름을 시작합니다. 앞의 결과 Notice를 지웁니다. pick은 남겨 둔 복원으로 골라서 가져오기입니다. */
  function start(kind: Flow, pick = false) {
    done = undefined;
    extNotice = undefined;
    clearBackupError(pick);
    rounds += 1;
    flow = { kind, round: rounds, pick };
  }

  function ended() {
    flow = undefined;
  }

  function failed(kind: Flow, code: BackupErrorCode) {
    flow = undefined;
    backupError = { code, kind };
  }

  async function apply(key: SettingKey, seconds: number, password: string | null) {
    values = merged(await backend.settingsSet(key, seconds, password));
  }

  /** 바꾼 뒤의 값입니다. 등록 상태와 알림 권한은 그것을 본 명령만 채우므로(null) 앞의 값을 이어 씁니다. */
  function merged(next: SettingsView): SettingsView {
    return {
      ...next,
      extensionRegistration: next.extensionRegistration ?? values?.extensionRegistration ?? null,
      extensionNotifications: next.extensionNotifications ?? values?.extensionNotifications ?? null,
    };
  }

  /** 백업 오류 Notice의 보조 버튼입니다. */
  const backupShown = $derived.by(() => {
    if (backupError === undefined) return undefined;
    const { text, action } = backupNotice(t, backupError.code, backupError.kind);
    const kind = backupError.kind;
    return {
      text,
      action: backupActionButton(t, action, {
        retry: () => start(kind),
        choose: () => start('export'),
        update: () => (helping = true),
        pick: () => start('restore', true),
      }),
    };
  });

  /** 브라우저 확장 묶음의 Notice입니다. 시스템 폴더에 남으면 "폴더 열기"로 그 파일을 Finder에서 보입니다. */
  const extShown = $derived.by(() => {
    if (extNotice === undefined) return undefined;
    if (extNotice === 'remains') {
      return {
        text: t.extension.remains,
        action: {
          label: t.extension.openFolder,
          onclick: () => void backend.extRevealSystemManifest().catch(() => undefined),
        },
      };
    }
    return {
      text: extNotice === 'failed' ? t.extension.reregisterFailed : t.settings.saveFailed,
    };
  });

  /** 브라우저 확장 묶음이 알린 것을 위 Notice로 둡니다(앞의 Notice를 대신함). */
  function noticeFromExtension(notice: ExtensionNotice) {
    done = undefined;
    clearBackupError();
    extNotice = notice;
  }

  const noticeText = $derived.by(() => {
    if (done === undefined) return undefined;
    const lines = [
      {
        reset: t.unlock.settingsReset,
        password: t.settings.donePassword,
        leaked: t.settings.doneLeaked,
        reissue: t.settings.doneReissue,
        load: t.main.loadFailed,
      }[done.what],
    ];
    const blobs = done.blobs;
    if (blobs?.blobsLeft) lines.push(t.settings.doneBlobsLeft);
    if (blobs !== undefined && blobs.blobsUnreadable > 0) {
      lines.push(t.settings.doneBlobsUnreadable(blobs.blobsUnreadable));
    }
    return lines.join('\n');
  });

  /** 데이터 묶음의 줄입니다. 화면을 여는 것이 아니라 백업 흐름을 시작합니다. */
  const dataRows = $derived([
    { label: t.settings.backupExport, kind: 'export' as const },
    { label: t.settings.backupImport, kind: 'restore' as const },
  ]);

  /** 보안 묶음의 줄: 이름, 오른쪽 지금 값(시간 설정만), 여는 화면입니다. */
  const rows = $derived.by(() => {
    const time = (key: SettingKey) =>
      values === undefined ? '' : durationText(t, SETTING_VALUES[key].pick(values));
    return [
      {
        label: t.settings.autoLock,
        value: time('auto_lock'),
        next: { name: 'choice', key: 'auto_lock' } as View,
      },
      {
        label: t.settings.clipboard,
        value: time('clipboard_clear'),
        next: { name: 'choice', key: 'clipboard_clear' } as View,
      },
      { label: t.settings.changePassword, value: undefined, next: { name: 'change' } as View },
      { label: t.settings.reissue, value: undefined, next: { name: 'reissue' } as View },
    ];
  });
</script>

{#if view.name === 'choice'}
  {@const key = view.key}
  <SettingChoice
    {locale}
    {key}
    current={values === undefined ? SETTING_VALUES[key].fallback : SETTING_VALUES[key].pick(values)}
    apply={(seconds, password) => apply(key, seconds, password)}
    onback={() => (view = { name: 'home' })}
  />
{:else if view.name === 'change'}
  <ChangePassword
    {backend}
    {viewport}
    {locale}
    blocked={values?.rotateBlocked ?? null}
    onback={() => (view = { name: 'home' })}
    onchanged={() => home('password')}
    onrotate={() => rotated('leaked')}
  />
{:else if view.name === 'reissue'}
  <Reissue
    {backend}
    {viewport}
    {locale}
    blocked={values?.rotateBlocked ?? null}
    onback={() => (view = { name: 'home' })}
    onnext={() => rotated('reissue')}
  />
{:else if view.name === 'words'}
  {@const origin = view.origin}
  <SetupRecovery
    {viewport}
    {locale}
    onback={() => restart(origin)}
    onfail={() => restart(origin)}
    onnext={(verify) => (view = { name: 'verify', origin, verify })}
    words={() => backend.rotateRecoveryWords()}
    title={t.settings.wordsTitle}
    body={t.settings.wordsBody}
  />
{:else if view.name === 'verify'}
  {@const origin = view.origin}
  <SetupVerify
    {viewport}
    {locale}
    verify={view.verify}
    onback={() => restart(origin)}
    check={(position, word) => backend.rotateCheckWord(position, word)}
    finish={async () => {
      const result = await backend.rotateFinish();
      rotating = false;
      home(origin, result);
    }}
    action={t.settings.finishReissue}
    failed={t.settings.rotateSaveFailed}
    lost="rotate_state"
  />
{:else}
  <div class="screen" inert={flow !== undefined || helping}>
    <SettingsHeader back={t.settings.backToVault} title={t.settings.title} {onback} />
    {#if extShown !== undefined}
      <div class="notice">
        <Notice
          role="note"
          text={extShown.text}
          {...extShown.action === undefined ? {} : { action: extShown.action }}
        />
      </div>
    {:else if backupShown !== undefined}
      <div class="notice">
        <Notice
          role="note"
          text={backupShown.text}
          {...backupShown.action === undefined ? {} : { action: backupShown.action }}
        />
      </div>
    {:else if noticeText !== undefined}
      <div class="notice">
        <Notice role="note" text={noticeText} />
      </div>
    {/if}
    <div class="groups">
      <div class="column">
        <section>
          <h2>{t.settings.security}</h2>
          <div class="group">
            {#each rows as row (row.label)}
              <button type="button" class="row" onclick={() => open(row.next)}>
                <span class="name">{row.label}</span>
                {#if row.value !== undefined}<span class="value">{row.value}</span>{/if}
                <Icon name="chevron-right" size={16} />
              </button>
            {/each}
          </div>
        </section>
        <section>
          <h2>{t.settings.data}</h2>
          <div class="group">
            {#each dataRows as row (row.kind)}
              <button type="button" class="row" onclick={() => start(row.kind)}>
                <span class="name">{row.label}</span>
                <Icon name="chevron-right" size={16} />
              </button>
            {/each}
            <button type="button" class="row" onclick={onimport}>
              <span class="name">{t.settings.importNotes}</span>
              <Icon name="chevron-right" size={16} />
            </button>
          </div>
        </section>
      </div>
      {#if values !== undefined}
        <div class="column">
          <section>
            <h2>{t.extension.title}</h2>
            <div class="group">
              <Extension
                {backend}
                {locale}
                {values}
                onchange={(next) => (values = merged(next))}
                onreload={() => void load()}
                onnotice={noticeFromExtension}
              />
            </div>
          </section>
        </div>
      {/if}
    </div>
  </div>
  {#if flow?.kind === 'export'}
    {#key flow.round}
      <Export {backend} {locale} onclose={ended} onerror={(code) => failed('export', code)} />
    {/key}
  {:else if flow?.kind === 'restore'}
    {#key flow.round}
      <Restore
        {backend}
        {viewport}
        {locale}
        whole={false}
        start={flow.pick ? 'pick' : 'open'}
        onclose={ended}
        onerror={(code) => failed('restore', code)}
        ondone={ended}
      />
    {/key}
  {/if}
  {#if helping}
    <!-- 백업을 만든 앱 버전은 모르므로 볼트가 요구하는 버전 줄을 뺍니다. -->
    <UpdateHelp {locale} current={APP_VERSION} onclose={() => (helping = false)} />
  {/if}
{/if}

<style>
  .screen {
    display: flex;
    flex-direction: column;
    min-height: 100%;
    background: var(--bg);
  }

  .notice {
    width: 100%;
    max-width: 1080px;
    padding: var(--space-5) 28px 0;
  }

  /* 두 열(넓은 창)입니다. 오른쪽 열은 브라우저 확장 묶음이고, 기기 묶음은 그 단계(4단계)에서 그 위에 더합니다. */
  .groups {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(min(380px, 100%), 1fr));
    gap: var(--space-6) 32px;
    width: 100%;
    max-width: 1080px;
    padding: 28px;
  }

  /* 한 열에 묶음을 쌓습니다(보안, 데이터). */
  .column {
    display: flex;
    flex-direction: column;
    gap: var(--space-6);
    min-width: 0;
  }

  section {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  h2 {
    margin: 0;
    padding: 0 var(--space-1);
    font-size: 13px;
    font-weight: 500;
    color: var(--muted);
  }

  .group {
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

  .name {
    flex: 1;
    min-width: 0;
  }

  .value {
    font-size: 13px;
    color: var(--muted);
  }

  .row :global(svg) {
    color: var(--muted);
  }
</style>
