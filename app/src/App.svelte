<!--
  앱 루트입니다. 언어와 화면 크기 구간을 컴포넌트에 넘기고, 스플래시에서 다음 화면을 고릅니다.
  - 구간: 루트의 크기를 ResizeObserver로 재어 setTier로 넘깁니다.
  - 앱 시작: 스플래시 → app_status → 볼트가 있으면 잠금 화면, 없으면 시작 화면.
    시작 화면의 "새 볼트 만들기"는 최초 설정(Setup)으로 이어지고, 설정을 마치면 잠금 화면으로 갑니다(실제 앱은 Rust가
    창을 새로 만들어 스플래시부터 다시 시작합니다). "백업 파일에서 복원"은 볼트가 없는 폴더(이전 볼트의 흔적이 남은
    폴더 포함)에 통째로 복원하는 흐름(backup/Restore)을 띄우고, 끝나면 복원한 볼트의 메인 화면으로 갑니다. 열지 못한 오류는
    제목과 시작 방법 사이의 Notice 하나(이전 볼트의 흔적 Notice와 같은 자리, 하나만)로 알립니다.
  - 잠금 화면(Lock)에서 열면 메인 화면(Main)으로 갑니다. 잠그면 Rust가 창을 새로 만듭니다.
  - 메인 화면의 "설정"과 "설정 열기"는 설정(Settings)을 열고, "볼트로 돌아가기"는 메인 화면으로 돌아갑니다.
  - 메인 화면의 앱 밖 변경 Notice "항목 골라서 가져오기"는 볼트 폴더에 남긴 사본에서 골라서 가져오는 흐름
    (backup/Restore start="copy")을 메인 화면 위에 띄웁니다. 가져오면 메인 화면을 다시 그려 목록을 다시 받고, 아무것도
    쓰지 못하고 끝난 오류는 메인 화면의 Notice로 알립니다(설정과 같은 문구, backupNotice).
  - 빈 볼트의 "메모장에서 가져오기"와 설정의 같은 줄은 메모장 가져오기(Import)를 열고, "볼트로 돌아가기"와 흔적
    정리 안내를 닫으면 메인 화면으로 돌아갑니다.
  - 키 입력·누름·휠이 있으면 30초에 한 번까지 note_activity로 알립니다(자동 잠금). 열린 상태뿐
    아니라 처음 설정, 무거운 설정 확인, 복구 키 확인 뒤처럼 Rust가 무언가 들고 있는 동안에도 알립니다.
  - 상태를 묻지 못하면 스플래시에 머뭅니다. 볼트 폴더 오류 화면은 다른 브랜치가 붙입니다.
  - 브라우저 확장: 볼트가 열려 있는 동안 Rust 이벤트 ext-confirm·ext-copied를 듣습니다.
    ext-confirm은 어느 화면 위에든 확인 대화상자(ExtConfirm)를 띄우고 그 뒤 화면을 inert로 둡니다(들을 때 놓친 요청은
    ext_confirm_get으로 한 번 묻습니다). 다른 대화상자가 열려 있으면 그것이 닫힌 뒤에 띄웁니다(대화상자를 겹치지 않음). ext-copied와 대화상자의 "복사"는 Toast(source="extension")로 알립니다. 메인
    화면은 그 화면의 복사 Toast 자리에, 설정·메모장 가져오기·골라서 가져오기는 화면 아래 가운데에 띄웁니다(ExtToast). 잠그면 Rust가 창을
    새로 만들어 대기 요청과 Toast가 함께 사라집니다.
-->
<script lang="ts">
  import { Button, Notice, messages, setLocale, setTier, type Locale } from '@passvault/ui';
  import { onMount } from 'svelte';
  import { backupActionButton, backupNotice, type BackupErrorCode } from './lib/backupNotice';
  import type {
    Backend,
    ConfirmView,
    ExtensionEvents,
    UnlockOpened,
    VaultPresence,
  } from './lib/ipc';
  import { APP_VERSION } from './lib/version';
  import { Viewport } from './lib/viewport.svelte';
  import Restore from './screens/backup/Restore.svelte';
  import ExtConfirm from './screens/ExtConfirm.svelte';
  import ExtToast from './screens/ExtToast.svelte';
  import LaunchLayout from './screens/LaunchLayout.svelte';
  import UpdateHelp from './screens/settings/UpdateHelp.svelte';
  import Lock from './screens/Lock.svelte';
  import Setup from './screens/Setup.svelte';
  import Main from './screens/Main.svelte';
  import Settings from './screens/Settings.svelte';
  import Import from './screens/Import.svelte';

  interface Props {
    backend: Backend & ExtensionEvents;
    locale: Locale;
    /** 수정 시각을 적을 때의 "지금"(밀리초)입니다. 시각 테스트가 고정합니다. */
    clock?: () => number;
    /** 자동 잠금 남은 시간을 셀 때의 단조 시계(밀리초)입니다. 시각 테스트가 고정합니다. */
    monotonic?: () => number;
    /** 복사 알림입니다. 복사할 때 띄웁니다. 시각 테스트가 Toast를 넘깁니다. */
    toast?: { name: string; seconds: number } | undefined;
  }

  let {
    backend,
    locale,
    clock = Date.now,
    monotonic = () => performance.now(),
    toast,
  }: Props = $props();

  setLocale(() => locale);
  const t = $derived(messages[locale]);

  const viewport = new Viewport();
  setTier(() => viewport.tier);
  // 시작 화면의 두 버튼: 데스크톱은 큰 버튼, 좁음은 touch 크기입니다.
  const buttonSize = $derived(viewport.tier === 'narrow' ? 'touch' : 'desk-lg');

  let root: HTMLDivElement;
  $effect(() => viewport.observe(root));

  /** 상태를 받기 전(undefined)이 스플래시입니다. */
  let vault = $state<VaultPresence>();
  /** 시작 화면에서 "새 볼트 만들기"를 눌렀습니다. */
  let creating = $state(false);
  /** 잠금 해제의 결과입니다(열린 화면의 알림). */
  let opened = $state<UnlockOpened>();
  /** 시작 화면에서 "백업 파일에서 복원"을 눌렀습니다. round는 다시 시도할 때 오릅니다. */
  let restoring = $state<{ round: number }>();
  let restoreRounds = 0;
  /** 복원이 아무것도 쓰지 못하고 끝난 오류입니다(시작 화면의 Notice). */
  let restoreError = $state<BackupErrorCode>();
  /** "업데이트 방법" 대화상자(desktop-update-help)를 열었습니다. */
  let helping = $state(false);
  /** 열린 볼트에서 설정을 열었습니다. reset은 보안 설정을 기본값으로 되돌렸다는 알림에서 들어왔다는 뜻입니다. */
  let settings = $state<{ reset: boolean }>();
  /** 열린 볼트에서 메모장 가져오기를 열었습니다. */
  let importing = $state(false);
  /** 메인 화면에서 남긴 사본의 골라서 가져오기를 열었습니다. round는 열 때마다 오릅니다. */
  let picking = $state<{ round: number }>();
  let pickRounds = 0;
  /** 골라서 가져오기가 아무것도 쓰지 못하고 끝난 오류입니다(메인 화면의 Notice). */
  let pickError = $state<BackupErrorCode>();
  /** 가져온 뒤 메인 화면을 다시 그려 목록을 다시 받습니다. */
  let mainRound = $state(0);
  /** 확장 복사의 앱 확인 요청(ext-confirm)입니다. */
  let extConfirm = $state<ConfirmView>();
  /**
   * 화면에 다른 대화상자가 열려 있습니다(삭제 확인, 본인 확인 등). 대화상자 위에 또 대화상자를 띄우지 않으므로 확장 확인은
   * 그것이 닫힐 때까지 기다렸다 띄웁니다. 요청은 Rust가 2분까지 들고 있습니다.
   */
  let otherDialog = $state(false);
  /**
   * 다른 대화상자 때문에 확장 확인을 미뤘습니다. 띄우기 전에 ext_confirm_get으로 다시 묻습니다. 그사이 Rust가 시간이 지난
   * 요청을 버렸으면(null) 띄우지 않고, 남아 있으면 그때의 남은 초로 띄웁니다.
   */
  let deferred = $state(false);
  /** 확장 확인 대화상자를 띄울 때입니다(기다리는 요청이 있고 다른 대화상자가 없으며 다시 묻는 중이 아님). */
  const showExtConfirm = $derived(extConfirm !== undefined && !otherDialog && !deferred);
  // 다른 대화상자는 확장 확인 요청이 기다리는 동안만 봅니다.
  $effect(() => {
    if (extConfirm === undefined) {
      deferred = false;
      return;
    }
    const look = () => {
      otherDialog = root.querySelector('[role="dialog"], [role="alertdialog"]') !== null;
      if (otherDialog) deferred = true;
    };
    const observer = new MutationObserver(look);
    observer.observe(root, { childList: true, subtree: true });
    look();
    return () => observer.disconnect();
  });
  // 미룬 요청은 다른 대화상자가 닫힌 뒤 다시 묻습니다. 그사이 새 요청이 왔거나 잠갔으면 답을 버립니다.
  $effect(() => {
    if (extConfirm === undefined || otherDialog || !deferred) return;
    const asked = extConfirm;
    const settle = (view: ConfirmView | null) => {
      if (extConfirm !== asked) return;
      extConfirm = view ?? undefined;
      deferred = false;
    };
    backend.extConfirmGet().then(settle, () => settle(null));
  });
  /** 확장 요청으로 넣은 복사의 Toast입니다. round는 새 복사마다 오릅니다. */
  let extToast = $state<{ name: string; seconds: number; round: number }>();
  let extToastRounds = 0;

  /** 확장 복사를 Toast로 알립니다. 남은 초는 Rust가 아는 값입니다. 이름은 메인 화면 복사와 같은 꼴입니다. */
  function showExtensionToast(title: string, field: 'username' | 'password', seconds: number) {
    extToastRounds += 1;
    extToast = {
      name: t.main.quick.copyName(title, t.main.fieldInline[field]),
      seconds,
      round: extToastRounds,
    };
  }

  // 볼트가 열려 있는 동안만 확장 이벤트를 듣습니다. 놓친 확인 요청은 한 번 묻습니다.
  $effect(() => {
    if (vault !== 'unlocked') return;
    let stopped = false;
    const stops: (() => void)[] = [];
    const keep = (stop: () => void) => (stopped ? stop() : stops.push(stop));
    backend.onExtConfirm((view) => (extConfirm = view)).then(keep, () => undefined);
    backend
      .onExtCopied((copied) => showExtensionToast(copied.title, copied.field, copied.seconds))
      .then(keep, () => undefined);
    backend.extConfirmGet().then(
      (view) => {
        if (view !== null && !stopped) extConfirm = view;
      },
      () => undefined,
    );
    return () => {
      stopped = true;
      for (const stop of stops) stop();
      extConfirm = undefined;
      extToast = undefined;
    };
  });

  // 메인 화면 밖(설정, 메모장 가져오기)이나 메인 화면을 덮은 골라서 가져오기의 확장 복사 Toast는 메인 화면처럼 1초마다
  // Rust가 아는 남은 초를 받아 적고, 비워졌거나 다른 내용으로 바뀌었으면 닫습니다. 메인 화면은 자기 복사 Toast 자리에서
  // 같은 일을 합니다. 골라서 가져오기 동안 메인 화면은 inert라 그 안의 Toast는 알려지지 않으므로 여기서 띄웁니다.
  const overlayToast = $derived(
    extToast !== undefined && (settings !== undefined || importing || picking !== undefined),
  );
  $effect(() => {
    if (!overlayToast) return;
    const timer = setInterval(() => {
      const round = extToast?.round;
      backend.clipboardStatus().then(
        (status) => {
          if (extToast === undefined || extToast.round !== round) return;
          extToast = status.seconds === null ? undefined : { ...extToast, seconds: status.seconds };
        },
        () => undefined,
      );
    }, 1000);
    return () => clearInterval(timer);
  });

  /** note_activity를 다시 부르기까지의 간격입니다. 자동 잠금 확인 간격(5초)보다 길고 잠금 시간(1분 이상)보다 짧습니다. */
  const ACTIVITY_EVERY_MS = 30_000;
  let lastActivity = -Infinity;
  /** Rust의 자동 잠금 시계가 마지막으로 되돌아간 때(잠금 해제, note_activity)입니다. 메인 화면이 남은 시간을 셉니다. */
  // svelte-ignore state_referenced_locally
  let activityAt = $state(monotonic());

  function onactivity() {
    const now = monotonic();
    if (now - lastActivity < ACTIVITY_EVERY_MS) return;
    lastActivity = now;
    backend.noteActivity().then(
      () => {
        activityAt = now;
      },
      () => undefined,
    );
  }

  function startRestore() {
    restoreError = undefined;
    restoreRounds += 1;
    restoring = { round: restoreRounds };
  }

  function startPick() {
    pickError = undefined;
    pickRounds += 1;
    picking = { round: pickRounds };
  }

  function restoreFailed(code: BackupErrorCode) {
    restoring = undefined;
    if (code === 'vault_exists') {
      // 그 사이 볼트가 생겼습니다(다른 창). 상태를 다시 물어 그 화면을 따릅니다.
      backend.appStatus().then(
        (status) => {
          vault = status.vault;
        },
        () => undefined,
      );
      return;
    }
    restoreError = code;
  }

  function lock() {
    // 실제 앱은 Rust가 창을 새로 만들어 아래가 돌지 않습니다. 가짜 백엔드에서는 잠금 화면으로 돌아갑니다.
    backend.lock().then(
      () => {
        opened = undefined;
        settings = undefined;
        importing = false;
        picking = undefined;
        pickError = undefined;
        vault = 'locked';
      },
      () => undefined,
    );
  }

  onMount(() => {
    backend.appStatus().then(
      (status) => {
        vault = status.vault;
      },
      () => {
        // 스플래시에 머뭅니다(위 주석).
      },
    );
  });
</script>

{#snippet launchContent()}
  <h1 class="t-title-lock">{t.launch.startTitle}</h1>
  {#if vault === 'none' || vault === 'remnants'}
    <!-- 옛 볼트의 흔적이 남은 폴더에서는 새 볼트를 만들지 않습니다.
         Notice와 비활성 버튼만 둡니다. -->
    {#if restoreError !== undefined}
      {@const shown = backupNotice(t, restoreError, 'restore')}
      {@const action = backupActionButton(t, shown.action, {
        retry: startRestore,
        update: () => (helping = true),
      })}
      <Notice role="note" text={shown.text} {...action === undefined ? {} : { action }} />
    {:else if vault === 'remnants'}
      <Notice role="note" text={t.launch.remnants} />
    {/if}
    <div class="choices">
      <Button
        type="button"
        variant="primary"
        size={buttonSize}
        disabled={vault === 'remnants'}
        onclick={() => (creating = true)}
      >
        {t.launch.createVault}
      </Button>
      <Button type="button" variant="secondary" size={buttonSize} onclick={startRestore}>
        {t.launch.restoreBackup}
      </Button>
    </div>
  {/if}
{/snippet}

<svelte:window onkeydown={onactivity} onpointerdown={onactivity} onwheel={onactivity} />

<div class="app" bind:this={root} inert={showExtConfirm}>
  {#if vault === 'locked'}
    <Lock
      {backend}
      {viewport}
      {locale}
      onunlocked={(result) => {
        opened = result;
        activityAt = monotonic();
        vault = 'unlocked';
      }}
    />
  {:else if vault === 'unlocked' && importing}
    <Import {backend} {locale} onback={() => (importing = false)} />
    {@render extensionToast()}
  {:else if vault === 'unlocked' && settings !== undefined}
    <Settings
      {backend}
      {viewport}
      {locale}
      reset={settings.reset}
      onback={() => (settings = undefined)}
      onimport={() => {
        settings = undefined;
        importing = true;
      }}
    />
    {@render extensionToast()}
  {:else if vault === 'unlocked'}
    <div class="host" inert={picking !== undefined}>
      {#key mainRound}
        <Main
          {backend}
          {locale}
          {opened}
          onlock={lock}
          onsettings={(reset) => {
            // 알림은 설정 위로 옮깁니다. 볼트로 돌아오면 목록 위에 다시 두지 않습니다.
            if (reset && opened !== undefined) opened = { ...opened, settingsRejected: false };
            pickError = undefined;
            settings = { reset };
          }}
          onimport={() => {
            pickError = undefined;
            importing = true;
          }}
          onpickimport={startPick}
          {pickError}
          {activityAt}
          {monotonic}
          {clock}
          {toast}
          extensionToast={extToast}
          onappcopy={() => (extToast = undefined)}
        />
      {/key}
    </div>
    {#if picking}
      {#key picking.round}
        <Restore
          {backend}
          {viewport}
          {locale}
          whole={false}
          start="copy"
          back={t.settings.backToVault}
          onclose={() => (picking = undefined)}
          onerror={(code) => {
            picking = undefined;
            pickError = code;
          }}
          ondone={() => {
            picking = undefined;
            mainRound += 1;
          }}
        />
      {/key}
      {@render extensionToast()}
    {/if}
  {:else if vault === 'none' && creating}
    <Setup
      {backend}
      {viewport}
      {locale}
      onexit={() => (creating = false)}
      ondone={(status) => {
        creating = false;
        vault = status.vault;
      }}
    />
  {:else}
    <div class="host" inert={restoring !== undefined || helping}>
      <LaunchLayout {viewport} content={vault && launchContent} />
    </div>
    {#if restoring}
      {#key restoring.round}
        <Restore
          {backend}
          {viewport}
          {locale}
          whole
          onclose={() => (restoring = undefined)}
          onerror={restoreFailed}
          ondone={() => {
            // 복원한 볼트는 열려 있습니다. 잠금 해제의 결과와 같이 메인 화면으로 갑니다.
            restoring = undefined;
            opened = {
              result: 'unlocked',
              settingsRejected: false,
              fromBackup: false,
              setAside: false,
            };
            activityAt = monotonic();
            vault = 'unlocked';
          }}
        />
      {/key}
    {/if}
    {#if helping}
      <!-- 백업을 만든 앱 버전은 모르므로 볼트가 요구하는 버전 줄을 뺍니다(desktop-update-help). -->
      <UpdateHelp {locale} current={APP_VERSION} onclose={() => (helping = false)} />
    {/if}
  {/if}
</div>

{#snippet extensionToast()}
  {#if extToast !== undefined}
    <ExtToast name={extToast.name} seconds={extToast.seconds} size="desk" />
  {/if}
{/snippet}

{#if showExtConfirm && extConfirm !== undefined}
  {#key extConfirm.request}
    <ExtConfirm
      {backend}
      {locale}
      view={extConfirm}
      onclose={() => (extConfirm = undefined)}
      oncopied={(seconds) => {
        if (extConfirm !== undefined)
          showExtensionToast(extConfirm.title, extConfirm.field, seconds);
      }}
    />
  {/key}
{/if}

<style>
  :global(html),
  :global(body),
  :global(#app) {
    height: 100%;
  }

  .host {
    height: 100%;
  }

  .app {
    height: 100%;
    /* 낮은 창의 단계 화면은 화면 전체가 세로로 스크롤합니다. */
    overflow-y: auto;
  }

  /* 두 버튼이 한 줄에 들어가지 않으면 줄을 바꿔 쌓고, 채운 버튼이 위입니다. */
  .choices {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
  }

  .choices > :global(button) {
    max-width: 100%;
  }

  h1 {
    margin: 0;
  }
</style>
