<!--
  설정의 "브라우저 확장" 묶음입니다.

  - Switch 두 줄: "브라우저 확장 연결"(켜기는 본인 확인), "확장에서 복사할 때 앱에서 확인"(끄기는 본인 확인, 보조 문구).
    본인 확인은 시간 설정과 같은 대화상자(ConfirmSetting)입니다. 취소하거나 저장하지 못하면 Switch를 지금 값으로
    되돌립니다(Switch는 누르면 스스로 바뀌므로 다시 그림).
  - 묶음 맨 위 조건부 줄은 위에서부터 등록 줄, 알림 줄입니다. 등록 줄은 다른 프로그램이 등록을 바꾼 것을 감지했을 때
    (`changed`)만, 알림 줄은 연결이 켜져 있고 OS 알림을 보낼 수 없을 때만 보입니다.
  - "다시 등록"의 결과 중 시스템 폴더에 남음·실패는 설정 위 Notice로 알립니다(onnotice, 한 화면에 Notice 하나). 경로는
    화면에 적지 않습니다.
  - 묶음의 제목과 테두리는 설정 화면이 다른 묶음과 같이 그리고, 이 컴포넌트는 묶음 안의 줄만 그립니다.
-->
<script lang="ts" module>
  /** 설정 위 Notice로 알릴 것: 시스템 폴더에 남음, 다시 등록 실패, 설정 저장 실패. */
  export type ExtensionNotice = 'remains' | 'failed' | 'save';
</script>

<script lang="ts">
  import { Button, Icon, Switch, messages, type Locale } from '@passvault/ui';
  import type { Backend, ExtensionKey, SettingsView } from '../../lib/ipc';
  import ConfirmSetting from './ConfirmSetting.svelte';

  interface Props {
    backend: Backend;
    locale: Locale;
    values: SettingsView;
    /** 바뀐 설정 값입니다. */
    onchange: (values: SettingsView) => void;
    /** 설정을 다시 읽습니다(다시 등록 뒤 등록 줄). */
    onreload: () => void;
    /** 설정 위 Notice로 알릴 것입니다. */
    onnotice: (notice: ExtensionNotice) => void;
  }

  let { backend, locale, values, onchange, onreload, onnotice }: Props = $props();

  const t = $derived(messages[locale]);
  /** 본인 확인을 기다리는 바꾸기입니다. */
  let asking = $state<{ key: ExtensionKey; enabled: boolean }>();
  /** Switch를 지금 값으로 다시 그릴 때 오릅니다. */
  let round = $state(0);
  let reregistering = $state(false);

  /** 약하게 바꾸는지(연결 켜기, 확인 끄기). */
  const weaker = (key: ExtensionKey, enabled: boolean) =>
    key === 'extension_connection' ? enabled : !enabled;

  function toggle(key: ExtensionKey, enabled: boolean) {
    if (weaker(key, enabled)) {
      asking = { key, enabled };
      return;
    }
    void save(key, enabled, null).catch(fail);
  }

  async function save(key: ExtensionKey, enabled: boolean, password: string | null) {
    onchange(await backend.settingsSet(key, enabled, password));
  }

  /** 본인 확인을 그만두고 Switch를 지금 값으로 되돌립니다. */
  function cancel() {
    asking = undefined;
    round += 1;
  }

  /** 저장하지 못했습니다. Switch를 되돌리고 설정 위 Notice로 알립니다. */
  function fail() {
    cancel();
    onnotice('save');
  }

  async function reregister() {
    reregistering = true;
    try {
      const result = await backend.extReregister();
      if (result === 'remains' || result === 'failed') onnotice(result);
      onreload();
    } catch {
      onnotice('failed');
    } finally {
      reregistering = false;
    }
  }

  const showNotify = $derived(
    values.extensionConnection && values.extensionNotifications === false,
  );
</script>

{#if values.extensionRegistration === 'changed'}
  <div class="cell line" role="alert">
    <span class="mark text"><Icon name="warning" size={16} /></span>
    <span class="message">{t.extension.changed}</span>
    <Button type="button" variant="secondary" disabled={reregistering} onclick={reregister}>
      {t.extension.reregister}
    </Button>
  </div>
{/if}
{#if showNotify}
  <div class="cell line" role="alert">
    <span class="mark"><Icon name="info" size={16} /></span>
    <span class="message">{t.extension.notificationsOff}</span>
    <Button
      type="button"
      variant="secondary"
      onclick={() => void backend.extOpenNotificationSettings().catch(() => undefined)}
    >
      {t.extension.openSystemSettings}
    </Button>
  </div>
{/if}
{#key round}
  <div class="cell">
    <Switch
      size="desk"
      label={t.extension.connection}
      checked={values.extensionConnection}
      onchange={(enabled) => toggle('extension_connection', enabled)}
    />
  </div>
  <div class="cell">
    <Switch
      size="desk"
      label={t.extension.copyConfirm}
      description={t.extension.copyConfirmNote}
      checked={values.extensionCopyConfirm}
      onchange={(enabled) => toggle('extension_copy_confirm', enabled)}
    />
  </div>
{/key}

{#if asking !== undefined}
  {@const { key, enabled } = asking}
  <ConfirmSetting
    {locale}
    title={key === 'extension_connection'
      ? t.extension.turnOnConnection
      : t.extension.turnOffCopyConfirm}
    apply={async (password) => {
      await save(key, enabled, password);
      asking = undefined;
    }}
    oncancel={cancel}
    onfail={fail}
  />
{/if}

<style>
  .cell + .cell {
    border-top: 1px solid var(--rule);
  }

  /* 조건부 줄(아이콘, 두 줄까지의 문장, 보조 버튼). */
  .line {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    min-height: 56px;
    padding: 10px 10px 10px 14px;
  }

  .mark {
    display: flex;
    flex: 0 0 auto;
    color: var(--muted);
  }

  /* 등록 줄의 warning은 text색입니다(warn은 충돌에만). */
  .mark.text {
    color: var(--text);
  }

  .message {
    flex: 1;
    min-width: 0;
    font-size: 13px;
    line-height: 19px;
    white-space: pre-line;
  }
</style>
