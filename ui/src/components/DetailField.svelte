<!--
  항목 상세에서 값 하나를 보여 주는 읽기 전용 줄입니다.
  위에 이름표(muted), 아래에 값이고, 오른쪽에 그 값에 쓸 수 있는 동작만 아이콘 버튼으로 둡니다.
  - 공개 정보(아이디, URL): value를 보여 주고 copy만 둡니다. 태그: copy 없이 value만 보입니다.
  - 비밀값(secret): 가린 채로 보여 주고 eye와 copy를 둡니다. eye는 RevealController를 거쳐 한 번에 한 줄만
    드러냅니다. 값은 보기를 눌렀을 때(onshow) 소비자가 Rust에서 받아 value로 넘기고, 가려지면 버립니다.
    컴포넌트는 값을 속성, console, 저장소에 두지 않고 클립보드에도 쓰지 않습니다(oncopy 이벤트만).
  - recording이면 값을 가리고 eye를 비활성으로 둡니다. copy는 그대로 둡니다.
  - 버튼의 label은 aria-label입니다. 무엇을 하는지 적습니다("비밀번호 복사"). 빠뜨리면 타입 오류가 납니다.
  - 중간 구간의 상세 열은 바탕이 panel이므로 묶음 바탕은 bg입니다(구간 컨텍스트).
  - 공개 칸이 충돌했으면(conflict) 같은 이름표 아래에 값마다 한 줄을 SecretRow의 기기별 줄과 같은 모양으로 쌓습니다.
    기기 이름, 수정 시각, 값(가리지 않음), "이 값 사용"(warn)이고 copy는 두지 않습니다.
    기기와 시각을 모르면 그 자리를 비웁니다.
  묶음은 소비자가 base.css의 .detail-group으로 감쌉니다. 고치려면 화면 위의 "편집"으로 들어갑니다.
-->
<script lang="ts">
  import { useMessages } from '../i18n/context';
  import { MASK, useRevealCell } from '../reveal.svelte';
  import { getTier } from '../tier';
  import ConflictOptions, { type DeviceValue } from './internal/ConflictOptions.svelte';
  import IconAction from './internal/IconAction.svelte';

  interface Action {
    /** aria-label입니다. */
    label: string;
  }

  interface Common {
    id: string;
    label: string;
  }

  interface Public extends Common {
    secret?: false;
    value: string;
    /** 없으면 동작 버튼이 없습니다(태그). */
    copy?: (Action & { oncopy?: (() => void) | undefined }) | undefined;
    show?: never;
    recording?: never;
    onshow?: never;
    /** 충돌한 공개 칸의 값들입니다. 있으면 value와 copy 대신 기기별 줄을 보입니다. */
    conflict?: DeviceValue[] | undefined;
    onpick?: ((deviceValueId: string) => void) | undefined;
  }

  interface Secret extends Common {
    secret: true;
    /** 드러냈을 때 보여 줄 값입니다. 가려져 있는 동안에는 넘기지 않습니다. */
    value?: string | undefined;
    show: Action;
    copy: Action & { oncopy?: (() => void) | undefined };
    recording?: boolean;
    onshow?: (() => void) | undefined;
    conflict?: never;
    onpick?: never;
  }

  type Props = Public | Secret;

  let {
    id,
    label,
    value,
    secret = false,
    copy,
    show,
    recording = false,
    onshow,
    conflict,
    onpick,
  }: Props = $props();

  const t = useMessages();
  const tier = getTier();
  // 비밀값 줄만 컨트롤러를 씁니다. 화면이 setReveal을 하지 않았으면 여기서 곧바로 실패합니다.
  // secret은 줄마다 처음부터 정해져 바뀌지 않으므로 처음 값만 읽습니다.
  // svelte-ignore state_referenced_locally
  const cell = secret ? useRevealCell(() => ({ id, recording, value, onshow })) : undefined;
  const shown = $derived(cell?.shown === true);
  const mask = MASK.slice(0, 16);
</script>

{#if conflict}
  <div class={['conflicted', { medium: tier() === 'medium' }]}>
    <div class="detail-field">
      <span class="main">
        <span class="name">{label}</span>
        <span class="value conflict">{t().conflict.needsChoice(conflict.length)}</span>
      </span>
    </div>
    <ConflictOptions options={conflict} {onpick} />
  </div>
{:else}
  <div class={['detail-field', { medium: tier() === 'medium' }]}>
    <span class="main">
      <span class="name">{label}</span>
      {#if !secret}
        <span class="value">{value}</span>
      {:else if shown}
        <span class="value mono shown">{value}</span>
      {:else}
        <span class="value mono masked" aria-hidden="true">{mask}</span>
      {/if}
    </span>
    {#if secret && show}
      <IconAction
        icon={shown ? 'eye-off' : 'eye'}
        label={shown ? t().label.hideField(label) : show.label}
        disabled={recording}
        onclick={() => cell?.toggle()}
      />
    {/if}
    {#if copy}
      <IconAction icon="copy" label={copy.label} onclick={() => copy.oncopy?.()} />
    {/if}
  </div>
{/if}

<style>
  .detail-field {
    display: flex;
    align-items: center;
    gap: var(--space-1);
    min-height: 64px;
    padding: var(--space-2) 6px var(--space-2) 14px;
    background: var(--panel);
  }

  /* 중간 구간의 상세 열은 panel 바탕이라 묶음은 bg입니다. */
  .detail-field.medium {
    background: var(--bg);
  }

  .main {
    display: flex;
    flex: 1;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .name {
    font-size: 13px;
    line-height: 18px;
    color: var(--muted);
  }

  .value {
    font-size: 15px;
    line-height: 21px;
    overflow-wrap: anywhere;
  }

  .mono {
    font-family: var(--font-mono);
    font-size: 14px;
  }

  .conflict {
    font-size: 13px;
    color: var(--warn);
  }

  /* 충돌한 공개 칸: 머리 줄과 기기별 줄을 한 덩어리로 둡니다. 기기별 줄은 SecretRow의 줄과 같은 모양입니다. */
  .conflicted {
    display: flex;
    flex-direction: column;
    background: var(--panel);
  }

  .conflicted.medium,
  .conflicted.medium .detail-field {
    background: var(--bg);
  }

  /* 가린 값은 한 줄 말줄임이고, 드러낸 값은 아무 곳에서나 줄을 바꿉니다. */
  .masked {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
</style>
