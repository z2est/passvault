<!--
  환경변수 한 줄입니다. 이름, 가려진 값, "보기"와 "복사"로 이루어집니다.
  - 이름과 값만 code 스타일(모노스페이스)입니다. 값은 기본으로 가립니다.
  - "보기"는 RevealController(setReveal)를 거쳐 한 번에 한 줄만 드러냅니다. 30초, 창 포커스 잃음, 다른 항목으로
    옮김에서 다시 가리는 것은 컨트롤러와 화면이 합니다. 컴포넌트는 값을 드러낼 때만 value를 보여 줍니다.
  - 값은 보기를 눌렀을 때(onshow) 소비자가 Rust에서 받아 value로 넘기고, 다시 가려지면(컨트롤러 onHide) 버립니다.
    컴포넌트는 값을 속성(title, data-*, aria-label), console, 저장소에 두지 않고, 클립보드에도 쓰지 않습니다.
    복사는 oncopy 이벤트만 내보내고 실제 복사는 Rust가 합니다.
  - showLabel과 copyLabel은 aria-label입니다. 값이 아니라 이름을 적습니다("API_KEY 값 보기"). 빠뜨리면 타입 오류가 납니다.
  - recording이면 "보기"를 비활성으로 두고 값을 가립니다. "복사"는 그대로 됩니다.
  - 충돌(conflict)이면 "보기"와 "복사"를 내지 않고(값을 고르기 전에는 복사되지 않습니다), 값 자리에 "값 2개 · 선택 필요"를 warn으로 적고, 바로 아래에 기기별 값을 같은 표의 줄로 펼칩니다.
    기기별 줄에는 기기 이름, 수정 시각, 가린 값(끝 네 글자만 보이는 문자열은 Rust가 만듭니다), "이 값 사용"이 있습니다.
  - 구간: 넓음은 글자 버튼, 좁음·중간은 44px 아이콘 버튼입니다. 중간은 이름과 가린 값을 두 줄로 쌓고,
    좁음은 이름 한 줄이며 값은 드러났을 때만 아래에 보입니다.
-->
<script lang="ts">
  import { useMessages } from '../i18n/context';
  import { MASK, useRevealCell } from '../reveal.svelte';
  import { getTier } from '../tier';
  import Button from './Button.svelte';
  import ConflictOptions, { type DeviceValue } from './internal/ConflictOptions.svelte';
  import IconAction from './internal/IconAction.svelte';

  interface Props {
    /** 드러난 칸을 가리키는 키입니다. 목록 안에서 겹치지 않아야 합니다. */
    id: string;
    name: string;
    /** 드러냈을 때 보여 줄 값입니다. 가려져 있는 동안에는 넘기지 않습니다. */
    value?: string | undefined;
    showLabel: string;
    copyLabel: string;
    recording?: boolean;
    conflict?: DeviceValue[] | undefined;
    onshow?: (() => void) | undefined;
    oncopy?: (() => void) | undefined;
    onpick?: ((deviceValueId: string) => void) | undefined;
  }

  let {
    id,
    name,
    value,
    showLabel,
    copyLabel,
    recording = false,
    conflict,
    onshow,
    oncopy,
    onpick,
  }: Props = $props();

  const t = useMessages();
  const tier = getTier();
  const cell = useRevealCell(() => ({ id, recording, value, onshow }));
  const shown = $derived(cell.shown);

  // 드러난 동안에는 버튼이 "가리기"로 바뀌므로 이름도 함께 바꿉니다(글자와 이름이 어긋나지 않게).
  const eyeLabel = $derived(shown ? t().label.hideValue(name) : showLabel);
</script>

<div class={['secret', tier(), { compact: tier() !== 'wide', conflicted: conflict !== undefined }]}>
  <div class="line">
    <span class="text">
      <span class="key">{name}</span>
      {#if conflict}
        <span class="val conflict">{t().conflict.needsChoice(conflict.length)}</span>
      {:else if shown}
        <span class="val shown">{value}</span>
      {:else}
        <span class="val masked" aria-hidden="true">{MASK}</span>
      {/if}
    </span>
    <!-- 충돌한 줄은 값을 고르기 전에는 보기와 복사를 두지 않습니다. -->
    {#if !conflict}
      <span class="acts">
        {#if tier() === 'wide'}
          <Button
            type="button"
            variant="quiet"
            size="row"
            label={eyeLabel}
            disabled={recording}
            onclick={cell.toggle}
          >
            {shown ? t().action.hide : t().action.show}
          </Button>
          <Button
            type="button"
            variant="secondary"
            size="row"
            label={copyLabel}
            onclick={() => oncopy?.()}
          >
            {t().action.copy}
          </Button>
        {:else}
          <IconAction
            icon={shown ? 'eye-off' : 'eye'}
            label={eyeLabel}
            disabled={recording}
            onclick={cell.toggle}
          />
          <IconAction icon="copy" label={copyLabel} onclick={() => oncopy?.()} />
        {/if}
      </span>
    {/if}
  </div>
  {#if conflict}
    <!-- 값은 끝 네 글자만 보이게 Rust가 가린 값입니다. 전체 값을 넘기지 않습니다. -->
    <ConflictOptions options={conflict} mono {onpick} />
  {/if}
</div>

<style>
  /* 한 줄의 높이는 표가 위 구분선(border-top)을 그리는 상자 안에서 잽니다. 줄이 이 상자를
     채우므로 구분선이 있는 줄도 --row 그대로입니다. 충돌한 줄은 기기별 줄을 함께 담아 채우지 않으므로
     머리 줄이 구분선 1px을 뺀 높이를 직접 가집니다. */
  .secret {
    --row: 50px;
    display: flex;
    flex-direction: column;
    min-height: var(--row);
    font-size: 13px;
    line-height: 20px;
  }

  .line {
    display: flex;
    flex: 1 0 auto;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-3);
    padding: var(--space-2) 14px;
  }

  .conflicted > .line {
    flex: none;
    min-height: calc(var(--row) - 1px);
  }

  /* 넓음: 이름과 값이 한 줄에 나란히 놓입니다. */
  .text {
    display: contents;
  }

  .key,
  .val {
    font-family: var(--font-mono);
    font-weight: 500;
  }

  .key {
    flex: 0 1 240px;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .val {
    flex: 1 1 160px;
    min-width: 0;
    color: var(--muted);
  }

  /* 가린 값과 충돌 문구는 한 줄 말줄임입니다. 드러낸 값은 아무 곳에서나 줄을 바꿉니다. */
  .masked,
  .conflict {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .shown {
    color: var(--text);
    overflow-wrap: anywhere;
  }

  .conflict {
    font-family: inherit;
    font-weight: 400;
    color: var(--warn);
  }

  .acts {
    display: flex;
    gap: 6px;
  }

  /* 좁음·중간: 아이콘 버튼. 이름 칸이 남는 너비를 받습니다. */
  .compact {
    --row: 56px;
  }

  .compact .line {
    flex-wrap: nowrap;
    gap: var(--space-1);
    padding: 4px 6px 4px 14px;
  }

  .compact .text {
    display: flex;
    flex: 1;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .compact .key,
  .compact .val {
    flex: 0 1 auto;
    font-size: 14px;
  }

  .compact .acts {
    gap: var(--space-1);
  }

  /* 좁음은 이름 한 줄이고, 값은 드러났을 때만 아래에 보입니다. */
  .narrow .masked {
    display: none;
  }
</style>
