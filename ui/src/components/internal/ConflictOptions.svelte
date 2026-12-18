<!--
  충돌한 칸의 기기별 줄입니다(SecretRow, DetailField가 함께 씀).
  줄마다 기기 이름, 수정 시각, 값, "이 값 사용"(warn)이 있습니다. 같은 표의 줄로 쌓고 카드 안에 카드를 넣지 않습니다.
  - 값은 비밀 칸이면 Rust가 만든 가린 값(끝 네 글자만), 공개 칸이면 값 그대로입니다. mono는 비밀 칸의 값입니다.
  - 좁음·중간 구간은 기기 이름과 시각을 두 줄로 쌓고, 값과 버튼이 다음 줄로 내려가 기기 이름이 좁아지지 않게 합니다.
-->
<script lang="ts">
  import { useMessages } from '../../i18n/context';
  import { getTier } from '../../tier';
  import Button from '../Button.svelte';

  export interface DeviceValue {
    id: string;
    device: string;
    /** 수정 시각 문구입니다. "2일 전" */
    when: string;
    /** 보일 값입니다. 비밀 칸은 끝 네 글자만 보이게 가린 값입니다. */
    value: string;
    /** "이 값 사용" 버튼의 aria-label입니다. "기기 1 값 사용" */
    useLabel: string;
  }

  interface Props {
    options: DeviceValue[];
    mono?: boolean;
    onpick?: ((deviceValueId: string) => void) | undefined;
  }

  let { options, mono = false, onpick }: Props = $props();

  const t = useMessages();
  const tier = getTier();
</script>

<div class={['options', { compact: tier() !== 'wide' }]}>
  {#each options as option (option.id)}
    <div class="option">
      <span class="who">
        <span>{option.device}</span><span class="when">{option.when}</span>
      </span>
      <span class={['value', { mono }]}>{option.value}</span>
      <Button
        type="button"
        variant="warn"
        size="row"
        label={option.useLabel}
        onclick={() => onpick?.(option.id)}
      >
        {t().conflict.useValue}
      </Button>
    </div>
  {/each}
</div>

<style>
  .options {
    background: var(--panel);
    font-size: 13px;
    line-height: 20px;
  }

  .option {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-3);
    min-height: 50px;
    padding: var(--space-2) 14px;
    border-top: 1px solid var(--rule);
  }

  .who {
    display: flex;
    flex: 0 1 240px;
    gap: 10px;
    min-width: 0;
  }

  .when {
    color: var(--muted);
  }

  .value {
    flex: 1 1 160px;
    min-width: 0;
    color: var(--text);
    overflow-wrap: anywhere;
  }

  .mono {
    font-family: var(--font-mono);
    font-weight: 500;
  }

  .compact .who {
    flex: 1 1 140px;
    flex-direction: column;
    gap: 2px;
  }

  .compact .mono {
    flex: 0 0 auto;
    font-size: 14px;
  }
</style>
