<!--
  가져올 항목을 고르는 줄입니다. 줄 전체가 label이라 어디를 눌러도 선택됩니다.
  왼쪽부터 체크 상자, 종류 아이콘, 제목, 오른쪽 끝에 왜 선택되었거나 선택되지 않았는지(state)를 적습니다.
  체크 상자의 이름은 "GitHub 가져오기"이고 state는 설명으로 읽힙니다. 체크 색은 primary입니다.
  안전한 쪽을 기본으로 고르는 것(볼트에 없는 항목만 미리 선택)은 소비자가 checked로 정합니다.
  같은 부모 안에 이어 놓으면 줄 사이에 rule 선을 긋습니다.
  메모장 가져오기는 오른쪽 상태 대신 제목 아래 보조 줄(detail, muted)을 두고, 제목과 보조 줄은
  두 줄까지 보입니다(글자 배율 200% 규칙). 인식하지 못한 줄은 체크 상자의 이름을 label로 바꿉니다("'회의 3시' 줄을 메모로 가져오기").
-->
<script lang="ts">
  import Icon from '../icons/Icon.svelte';
  import { useMessages } from '../i18n/context';

  interface Props {
    kind: 'login' | 'env' | 'file' | 'note';
    title: string;
    /** 오른쪽 끝의 상태 문구입니다. detail을 주면 두지 않습니다. */
    state?: string | undefined;
    /** 제목 아래 보조 줄입니다(메모장 가져오기). */
    detail?: string | undefined;
    /** 체크 상자의 이름입니다. 없으면 "{제목} 가져오기"입니다. */
    label?: string | undefined;
    checked: boolean;
    onchange?: (checked: boolean) => void;
  }

  let { kind, title, state, detail, label, checked = $bindable(), onchange }: Props = $props();

  const t = useMessages();
  const stateId = $props.id();
</script>

<label class="check-row" class:stacked={detail !== undefined}>
  <input
    type="checkbox"
    aria-label={label ?? t().label.importItem(title)}
    aria-describedby={stateId}
    bind:checked
    onchange={() => onchange?.(checked)}
  />
  <Icon name={kind} size={16} />
  {#if detail !== undefined}
    <span class="text">
      <span class="title">{title}</span>
      <span class="detail" id={stateId}>{detail}</span>
    </span>
  {:else}
    <span class="title">{title}</span>
    <span class="state" id={stateId}>{state}</span>
  {/if}
</label>

<style>
  label {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    min-height: 58px;
    padding: var(--space-2) 14px;
    cursor: pointer;
  }

  /* 이어 놓은 줄 사이의 선입니다. 형제 인스턴스를 가리키므로 전역 선택자로 적습니다. */
  :global(.check-row + .check-row) {
    border-top: 1px solid var(--rule);
  }

  label:hover {
    background: var(--raised);
  }

  label > :global(svg) {
    flex: 0 0 auto;
    color: var(--muted);
  }

  .title {
    flex: 1;
    min-width: 0;
    font-weight: 500;
    overflow-wrap: anywhere;
  }

  /* 보조 줄이 있는 줄: 제목과 보조 줄을 쌓고 둘 다 한 줄 말줄임입니다. 아이콘은 20px 칸
     가운데입니다. */
  .stacked > :global(svg) {
    margin: 0 2px;
  }

  .text {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 1px;
  }

  /* 긴 제목(인식하지 못한 줄의 첫 줄은 64KiB까지)은 두 줄에서 자릅니다. 한 줄 고정(nowrap)은 글자 배율 200%에서
     잘리므로 쓰지 않습니다. */
  .stacked .title,
  .detail {
    display: -webkit-box;
    -webkit-box-orient: vertical;
    -webkit-line-clamp: 2;
    line-clamp: 2;
    overflow: hidden;
    overflow-wrap: anywhere;
  }

  .detail {
    font-size: 13px;
    color: var(--muted);
  }

  .state {
    flex: 0 1 auto;
    font-size: 13px;
    color: var(--muted);
    text-align: right;
  }
</style>
