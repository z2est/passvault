<!--
  결과가 크게 갈리는 두세 가지 중 하나를 고르는 선택지 묶음입니다.
  role="radiogroup"과 label(aria-label)로 묶고, 줄마다 제목 한 줄과 그 선택이 무엇을 하는지 적은
  보조 문장을 둡니다. 줄 전체가 label이라 어디를 눌러도 선택되고, 선택 색은 primary입니다.
  value를 비워 두면 아무것도 고르지 않은 상태입니다. 그동안 실행 버튼은 소비자가 비활성으로 둡니다.
  보조 문장이 여러 문장이면 문장마다 줄을 바꿔 넘깁니다(공용 .sentences 클래스로 그립니다).
-->
<script lang="ts" generics="T extends string">
  interface Option {
    value: T;
    title: string;
    description: string;
  }

  interface Props {
    label: string;
    /** 두세 개입니다. 넷 이상이면 목록 화면으로 나눕니다. */
    options: readonly [Option, Option] | readonly [Option, Option, Option];
    /** 비워 두면 아무것도 고르지 않은 상태입니다. */
    value?: T | undefined;
    onchange?: (value: T) => void;
  }

  let { label, options, value = $bindable(), onchange }: Props = $props();

  const name = $props.id();
</script>

<div role="radiogroup" aria-label={label}>
  {#each options as option (option.value)}
    <label>
      <input
        type="radio"
        {name}
        value={option.value}
        aria-labelledby={`${name}-${option.value}-title`}
        aria-describedby={`${name}-${option.value}-description`}
        bind:group={value}
        onchange={() => onchange?.(option.value)}
      />
      <span class="text">
        <span class="title" id={`${name}-${option.value}-title`}>{option.title}</span>
        <span class="description sentences" id={`${name}-${option.value}-description`}>
          {option.description}
        </span>
      </span>
    </label>
  {/each}
</div>

<style>
  div {
    display: flex;
    flex-direction: column;
    width: 100%;
  }

  label {
    display: flex;
    gap: var(--space-3);
    padding: var(--space-3) 0;
    cursor: pointer;
  }

  label + label {
    border-top: 1px solid var(--rule);
  }

  input {
    margin-top: 2px;
  }

  .text {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .title {
    font-weight: 500;
  }

  .description {
    font-size: 13px;
    color: var(--muted);
  }
</style>
