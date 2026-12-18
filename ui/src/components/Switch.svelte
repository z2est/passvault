<!--
  켜고 끄는 설정 한 줄입니다. 줄 전체가 role="switch" 버튼이고 aria-checked로
  상태를 알립니다. 누르는 즉시 onchange로 적용하며 저장 버튼을 따로 두지 않습니다.
  켜진 트랙만 accent를 씁니다. 켜짐과 꺼짐은 손잡이 위치로도 구분됩니다.
  문구는 켰을 때 일어나는 일을 적습니다("Face ID로 열기"). 부정형을 쓰지 않습니다.
-->
<script lang="ts">
  interface Props {
    label: string;
    /** 문구 아래 보조 문구 한 줄입니다. */
    description?: string;
    checked: boolean;
    onchange?: (checked: boolean) => void;
    /** desk 48px 14px 글자, touch 52px 15px 글자 */
    size?: 'desk' | 'touch';
  }

  let { label, description, checked = $bindable(), onchange, size = 'touch' }: Props = $props();

  function toggle() {
    checked = !checked;
    onchange?.(checked);
  }
</script>

<button type="button" role="switch" aria-checked={checked} class={size} onclick={toggle}>
  <span class="text">
    <span>{label}</span>
    {#if description !== undefined}
      <span class="description">{description}</span>
    {/if}
  </span>
  <span class="track" aria-hidden="true"><span class="knob"></span></span>
</button>

<style>
  button {
    display: flex;
    align-items: center;
    gap: 10px;
    width: 100%;
    min-height: 52px;
    padding: 0 14px;
    border: 0;
    background: transparent;
    font: inherit;
    font-size: 15px;
    color: var(--text);
    text-align: left;
    cursor: pointer;
  }

  button.desk {
    gap: var(--space-3);
    min-height: 48px;
    font-size: 14px;
  }

  button:has(.description) {
    min-height: 64px;
    padding: var(--space-2) 14px;
  }

  button:hover {
    background: var(--raised);
  }

  /* 묶음 안의 줄이라 초점 링을 안쪽에 그립니다. */
  button:focus-visible {
    outline-offset: -2px;
  }

  .text {
    display: flex;
    flex: 1;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
  }

  .description {
    font-size: 13px;
    color: var(--muted);
  }

  .track {
    display: flex;
    flex: 0 0 auto;
    justify-content: flex-start;
    width: 44px;
    height: 26px;
    padding: 3px;
    border-radius: var(--radius-full);
    background: var(--off-track);
  }

  .knob {
    width: 20px;
    height: 20px;
    border-radius: var(--radius-full);
    background: var(--off-knob);
  }

  [aria-checked='true'] .track {
    justify-content: flex-end;
    background: var(--accent);
  }

  [aria-checked='true'] .knob {
    background: var(--on-accent);
  }
</style>
