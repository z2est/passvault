<!--
  바탕과 테두리가 없는 44px 아이콘 버튼입니다(medium-nav 서랍의 닫기).
  Button의 icon 종류는 field 바탕과 테두리가 있어 이 모양을 쓰지 못합니다. label은 aria-label이고 대상까지 적습니다.
-->
<script lang="ts">
  import { Icon, type IconName } from '@passvault/ui';

  interface Props {
    icon: IconName;
    label: string;
    onclick: () => void;
  }

  let { icon, label, onclick }: Props = $props();
</script>

<button type="button" aria-label={label} {onclick}>
  <Icon name={icon} size={20} />
</button>

<style>
  button {
    flex: 0 0 var(--touch-min);
    display: flex;
    align-items: center;
    justify-content: center;
    width: var(--touch-min);
    height: var(--touch-min);
    padding: 0;
    border: 0;
    border-radius: var(--radius-lg);
    background: transparent;
    color: var(--text);
    cursor: pointer;
  }

  button:hover {
    background: var(--raised);
  }
</style>
