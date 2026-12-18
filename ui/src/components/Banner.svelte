<!--
  기기 사이에 값이 충돌했음을 알리는 배너입니다. 충돌 외의 용도로 쓰지 않습니다.
  충돌한 항목의 상세 영역 맨 위에 하나만 둡니다. 첫 문장은 무슨 일이 있었는지, 둘째 문장은 데이터가
  안전한지를 말하고 문장마다 줄을 바꿉니다. warning 아이콘과 문장을 함께 씁니다.
  role="status"를 빠뜨리면 타입 오류가 납니다. 해결 버튼은 배너가 아니라 충돌한 줄(SecretRow)에 둡니다.
-->
<script lang="ts">
  import Icon from '../icons/Icon.svelte';

  interface Props {
    role: 'status';
    /** 무슨 일이 있었는지. "API_KEY를 기기 두 대에서 각각 수정했습니다." */
    what: string;
    /** 데이터가 안전한지. "두 값 모두 보관 중입니다." */
    safe: string;
  }

  let { role, what, safe }: Props = $props();

  // 문장마다 줄을 바꿉니다. .sentences가 줄바꿈 문자를 줄바꿈으로 그립니다.
  const text = $derived(`${what}\n${safe}`);
</script>

<div {role} class="banner">
  <Icon name="warning" size={16} />
  <span class="text sentences">{text}</span>
</div>

<style>
  .banner {
    display: flex;
    align-items: flex-start;
    gap: var(--space-3);
    width: 100%;
    padding: var(--space-3) 14px;
    border: 1px solid var(--warn-line);
    border-radius: var(--radius-md);
    background: var(--warn-bg);
    font-size: 13px;
    line-height: 19px;
    color: var(--warn);
  }

  .banner > :global(svg) {
    flex: 0 0 auto;
    margin-top: 1px;
  }

  .text {
    flex: 1;
    min-width: 0;
    color: var(--warn-body);
  }
</style>
