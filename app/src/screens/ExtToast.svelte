<!--
  확장 복사 Toast의 화면 아래 가운데 자리(Toast 규칙의 "화면이 정함").

  - 메인 화면에 복사 Toast 자리가 없을 때(Main: 편집 중, 검색 결과 없음)와 메인 화면 밖이거나 메인 화면이 덮였을 때(App:
    설정, 메모장 가져오기, 골라서 가져오기) 씁니다.
  - 복원·골라서 가져오기 화면(z-index 1) 위에 둡니다.
-->
<script lang="ts">
  import { Toast } from '@passvault/ui';

  interface Props {
    name: string;
    seconds: number;
    size: 'touch' | 'desk';
  }

  let { name, seconds, size }: Props = $props();
</script>

<div class="ext-toast">
  <Toast {name} {seconds} source="extension" {size} />
</div>

<style>
  .ext-toast {
    position: fixed;
    bottom: var(--space-6);
    left: 50%;
    z-index: 2;
    max-width: calc(100% - 2 * var(--space-6));
    transform: translateX(-50%);
  }
</style>
