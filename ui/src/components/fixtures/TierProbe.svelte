<!-- 테스트용입니다. 컴포넌트가 읽는 구간을 그대로 적습니다. -->
<script lang="ts">
  import { getTier } from '../../tier';

  const tier = getTier();
</script>

<span data-testid="tier">{tier()}</span>
