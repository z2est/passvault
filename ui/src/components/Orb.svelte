<!--
  PassVault의 오브입니다. 한 화면에 하나만 둡니다.
  - 40px 이상: 이미지입니다. "표시 크기 × 기기 배율" 이상인 파일 중 가장 작은 것을 srcset으로 고르게 합니다.
  - 40px 미만: 이미지를 쓰지 않고 선으로 그린 orb 아이콘입니다. wordmark를 주면 이름 "PassVault"를 옆에 적습니다.
  - 그림자, 빛 번짐, 회전, 색 바꿈, 오브 위의 글자를 넣지 않습니다.
  - 화면에서 유일한 브랜드 표시일 때만 brand를 줍니다. 그러면 대체 문구가 붙고, 아니면 꾸밈으로 숨깁니다.
-->
<script lang="ts">
  import orb320 from '../../../design/brand/orb-320.webp';
  import orb720 from '../../../design/brand/orb-720.webp';
  import Icon from '../icons/Icon.svelte';
  import { useMessages } from '../i18n/context';

  interface Props {
    /** 표시 크기(px)입니다. 40 미만이면 선 아이콘입니다. */
    size: number;
    /** 화면의 유일한 브랜드 표시일 때만 true입니다. */
    brand?: boolean;
    /** 40px 미만일 때 옆에 이름을 적습니다. */
    wordmark?: boolean;
  }

  let { size, brand = false, wordmark = false }: Props = $props();

  const t = useMessages();

  // 파일이 늘면 이 목록에 한 줄만 더합니다.
  const sources = [
    { url: orb320, width: 320 },
    { url: orb720, width: 720 },
  ];
  const srcset = sources.map((source) => `${source.url} ${source.width}w`).join(', ');
</script>

{#if size < 40}
  <span class="mark">
    <Icon name="orb" {size} {...brand ? { label: t().brand.orbAlt } : {}} />
    {#if wordmark}<span class="name">{t().brand.name}</span>{/if}
  </span>
{:else}
  <img
    {srcset}
    sizes="{size}px"
    src={orb720}
    width={size}
    height={size}
    alt={brand ? t().brand.orbAlt : ''}
  />
{/if}

<style>
  img {
    display: block;
    flex: 0 0 auto;
    border-radius: 50%;
  }

  .mark {
    display: inline-flex;
    align-items: center;
    gap: 10px;
  }

  .name {
    font-size: 15px;
    font-weight: 600;
    letter-spacing: -0.01em;
    color: var(--text);
  }
</style>
