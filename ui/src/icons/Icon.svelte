<!--
  design/icons/의 아이콘입니다. 20px 격자, 1.6px 선, 선 색은 주변 글자색(currentColor)입니다.

  접근성
  - 기본은 꾸밈으로 보고 aria-hidden입니다. 아이콘만 있는 버튼은 버튼에 대상까지 적은
    aria-label을 주고 아이콘은 꾸밈으로 둡니다.
  - 글자 없이 아이콘 혼자 뜻을 전할 때만 label을 줍니다. 그러면 role="img"와 aria-label이 붙습니다.
-->
<script lang="ts">
  import { icons, type IconName } from './icons';

  interface Props {
    name: IconName;
    /** 픽셀 크기입니다. 기본은 20px 격자 그대로입니다. */
    size?: number;
    /** 아이콘 혼자 뜻을 전할 때만 줍니다. */
    label?: string;
  }

  let { name, size = 20, label }: Props = $props();
</script>

<svg
  xmlns="http://www.w3.org/2000/svg"
  width={size}
  height={size}
  viewBox="0 0 20 20"
  fill="none"
  stroke="currentColor"
  stroke-width="1.6"
  stroke-linecap="round"
  stroke-linejoin="round"
  focusable="false"
  role={label === undefined ? undefined : 'img'}
  aria-label={label}
  aria-hidden={label === undefined ? 'true' : undefined}
>
  {#each icons[name] as shape, i (i)}
    <svelte:element this={shape.tag} {...shape.attrs} />
  {/each}
</svg>
