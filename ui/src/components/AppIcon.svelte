<!--
  오브를 단색 바탕 가운데에 올린 앱 아이콘입니다. 글자나 도형을 더하지 않습니다.
  파일은 512px 정사각형이고 둥근 모서리는 운영체제가 잘라 냅니다. 여기의 둥근 모서리는 미리보기용 예시입니다.
  512px보다 크게 쓰지 않습니다. 확대하지 않고 원본 오브에서 다시 합성합니다.
-->
<script lang="ts">
  import dark from '../../../design/brand/app-icon-dark.png';
  import light from '../../../design/brand/app-icon-light.png';
  import { useMessages } from '../i18n/context';

  interface Props {
    theme: 'dark' | 'light';
    /** 표시 크기(px)입니다. 512 이하입니다. */
    size?: number;
    /** 같은 화면에 이미 이름이 있으면 꾸밈으로 숨깁니다. */
    decorative?: boolean;
  }

  let { theme, size = 96, decorative = false }: Props = $props();

  const t = useMessages();
</script>

<img
  src={theme === 'dark' ? dark : light}
  width={Math.min(size, 512)}
  height={Math.min(size, 512)}
  alt={decorative ? '' : t().brand.appIconAlt[theme]}
/>

<style>
  img {
    display: block;
    flex: 0 0 auto;
    border-radius: 22.9%;
  }
</style>
