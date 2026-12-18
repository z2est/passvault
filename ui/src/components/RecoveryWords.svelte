<!--
  24단어 복구 키를 한 번만 보여 주는 표입니다.
  세 줄씩 여덟 줄, 왼쪽에서 오른쪽으로 번호 순서이고 번호는 muted, 단어는 code(모노스페이스)입니다.
  복사 버튼, 저장 버튼, QR을 두지 않습니다. 소비자는 이 화면을 벗어나면 단어를 버립니다.
  단어를 DOM 속성(title, data-*, aria-label)에 넣지 않습니다. 화면 녹화·공유 중에는 recording으로 가립니다.
  종이에 적어 보관하라는 안내는 Notice로 따로 둡니다.
-->
<script lang="ts">
  import { useMessages } from '../i18n/context';

  interface Props {
    /** 단어 24개를 순서대로 줍니다. */
    words: readonly string[];
    /** 화면을 녹화하거나 공유하는 중이면 단어를 가립니다. */
    recording?: boolean;
  }

  let { words, recording = false }: Props = $props();

  const t = useMessages();
</script>

<ol aria-label={t().label.recoveryWords}>
  {#each words as word, index (index)}
    <li>
      <span class="n">{index + 1}</span>
      <span class="w">{recording ? '••••••' : word}</span>
    </li>
  {/each}
</ol>

<style>
  ol {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    column-gap: 10px;
    width: 342px;
    max-width: 100%;
    margin: 0;
    padding: var(--space-2) 14px;
    border: 1px solid var(--line);
    border-radius: var(--radius-xl);
    background: var(--panel);
    list-style: none;
  }

  /* 번호(12px)와 단어(14px)는 글자 바탕선을 맞춥니다. */
  li {
    display: flex;
    align-items: baseline;
    gap: var(--space-2);
    min-height: 34px;
    line-height: 34px;
  }

  /* 바탕선을 맞추면 번호 상자가 1px 내려가므로 줄 높이를 줄여 줄(34px)이 커지지 않게 합니다. */
  .n {
    flex: 0 0 18px;
    font-size: 12px;
    line-height: 32px;
    font-variant-numeric: tabular-nums;
    color: var(--muted);
    text-align: right;
  }

  /* 단어는 잘리면 안 되므로 말줄임 대신 아무 곳에서나 줄을 바꿉니다(드러낸 값 규칙과 같습니다). */
  .w {
    min-width: 0;
    font-family: var(--font-mono);
    font-size: 14px;
    overflow-wrap: anywhere;
  }
</style>
