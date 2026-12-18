<!--
  복사가 끝났음과 클립보드가 언제 비워지는지를 알립니다.
  문장은 무엇을 복사했는지로 시작하고, 오른쪽에 남은 시간("27초 뒤 삭제")을 적습니다.
  남은 초는 소비자가 줄여 가며 seconds로 넘깁니다. 문장만 role="status"이고, 시간은 매초 읽히지 않게 둡니다.
  크기: touch(모바일)는 14px에 남은 시간 13px, desk(데스크톱)는 13px에 남은 시간 12px입니다. 반경은 둘 다 radius-lg입니다.
  바탕은 두 테마 모두 어둡습니다(toast). 놓는 자리(탭 바 위, 상세 열 아래)와 한 번에 하나만 보이는 것은 화면이 정합니다.
  복사 외의 알림(오류, 동기화)에는 쓰지 않습니다. 클립보드에는 쓰지 않습니다(Rust가 합니다).
-->
<script lang="ts">
  import Icon from '../icons/Icon.svelte';
  import { useMessages } from '../i18n/context';

  interface Props {
    /** 복사한 대상의 이름입니다. "GitHub 비밀번호", "DATABASE_URL" */
    name: string;
    /** 클립보드가 비워질 때까지 남은 초입니다. */
    seconds: number;
    /** 브라우저 확장의 요청으로 복사했을 때 "extension"입니다. */
    source?: 'app' | 'extension';
    /** touch 14px(모바일), desk 13px(데스크톱) */
    size?: 'touch' | 'desk';
  }

  let { name, seconds, source = 'app', size = 'touch' }: Props = $props();

  const t = useMessages();
</script>

<div class={['toast', size]}>
  <Icon name="copied" size={16} />
  <span class="text" role="status">
    {source === 'extension' ? t().toast.copiedByExtension(name) : t().toast.copied(name)}
  </span>
  <span class="time">{t().toast.clearsIn(seconds)}</span>
</div>

<style>
  .toast {
    display: inline-flex;
    align-items: center;
    gap: 10px;
    box-sizing: border-box;
    max-width: 100%;
    min-height: 46px;
    padding: var(--space-3) 14px;
    border: 1px solid var(--toast-line);
    border-radius: var(--radius-lg);
    background: var(--toast);
    font-size: 14px;
    line-height: 20px;
    color: var(--toast-text);
  }

  .toast > :global(svg) {
    flex: 0 0 auto;
    color: var(--toast-mark);
  }

  .text {
    flex: 1;
    min-width: 0;
  }

  /* 데스크톱은 내용이 높이를 정합니다. 간격은 space-3입니다. */
  .toast.desk {
    gap: var(--space-3);
    min-height: 0;
    padding: 10px 14px;
    font-size: 13px;
    line-height: 18px;
  }

  /* 시간은 줄을 바꾸지 않고 첫 줄 오른쪽 끝에 둡니다. 글자 스타일은 토큰 그대로이고
     padding-block으로 본문 첫 줄 높이(20px, 데스크톱 18px)를 채웁니다. */
  .time {
    flex: 0 0 auto;
    align-self: flex-start;
    padding-block: 1px;
    font-size: 13px;
    line-height: 18px;
    white-space: nowrap;
    color: var(--toast-muted);
  }

  .desk .time {
    font-size: 12px;
    line-height: 16px;
  }
</style>
