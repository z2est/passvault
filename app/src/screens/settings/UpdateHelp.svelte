<!--
  앱을 업데이트하는 방법.
  앱에는 자동 업데이트가 없으므로(로컬 전용 원칙) "업데이트 방법" 링크는 이 대화상자를 엽니다. 링크 주소와 배포
  페이지의 이름은 배포 단계가 정하고, 앱이 주소를 열지 않으므로 적지 않습니다(네트워크 코드 없음).
  값 표는 지금 앱 버전과 볼트가 요구하는 버전이고, 요구 버전을 모르는 곳(잠금 해제 거듭 실패)에서는 둘째 줄을 뺍니다.
-->
<script lang="ts">
  import { Dialog, messages, type Locale } from '@passvault/ui';

  interface Props {
    locale: Locale;
    /** 이 앱의 버전입니다. */
    current: string;
    /** 볼트가 요구하는 버전입니다. 모르면 주지 않습니다. */
    required?: string | undefined;
    onclose: () => void;
  }

  let { locale, current, required, onclose }: Props = $props();

  const t = $derived(messages[locale]);
  const titleId = $props.id();
</script>

<Dialog
  aria-labelledby={titleId}
  kind="confirm"
  title={t.updateHelp.title}
  body={t.updateHelp.body}
  primary={{ label: t.label.close, onclick: onclose }}
  {onclose}
>
  <dl class="versions">
    <div class="row">
      <dt>{t.updateHelp.appVersion}</dt>
      <dd>{current}</dd>
    </div>
    {#if required !== undefined}
      <div class="row">
        <dt>{t.updateHelp.vaultVersion}</dt>
        <dd>{required}</dd>
      </div>
    {/if}
  </dl>
</Dialog>

<style>
  .versions {
    display: flex;
    flex-direction: column;
    /* 본문과 값 표 사이는 Dialog의 내용 간격(space-2)에 더해 16px가 되게 합니다. */
    margin: var(--space-2) 0 0;
    border: 1px solid var(--line);
    border-radius: var(--radius-md);
    background: var(--bg);
  }

  .row {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: var(--space-4);
    min-height: 40px;
    padding: 10px 14px;
  }

  .row + .row {
    border-top: 1px solid var(--rule);
  }

  dt {
    font-size: 13px;
    color: var(--muted);
  }

  dd {
    margin: 0;
    font-variant-numeric: tabular-nums;
  }
</style>
