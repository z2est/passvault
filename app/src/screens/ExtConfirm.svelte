<!--
  확장 복사의 앱 확인 대화상자.

  - 알릴 수 없어 앱 확인으로 돌린 아이디 복사는 "비밀번호" 자리가 "아이디"인 문구입니다.
  - 주소가 맞지 않는 항목(reason이 있음)과 맞는 항목(확인 설정이 켜졌거나 알릴 수 없어 띄움)은 제목과 본문이 다르고
    표(항목, 저장된 주소, 브라우저 주소)와 버튼은 같습니다. 주소는 등록 도메인 앞부분을 muted, 등록 도메인을 굵게 적습니다.
    저장된 주소나 브라우저 주소가 없으면(no_address, 주소를 읽을 수 없는 페이지) 그 줄을 두지 않습니다.
  - "복사"(왼쪽)와 "취소"(오른쪽, primary, 처음 초점, Esc)입니다(Dialog kind="risk"). "복사"는 Rust가 볼트·항목·칸을
    다시 보고 화면 복사와 같은 길로 넣고(ext_confirm_answer), 넣으면 oncopied로 Toast를 띄웁니다.
  - 남은 초(expiresIn)가 지나면 답하지 않고 닫습니다(Rust가 시간이 지난 요청을 버리고 10초 대기를 시작함). 다른
    대화상자 때문에 미뤘으면 App이 띄우기 전에 다시 물어 그때의 남은 초를 넘깁니다.
  - 비밀값은 오지 않습니다(제목, 주소, 판정뿐).
-->
<script lang="ts">
  import { Dialog, messages, type Locale } from '@passvault/ui';
  import { onMount } from 'svelte';
  import type { AddressLabel, Backend, ConfirmView } from '../lib/ipc';

  interface Props {
    backend: Backend;
    locale: Locale;
    view: ConfirmView;
    onclose: () => void;
    /** "복사"로 넣었습니다(비울 때까지 남은 초). */
    oncopied: (seconds: number) => void;
  }

  let { backend, locale, view, onclose, oncopied }: Props = $props();

  const t = $derived(messages[locale]);
  const copy = $derived(t.extension.confirm);
  const titleId = $props.id();
  let busy = $state(false);

  const body = $derived(
    copy.requested(view.title, view.field) + (view.reason === null ? '' : `\n${copy.differs}`),
  );

  const rows = $derived(
    [
      [copy.saved, view.saved],
      [copy.browser, view.browser],
    ].filter((row): row is [string, AddressLabel] => row[1] !== null),
  );

  onMount(() => {
    const timer = setTimeout(onclose, view.expiresIn * 1000);
    return () => clearTimeout(timer);
  });

  async function answer(copying: boolean) {
    if (busy) return;
    busy = true;
    try {
      const copied = await backend.extConfirmAnswer(view.request, copying);
      if (copied !== null) oncopied(copied.seconds);
    } catch {
      // 그사이 잠갔거나 항목이 지워졌습니다. 앱 확인은 끝났으므로 닫기만 합니다.
    } finally {
      onclose();
    }
  }
</script>

<Dialog
  aria-labelledby={titleId}
  kind="risk"
  title={(view.reason === null ? copy.titleMatch : copy.titleMismatch)[view.field]}
  {body}
  secondary={{ label: copy.copy, onclick: () => void answer(true), disabled: busy }}
  primary={{ label: t.action.cancel, onclick: () => void answer(false) }}
  onclose={() => void answer(false)}
>
  <dl>
    <div>
      <dt>{copy.item}</dt>
      <dd><span class="title">{view.title}</span></dd>
    </div>
    {#each rows as [name, address] (name)}
      <div>
        <dt>{name}</dt>
        <dd>
          {#if address.muted !== ''}<span class="muted">{address.muted}</span>{/if}<b>
            {address.bold}
          </b>
        </dd>
      </div>
    {/each}
  </dl>
</Dialog>

<style>
  dl {
    display: flex;
    flex: 0 0 auto;
    flex-direction: column;
    /* 본문과 표 사이는 Dialog의 내용 간격(space-2)에 더해 16px가 되게 합니다. */
    margin: var(--space-2) 0 0;
    border: 1px solid var(--line);
    border-radius: var(--radius-md);
    background: var(--bg);
    overflow: hidden;
  }

  /* 낮은 창에서 Dialog가 본문을 스크롤할 때 줄이 줄어들어 글자가 잘리지 않게 합니다. */
  dl > div {
    display: flex;
    flex: 0 0 auto;
    gap: var(--space-3);
    min-height: 44px;
    padding: 11px 14px;
  }

  dl > div + div {
    border-top: 1px solid var(--rule);
  }

  dt {
    flex: 0 0 132px;
    font-size: 13px;
    line-height: 21px;
    color: var(--muted);
  }

  dd {
    flex: 1;
    min-width: 0;
    margin: 0;
    overflow-wrap: anywhere;
  }

  .title {
    font-weight: 500;
  }

  .muted {
    color: var(--muted);
  }

  b {
    font-weight: 600;
  }
</style>
