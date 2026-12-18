<!--
  일하는 대화상자(상태 "처리 중"): 백업을 만들거나
  확인하거나 복원·가져오는 동안 하나만 띄웁니다. 닫을 수 없고 버튼도 없으며 Esc를 받지 않습니다(Dialog busy). 제목은
  하는 일을 말하고 본문은 한 문장입니다. 첨부를 센 수가 있으면(backup_progress의 total이 0보다 큼) 그 아래 muted 한 줄로
  "첨부 12개 중 4개를 확인했습니다"를 적습니다. 숫자는 tabular-nums이고 막대는 두지 않습니다. 첨부가 없으면 이 줄을 뺍니다.
  backup_progress는 이 대화상자가 떠 있는 동안 250ms마다 묻습니다.
-->
<script lang="ts">
  import { Dialog, messages, type Locale } from '@passvault/ui';
  import { onMount } from 'svelte';
  import type { Backend, BackupProgress } from '../../lib/ipc';
  import Stack from './Stack.svelte';

  interface Props {
    backend: Backend;
    locale: Locale;
    title: string;
  }

  let { backend, locale, title }: Props = $props();

  const t = $derived(messages[locale]);
  const titleId = $props.id();

  /** 센 첨부의 진행입니다. 센 것이 없으면 null입니다. */
  let progress = $state<BackupProgress>(null);

  const POLL_MS = 250;

  onMount(() => {
    let alive = true;
    const ask = () => {
      backend.backupProgress().then(
        (next) => {
          if (alive) progress = next;
        },
        () => undefined,
      );
    };
    ask();
    const timer = setInterval(ask, POLL_MS);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  });
</script>

<Dialog aria-labelledby={titleId} kind="confirm" busy {title} body={t.backup.working.body}>
  {#if progress !== null && progress.total > 0}
    <Stack>
      <span class="progress" role="status">
        {t.backup.working.progress(progress.done, progress.total)}
      </span>
    </Stack>
  {/if}
</Dialog>

<style>
  .progress {
    font-size: 13px;
    color: var(--muted);
    font-variant-numeric: tabular-nums;
  }
</style>
