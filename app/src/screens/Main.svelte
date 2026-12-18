<!--
  잠금을 푼 뒤의 메인 화면(읽기)입니다.

  - 목록: vault_list의 공개 정보로 그립니다. 보이는 줄만 그립니다(main/ItemList.svelte, 목록 가상화). 사이드바(넓음)나 서랍(중간·좁음)의 종류·충돌·태그로 거르고, 개수도
    이 목록에서 셉니다. 순서는 Rust가 정한 최근 수정순입니다.
  - 검색: 목록 위 검색 칸과 ⌘K 빠른 검색(QuickSearch)이 vault_search(Rust, 공개 정보만)를 부릅니다.
  - 상세: 고른 항목의 vault_entry를 받아 Detail에 넘깁니다. 넓음·중간은 고른 항목이 없으면 보이는 목록의 첫 항목을
    엽니다. 좁음은 목록과 상세 중 하나만 보이고 상세 위에 이전 버튼을 둡니다.
  - 드러낸 값: RevealController를 만들어 setReveal로 넘깁니다. "보기"를 누르면 vault_reveal로 그 칸 하나만 받고,
    컨트롤러가 가리면(30초, 창 포커스 잃음, 다른 칸) onHide에서 값을 버립니다. 다른 항목으로 옮기면 hide(),
    화면이 사라지면 destroy()를 부릅니다.
  - 중간·좁음 구간의 서랍: 목록 열 머리의 탐색 버튼으로 엽니다. scrim, 닫기(메뉴 고름, 닫기 버튼, scrim, Esc), 초점
    이동(열면 지금 메뉴, 닫으면 탐색 버튼), 뒤 화면 inert를 여기서 맡습니다. 구간이 바뀌면 닫습니다.
  - 알림: 보안 설정을 기본값으로 되돌렸거나 직전 버전으로(볼트 파일이 없거나 손상되어) 열었으면 목록 위에 Notice 하나를 둡니다.
  - 앱 밖 변경: 볼트가 열린 동안 2초마다와 쓰기
    뒤에 vault_file_change로 Rust가 다룬 마지막 결과를 받습니다. seq가 바뀌면 그 결과의 Notice를 두고(가장 최근 것,
    잠글 때까지) 목록과 상세를 다시 받습니다. 잠금 해제 알림보다 나중 일이라 그 자리를 대신합니다(한 화면 Notice 하나).
    "업데이트 방법"은 업데이트 방법 대화상자를 엽니다. "항목 골라서 가져오기"는 그 화면이 onpickimport를 넘길 때만
    둡니다. 그 흐름이 아무것도 쓰지 못하고 끝나면(pickError) 그 오류 Notice가 이 Notice를 대신합니다.
  - 복사: 상세의 복사·".env 전체 복사"와 빠른 검색의 Enter가 vault_copy·vault_copy_env를 부릅니다. Rust가
    클립보드에 넣고 값은 오지 않습니다. 성공하면 Toast(무엇을 복사했는지, 남은 시간)를 띄우고 1초마다
    clipboard_status로 Rust가 아는 남은 초를 받아 적습니다. null이면(비워짐, 다른 내용을 복사함) Toast를 닫습니다.
    넣지 못하면 목록 위 Notice로 알립니다. 하네스가 toast를 넘길 수 있습니다(복사한 Toast가 먼저).
  - 편집: "새 항목"과 상세의 "편집"이 상세 열 자리에 Edit을 엽니다. 열 때 드러낸 값을 가립니다.
    저장하면 목록과 상세를 다시 받고 그 항목을 고릅니다.
  - 대화상자: 편집의 "항목 삭제"는 삭제 확인(alertdialog, 실행만 danger, 처음 초점 취소), 첨부 내보내기가 동기화
    폴더·다운로드 폴더면 저장 경고(risk: "다른 폴더 선택"이 primary)를 띄웁니다. 열린 동안 뒤 화면은
    inert입니다.
  - 충돌 해결: 상세의 "이 값 사용"이 vault_resolve를 부르고 목록과 상세를 다시 받습니다. 쓰기가 실패하면 목록 위
    Notice로 알립니다.
-->
<script lang="ts">
  import {
    Button,
    Dialog,
    EmptyState,
    Icon,
    Notice,
    RevealController,
    SearchField,
    getTier,
    messages,
    setReveal,
    type Locale,
  } from '@passvault/ui';
  import { onDestroy, onMount, tick, untrack } from 'svelte';
  import { backupNotice, type BackupErrorCode } from '../lib/backupNotice';
  import { titleText } from '../lib/format';
  import {
    errorCode,
    type Backend,
    type Copied,
    type EntryDetail,
    type EntryKind,
    type ExportResult,
    type FileChange,
    type FileChangeOutcome,
    type ListItem,
    type UnlockOpened,
    type VaultList,
  } from '../lib/ipc';
  import { createSearch, type SearchHit } from '../lib/search';
  import { APP_VERSION } from '../lib/version';
  import PlainIconButton from './PlainIconButton.svelte';
  import ExtToast from './ExtToast.svelte';
  import Detail from './main/Detail.svelte';
  import Edit from './main/Edit.svelte';
  import {
    allTags,
    countFor,
    countItems,
    filterName,
    matchesFilter,
    type Filter,
  } from './main/filter';
  import ItemList from './main/ItemList.svelte';
  import QuickSearch from './main/QuickSearch.svelte';
  import Sidebar from './main/Sidebar.svelte';
  import UpdateHelp from './settings/UpdateHelp.svelte';

  interface Props {
    backend: Backend;
    locale: Locale;
    /** 잠금 해제의 결과입니다(알림). 창을 다시 읽어 결과가 없으면 알림이 없습니다. */
    opened: UnlockOpened | undefined;
    onlock: () => void;
    /** 설정을 엽니다. reset은 보안 설정을 기본값으로 되돌렸다는 알림의 "설정 열기"입니다. */
    onsettings?: (reset: boolean) => void;
    /** 메모장 가져오기를 엽니다. */
    onimport?: () => void;
    /**
     * 남긴 볼트 파일에서 항목을 골라 가져오는 화면을 엽니다. 주면 앱 밖 변경 Notice(다른 볼트, 오래된 사본, 옛 키
     * 세대)에 "항목 골라서 가져오기"를 둡니다.
     */
    onpickimport?: () => void;
    /** 골라서 가져오기가 아무것도 쓰지 못하고 끝난 오류입니다(backupNotice의 복원 문구). 목록 위 Notice로 알립니다. */
    pickError?: BackupErrorCode | undefined;
    /** 마지막으로 Rust에 활동을 알린 때(monotonic 기준)입니다. 자동 잠금 남은 시간을 셉니다. */
    activityAt: number;
    /** 남은 시간을 셀 때의 단조 시계(밀리초)입니다. 시각 테스트가 고정해 남은 시간이 흐르지 않게 합니다. */
    monotonic: () => number;
    /** 수정 시각을 적을 때의 "지금"(밀리초)입니다. */
    clock: () => number;
    toast?: { name: string; seconds: number } | undefined;
    /**
     * 확장 요청으로 넣은 복사의 Toast(App이 ext-copied를 받아 넘김). round가 바뀔 때마다 이 화면의
     * 복사 Toast 자리에 source="extension"으로 띄웁니다(한 화면에 Toast 하나). 그 자리가 없으면(편집 중, 검색 결과
     * 없음, 목록·상세를 받지 못함) 화면 아래 가운데에 띄웁니다(ExtToast). 확장 복사는 늘 알립니다. 이 화면을 골라서
     * 가져오기가 덮은 동안은 App이 띄웁니다.
     */
    extensionToast?: { name: string; seconds: number; round: number } | undefined;
    /** 이 화면에서 클립보드에 넣었습니다. App은 앞의 확장 복사 Toast를 버립니다(마지막 복사가 아니므로). */
    onappcopy?: () => void;
  }

  let {
    backend,
    locale,
    opened,
    onlock,
    onsettings,
    onimport,
    onpickimport,
    pickError,
    activityAt,
    monotonic,
    clock,
    toast,
    extensionToast,
    onappcopy,
  }: Props = $props();

  const t = $derived(messages[locale]);
  const tier = getTier();

  // 항목이 2만 개여도 깊은 프록시를 만들지 않습니다(통째로 바꿔 끼우기만 하고 고치지 않음).
  let list = $state.raw<VaultList>();
  let failed = $state(false);
  let filter = $state<Filter>({ type: 'all' });
  let query = $state('');
  /** 검색 결과(순위순)와 그 결과를 만든 검색어입니다. 검색어가 없으면 undefined입니다. */
  let found = $state.raw<SearchHit>();
  /** 사용자가 고른 항목입니다. */
  let selected = $state<string>();
  let detail = $state<EntryDetail>();
  let drawerOpen = $state(false);
  let quickOpen = $state(false);
  /** 드러낸 칸 하나의 값입니다. 컨트롤러가 가리면 버립니다. */
  let revealed = $state<{ key: string; value: string }>();
  /** 마지막 복사의 Toast(복사한 대상의 이름과 Rust가 알려 준 남은 초)입니다. 값은 담지 않습니다. */
  let copied = $state<{ name: string; seconds: number; source?: 'app' | 'extension' }>();
  /** 복사할 때마다 오릅니다. 앞의 복사 때 보낸 상태 물음의 늦은 답을 버립니다. */
  let copyRound = 0;
  let copyFailed = $state(false);
  /** 열린 편집 화면입니다. detail이 없으면 새 항목입니다. */
  let editing = $state<{ detail: EntryDetail | undefined; kind: EntryKind }>();
  /** 편집 화면을 다시 만들 때 오릅니다(같은 항목을 다시 열면 칸을 처음 값으로). */
  let editRound = $state(0);
  /** 열린 대화상자입니다(삭제 확인, 저장 경고). */
  let dialog = $state<
    | { type: 'update' }
    | { type: 'delete'; id: string; title: string }
    | { type: 'export'; id: string; confirm: Extract<ExportResult, { result: 'confirm' }> }
  >();
  /** 상세를 다시 받을 때 오릅니다(저장 뒤 같은 항목). */
  let refreshRound = $state(0);
  /** 충돌 해결·삭제가 실패했습니다. */
  let writeFailed = $state(false);
  /** 앱 밖에서 바뀐 볼트 파일을 다룬 마지막 결과입니다(vault_file_change). */
  let fileChange = $state<FileChange | null>(null);
  // svelte-ignore state_referenced_locally
  let now = $state(monotonic());

  let navButton = $state<HTMLButtonElement>();
  /** 스크롤하는 목록 열입니다. ItemList가 스크롤 위치로 그릴 줄을 정합니다. */
  let listCol = $state<HTMLElement>();
  let drawer = $state<HTMLDivElement>();
  let returnFocus: HTMLElement | null = null;

  const reveal = new RevealController((key) => {
    if (revealed?.key === key) revealed = undefined;
  });
  setReveal(reveal);

  const items = $derived(list?.items ?? []);
  /** 항목 ID → 항목. 검색 결과(ID)를 항목으로 바꿀 때 씁니다. */
  const byId = $derived(new Map(items.map((item) => [item.id, item])));
  const counts = $derived(countItems(items));
  const tags = $derived(allTags(items));
  const visible = $derived(
    (found === undefined ? items : itemsOf(found.ids)).filter((item) =>
      matchesFilter(item, filter),
    ),
  );
  const shownId = $derived(
    selected !== undefined && byId.has(selected)
      ? selected
      : tier() === 'narrow'
        ? undefined
        : visible[0]?.id,
  );
  const remaining = $derived(
    list === undefined
      ? undefined
      : // 활동을 알린 직후에는 now가 아직 그 앞이라 경과를 0에서 자릅니다.
        Math.max(0, list.autoLockSecs - Math.floor(Math.max(0, now - activityAt) / 1000)),
  );
  const shownToast = $derived(copied ?? toast);
  /** 상세 칸을 그립니다(복사 Toast 자리가 있음). */
  const detailShown = $derived(
    editing === undefined &&
      items.length > 0 &&
      (tier() !== 'narrow' || shownId !== undefined) &&
      detail !== undefined,
  );
  /** 확장 복사 Toast를 상세 칸 대신 화면 아래 가운데에 띄웁니다. */
  const floatingToast = $derived(
    copied?.source === 'extension' && !detailShown ? copied : undefined,
  );

  // 확장 복사의 Toast는 이 화면의 마지막 복사처럼 띄우고 같은 방법으로 남은 초를 받아 적습니다.
  $effect(() => {
    if (extensionToast?.round === undefined) return;
    untrack(() => {
      if (extensionToast === undefined) return;
      const { name, seconds } = extensionToast;
      copyRound += 1;
      copyFailed = false;
      copied = { name, seconds, source: 'extension' };
    });
  });
  const currentName = $derived(filterName(filter, t.main));
  const currentCount = $derived(countFor(filter, counts, items));
  /** 목록 위 Notice 하나입니다. 앱 밖 변경이 잠금 해제 알림보다 나중 일이라 먼저입니다. */
  const notice = $derived.by(() => {
    // 앱 밖 변경 Notice의 버튼으로 시작한 일의 결과라 그 Notice보다 나중 일입니다.
    if (pickError !== undefined) {
      return { text: backupNotice(t, pickError, 'restore').text, action: undefined };
    }
    if (fileChange !== null) return fileChangeNotice(fileChange.outcome);
    if (opened?.settingsRejected) {
      return {
        text: t.unlock.settingsReset,
        action: { label: t.unlock.openSettings, onclick: () => onsettings?.(true) },
      };
    }
    // 볼트 파일이 손상되어 따로 치우고 vault.bak으로 열었습니다. 없어서 연 것(fromBackup)과 문구가 다릅니다.
    if (opened?.setAside) return { text: t.unlock.setAside, action: undefined };
    if (opened?.fromBackup) return { text: t.unlock.fromBackup, action: undefined };
    return undefined;
  });
  /** "지금 잠그기"의 남은 시간("9:42")과 이름표입니다. 사이드바와 중간 구간 머리가 함께 씁니다. */
  const lock = $derived.by(() => {
    if (remaining === undefined) return { text: undefined, label: t.action.lockNow };
    const minutes = Math.floor(remaining / 60);
    const seconds = remaining % 60;
    return {
      text: t.main.remaining(minutes, seconds),
      label: t.main.lockLabel(minutes, seconds),
    };
  });

  /** 앱 밖 변경 결과의 Notice입니다. 첫 줄은 합침을 뺀 모든 행에서 같고, 셋째 줄은 남긴 행(kept)과 그대로 둔 행(held)으로 나뉩니다. */
  function fileChangeNotice(outcome: FileChangeOutcome): {
    text: string;
    action: { label: string; onclick: () => void } | undefined;
  } {
    const f = t.fileChanged;
    switch (outcome) {
      case 'merged':
        return { text: f.merged, action: undefined };
      case 'merged_password':
        return { text: `${f.merged}\n${f.mergedPassword}`, action: undefined };
      case 'recreated':
        return { text: f.recreated, action: undefined };
      // 이 볼트의 더 새 상태일 수 있는 파일: 남기지도 덮지도 않고 저장을 멈췄습니다.
      case 'newer_key':
        return {
          text: [f.changed, f.reason.newer_key, f.heldLock].join('\n'),
          action: { label: t.action.lockNow, onclick: onlock },
        };
      case 'app_too_old':
        return {
          text: [f.changed, f.reason.app_too_old, f.heldUpdate].join('\n'),
          action: { label: t.unlock.howToUpdate, onclick: () => (dialog = { type: 'update' }) },
        };
      default: {
        const text = [f.changed, f.reason[outcome], f.kept].join('\n');
        // 열 수 없는 파일은 골라 가져올 수 없습니다.
        const pick =
          outcome !== 'unreadable' && onpickimport !== undefined
            ? { label: f.pick, onclick: onpickimport }
            : undefined;
        return { text, action: pick };
      }
    }
  }

  /** Rust가 다룬 앱 밖 변경을 받습니다. 새 결과면 알림을 바꾸고 목록과 상세를 다시 받습니다. */
  function pollFileChange() {
    backend.vaultFileChange().then(
      (change) => {
        if (change === null || change.seq === fileChange?.seq) return;
        fileChange = change;
        reload();
      },
      () => undefined,
    );
  }

  function itemsOf(ids: string[]): ListItem[] {
    return ids.flatMap((id) => byId.get(id) ?? []);
  }

  function load() {
    failed = false;
    backend.vaultList().then(
      (result) => {
        list = result;
      },
      () => {
        failed = true;
      },
    );
  }

  /** 목록과 (같은 항목이어도) 상세를 다시 받습니다. 상세 효과는 refreshRound가 올라야 다시 돕니다. */
  function reload() {
    refreshRound += 1;
    load();
  }

  // 고른 항목이 바뀌면 드러낸 값을 가리고 상세를 다시 받습니다. 늦게 온 응답은 버립니다.
  let detailFor: string | undefined;
  $effect(() => {
    const id = shownId;
    void refreshRound;
    // 컨트롤러의 상태를 읽지 않게 합니다(드러낼 때마다 이 효과가 다시 돌지 않게).
    untrack(() => reveal.hide());
    // 새 상세가 오기 전에 옛 상세를 비웁니다. 그 사이 옛 항목의 "보기"를 누를 수 없게 합니다.
    detail = undefined;
    detailFor = id;
    if (id === undefined) return;
    backend.vaultEntry(id).then(
      (result) => {
        if (detailFor === id) detail = result;
      },
      () => {
        if (detailFor === id) detail = undefined;
      },
    );
  });

  // 검색어를 잠깐 멈추면 Rust에서 찾습니다(lib/search.ts).
  const search = createSearch(
    (text) => backend.vaultSearch(text),
    (hit) => (found = hit),
  );
  $effect(() => search.set(query));

  // 서랍은 구간이 바뀌면 닫습니다.
  let lastTier = tier();
  $effect(() => {
    const current = tier();
    if (current !== lastTier) {
      lastTier = current;
      if (drawerOpen) closeDrawer(false);
    }
  });

  /** 보이는 상세가 고른 항목의 것이면 그 ID입니다. 아니면 보기·복사를 부르지 않습니다. */
  const shownDetailId = () =>
    detail !== undefined && detail.id === shownId ? detail.id : undefined;

  function onreveal(key: string, path: string[]) {
    const id = shownDetailId();
    if (id === undefined) return;
    backend.vaultReveal(id, path).then(
      (result) => {
        // 그사이 가렸거나 다른 칸·항목으로 옮겼으면 받은 값을 버립니다.
        if (reveal.isRevealed(key) && detail?.id === id && shownId === id) {
          revealed = { key, value: result.value };
        }
      },
      () => {
        if (reveal.isRevealed(key)) reveal.hide();
      },
    );
  }

  const revealedValue = (key: string) => (revealed?.key === key ? revealed.value : undefined);

  /**
   * Rust가 클립보드에 넣게 하고 Toast를 띄웁니다. name은 Toast 문장의 대상입니다. 항목이나 칸이 없으면(entry_missing)
   * onmissing이 있으면 그것을 부릅니다(빠른 검색: 비밀번호 없는 로그인은 상세를 엶).
   */
  function copy(name: string, send: () => Promise<Copied>, onmissing?: () => void) {
    copyFailed = false;
    const round = ++copyRound;
    send().then(
      (result) => {
        if (round !== copyRound) return;
        copied = { name, seconds: result.seconds };
        onappcopy?.();
      },
      (error: unknown) => {
        if (round !== copyRound) return;
        if (onmissing !== undefined && errorCode(error) === 'entry_missing') onmissing();
        else copyFailed = true;
      },
    );
  }

  /** 상세의 칸 하나를 복사합니다. 고른 항목의 상세가 아니면 부르지 않습니다(onreveal과 같음). */
  function oncopy(path: string[], name: string) {
    const id = shownDetailId();
    if (id !== undefined) copy(name, () => backend.vaultCopy(id, path));
  }

  /** 상세의 ".env 전체 복사"입니다. */
  function oncopyenv(count: number) {
    const id = shownDetailId();
    if (id !== undefined) copy(t.main.envCount(count), () => backend.vaultCopyEnv(id));
  }

  /**
   * 빠른 검색의 Enter입니다. 로그인은 비밀번호, 메모는 본문, 환경변수는 .env 전체를
   * 복사합니다. 파일과 충돌한 항목은 복사할 값이 없거나 고르기 전이라 상세를 엽니다.
   */
  function quickCopy(item: ListItem) {
    void closeQuick();
    const open = () => (selected = item.id);
    const { kind } = item;
    if (item.conflict || kind === 'file' || kind === null) {
      open();
      return;
    }
    const field = kind === 'login' ? 'password' : 'notes';
    const title = titleText(t, item);
    copy(
      kind === 'env'
        ? t.main.quick.copyEnvName(title, item.envCount)
        : t.main.quick.copyName(title, t.main.fieldInline[field]),
      () => (kind === 'env' ? backend.vaultCopyEnv(item.id) : backend.vaultCopy(item.id, [field])),
      open,
    );
  }

  /** 편집 화면을 엽니다. 드러낸 값을 가립니다(편집으로 옮길 때 hide). */
  function openEdit(detailOrNew: EntryDetail | undefined, kind: EntryKind = 'login') {
    reveal.hide();
    writeFailed = false;
    editRound += 1;
    editing = { detail: detailOrNew, kind: detailOrNew?.kind ?? kind };
    if (detailOrNew === undefined && tier() === 'narrow') selected = undefined;
  }

  function closeEdit() {
    editing = undefined;
  }

  /** 저장했습니다. 목록과 상세를 다시 받고 그 항목을 고릅니다. */
  function saved(id: string) {
    editing = undefined;
    selected = id;
    reload();
    pollFileChange();
  }

  /**
   * 쓰기(삭제, 충돌 해결)를 부르고 목록과 상세를 다시 받습니다. 실패하면 Rust의 열린 볼트가 그대로이므로 다시 받지 않고
   * 목록 위 Notice로 알립니다.
   */
  async function write(send: () => Promise<unknown>, after?: () => void) {
    writeFailed = false;
    try {
      await send();
    } catch {
      writeFailed = true;
      return;
    }
    after?.();
    reload();
    pollFileChange();
  }

  function onresolve(path: string[], install: string, counter: number) {
    const id = shownDetailId();
    if (id !== undefined) void write(() => backend.vaultResolve(id, path, install, counter));
  }

  function askDelete() {
    const current = editing?.detail;
    if (current === undefined) return;
    dialog = { type: 'delete', id: current.id, title: titleText(t, current) };
  }

  function confirmDelete() {
    if (dialog?.type !== 'delete') return;
    const { id } = dialog;
    dialog = undefined;
    void write(
      () => backend.vaultDeleteEntry(id),
      () => {
        editing = undefined;
        selected = undefined;
      },
    );
  }

  /** 저장 경고의 답입니다. 다른 폴더를 고르면 저장 대화상자를 다시 엽니다. */
  async function answerExport(save: boolean, again = false) {
    if (dialog?.type !== 'export') return;
    const { id } = dialog;
    dialog = undefined;
    try {
      await backend.vaultExportConfirm(save);
      if (!again) return;
      const result = await backend.vaultExportFile(id);
      if (result.result === 'confirm') dialog = { type: 'export', id, confirm: result };
    } catch {
      writeFailed = true;
    }
  }

  /** Toast가 떠 있는 동안 Rust가 아는 남은 초를 받아 적습니다. 비워졌거나 바뀌었으면 닫습니다. */
  function pollClipboard() {
    if (copied === undefined) return;
    const round = copyRound;
    backend.clipboardStatus().then(
      (status) => {
        if (round !== copyRound || copied === undefined) return;
        copied = status.seconds === null ? undefined : { ...copied, seconds: status.seconds };
      },
      () => undefined,
    );
  }

  async function openDrawer() {
    drawerOpen = true;
    await tick();
    drawer?.querySelector<HTMLElement>('[aria-current="page"]')?.focus();
  }

  async function closeDrawer(restore = true) {
    drawerOpen = false;
    if (!restore) return;
    await tick();
    navButton?.focus();
  }

  function choose(next: Filter) {
    filter = next;
    if (drawerOpen) void closeDrawer();
  }

  function openQuick() {
    if (quickOpen || list === undefined || items.length === 0) return;
    // 서랍이 열려 있으면 닫고, 닫은 뒤 초점은 탐색 버튼으로 돌려줄 자리로 삼습니다.
    if (drawerOpen) {
      drawerOpen = false;
      returnFocus = navButton ?? null;
    } else {
      returnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    }
    quickOpen = true;
  }

  async function closeQuick() {
    quickOpen = false;
    await tick();
    returnFocus?.focus();
    returnFocus = null;
  }

  function onkeydown(event: KeyboardEvent) {
    if ((event.metaKey || event.ctrlKey) && !event.altKey && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      openQuick();
    } else if (event.key === 'Escape' && drawerOpen) {
      event.preventDefault();
      void closeDrawer();
    }
  }

  onMount(() => {
    load();
    pollFileChange();
    let ticks = 0;
    const timer = setInterval(() => {
      now = monotonic();
      pollClipboard();
      ticks += 1;
      if (ticks % 2 === 0) pollFileChange();
    }, 1000);
    return () => clearInterval(timer);
  });

  onDestroy(() => {
    search.stop();
    reveal.destroy();
  });
</script>

<svelte:window {onkeydown} />

{#snippet listHead()}
  {#if tier() !== 'wide'}
    <div class="nav-line">
      <button
        bind:this={navButton}
        type="button"
        class="nav-button"
        aria-label={t.main.openSidebar(currentName)}
        aria-expanded={drawerOpen}
        aria-controls="pv-nav"
        onclick={openDrawer}
      >
        <Icon name="orb" size={20} />
        <span class="nav-name">{currentName}</span>
        <span class="nav-count">{currentCount}</span>
      </button>
      <PlainIconButton icon="lock" label={lock.label} onclick={onlock} />
    </div>
  {/if}
  {#if items.length > 0}
    <SearchField
      bind:value={query}
      label={t.main.searchLabel}
      placeholder={t.main.searchPlaceholder}
      size={tier() === 'narrow' ? 'touch' : 'desk'}
    />
    <div class="sort-line">
      <span class="sort">{t.main.sortRecent}</span>
      <Button
        type="button"
        variant="primary"
        size={tier() === 'wide' ? 'row' : 'touch'}
        onclick={() => openEdit(undefined)}
      >
        {t.action.newItem}
      </Button>
    </div>
  {/if}
{/snippet}

{#snippet emptyVault()}
  <div class="empty">
    <EmptyState
      size="desk"
      title={t.main.empty.title}
      text={t.main.empty.body}
      action={{ label: t.action.newItem, icon: 'add', onclick: () => openEdit(undefined) }}
      secondaryAction={{
        label: t.main.empty.import,
        icon: 'import',
        onclick: () => onimport?.(),
      }}
    />
  </div>
{/snippet}

{#snippet rows()}
  {#if notice !== undefined}
    <div class="notice">
      <Notice role="note" text={notice.text} {...notice.action ? { action: notice.action } : {}} />
    </div>
  {/if}
  {#if copyFailed}
    <div class="notice">
      <Notice role="note" text={t.main.copyFailed} />
    </div>
  {/if}
  {#if writeFailed}
    <div class="notice">
      <Notice role="note" text={t.edit.failed.other} />
    </div>
  {/if}
  {#if failed}
    <div class="notice">
      <Notice
        role="note"
        text={t.main.loadFailed}
        action={{ label: t.main.retry, onclick: load }}
      />
    </div>
  {:else if found !== undefined && visible.length === 0}
    <div class="no-match">
      <EmptyState size="desk" orb={false} title={t.main.empty.noMatch(found.query.trim())} />
    </div>
  {:else}
    <ItemList
      {t}
      items={visible}
      scroller={listCol}
      selectedId={shownId}
      query={found?.query ?? ''}
      {clock}
      onselect={(id) => (selected = id)}
    />
  {/if}
{/snippet}

<div class={['main', tier()]}>
  <div class="frame" inert={drawerOpen || quickOpen || dialog !== undefined}>
    {#if tier() === 'wide'}
      <div class="sidebar-col">
        <Sidebar
          {t}
          {counts}
          {tags}
          {filter}
          onfilter={choose}
          {lock}
          {onlock}
          onsettings={() => onsettings?.(false)}
        />
      </div>
    {/if}

    {#if list !== undefined && items.length === 0 && editing === undefined}
      <div class="empty-col">
        {#if tier() !== 'wide'}
          <div class="head">{@render listHead()}</div>
        {/if}
        {@render emptyVault()}
      </div>
    {:else if tier() !== 'narrow' || (shownId === undefined && editing === undefined)}
      <section class="list-col" aria-label={t.main.listLabel} bind:this={listCol}>
        <div class="head">{@render listHead()}</div>
        {@render rows()}
      </section>
    {/if}

    {#if editing !== undefined}
      <main class="detail-col">
        {#key editRound}
          <Edit
            {t}
            {backend}
            detail={editing.detail}
            kind={editing.kind}
            now={clock()}
            onsaved={saved}
            oncancel={closeEdit}
            ondelete={askDelete}
            onexport={(confirm) => {
              const id = editing?.detail?.id;
              if (id !== undefined) dialog = { type: 'export', id, confirm };
            }}
          />
        {/key}
      </main>
    {:else if items.length > 0 && (tier() !== 'narrow' || shownId !== undefined)}
      <main class="detail-col">
        {#if tier() === 'narrow'}
          <div class="back">
            <Button
              type="button"
              variant="quiet"
              size="touch"
              icon="chevron-left"
              onclick={() => (selected = undefined)}
            >
              {t.label.back}
            </Button>
          </div>
        {/if}
        {#if detailShown && detail !== undefined}
          <Detail
            {t}
            {detail}
            now={clock()}
            revealed={revealedValue}
            {onreveal}
            {oncopy}
            {oncopyenv}
            toast={shownToast}
            onedit={() => openEdit(detail)}
            {onresolve}
          />
        {/if}
      </main>
    {/if}
  </div>

  {#if floatingToast !== undefined}
    <ExtToast
      name={floatingToast.name}
      seconds={floatingToast.seconds}
      size={tier() === 'narrow' ? 'touch' : 'desk'}
    />
  {/if}

  {#if drawerOpen && tier() !== 'wide'}
    <div class="drawer-layer">
      <div class="scrim" aria-hidden="true" onclick={() => closeDrawer()}></div>
      <div class="drawer" bind:this={drawer}>
        <Sidebar
          id="pv-nav"
          drawer
          {t}
          {counts}
          {tags}
          {filter}
          onfilter={choose}
          {lock}
          {onlock}
          onsettings={() => onsettings?.(false)}
          onclose={() => closeDrawer()}
        />
      </div>
    </div>
  {/if}

  {#if dialog?.type === 'update'}
    <UpdateHelp {locale} current={APP_VERSION} onclose={() => (dialog = undefined)} />
  {:else if dialog?.type === 'delete'}
    <Dialog
      aria-labelledby="pv-delete-title"
      kind="delete"
      title={t.edit.deleteTitle(dialog.title)}
      body={t.edit.deleteBody}
      secondary={{ label: t.action.cancel, onclick: () => (dialog = undefined) }}
      primary={{ label: t.edit.delete, onclick: confirmDelete }}
      onclose={() => (dialog = undefined)}
    />
  {:else if dialog?.type === 'export'}
    {@const { folder, fileName, location } = dialog.confirm}
    <Dialog
      aria-labelledby="pv-save-warning-title"
      kind="risk"
      title={t.saveWarning.title[folder]}
      body={`${t.saveWarning.body[folder]}\n${t.saveWarning.outside}`}
      secondary={{ label: t.saveWarning.saveHere, onclick: () => answerExport(true) }}
      primary={{ label: t.saveWarning.chooseOther, onclick: () => answerExport(false, true) }}
      onclose={() => answerExport(false)}
    >
      <div class="export-file">
        <span class="export-icon"><Icon name="file" size={20} /></span>
        <span class="export-text">
          <span class="export-name">{fileName}</span>
          <span class="export-where">{[t.saveWarning.root[folder], ...location].join(' › ')}</span>
        </span>
      </div>
    </Dialog>
  {/if}

  {#if quickOpen && list !== undefined}
    <QuickSearch
      {t}
      {backend}
      {byId}
      onclose={closeQuick}
      oncopy={quickCopy}
      onopen={(id) => {
        selected = id;
        void closeQuick();
      }}
    />
  {/if}
</div>

<style>
  .main {
    position: relative;
    height: 100%;
    overflow: hidden;
  }

  .frame {
    display: flex;
    height: 100%;
    min-height: 0;
  }

  .sidebar-col {
    flex: 0 0 var(--col-sidebar);
    min-width: 0;
    overflow-y: auto;
  }

  .list-col,
  .empty-col {
    display: flex;
    flex-direction: column;
    min-width: 0;
    overflow-y: auto;
    background: var(--bg);
  }

  .list-col {
    flex: 0 0 var(--col-list);
    border-right: 1px solid var(--line);
  }

  .medium .list-col {
    flex-basis: var(--col-list-md);
  }

  .narrow .list-col {
    flex: 1 1 auto;
    border-right: 0;
  }

  .empty-col {
    flex: 1 1 auto;
  }

  .head {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    padding: var(--space-4) var(--space-4) var(--space-3);
  }

  .medium .head,
  .narrow .head {
    gap: var(--space-2);
    padding: var(--space-4) var(--space-3) var(--space-2);
  }

  .nav-line {
    display: flex;
    align-items: center;
    gap: var(--space-1);
  }

  .nav-button {
    flex: 1;
    min-width: 0;
    display: flex;
    align-items: center;
    gap: 10px;
    min-height: var(--touch-min);
    padding: 0 10px;
    border: 0;
    border-radius: var(--radius-lg);
    background: transparent;
    font: inherit;
    font-size: 15px;
    color: var(--text);
    text-align: left;
    cursor: pointer;
  }

  .nav-name {
    font-weight: 600;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .nav-count {
    font-size: 12px;
    font-variant-numeric: tabular-nums;
    color: var(--muted);
  }

  .nav-button:hover {
    background: var(--raised);
  }

  .sort-line {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }

  .medium .sort-line,
  .narrow .sort-line {
    padding-left: var(--space-1);
  }

  .sort {
    flex: 1;
    font-size: 13px;
    color: var(--muted);
  }

  .notice {
    padding: 0 var(--space-4) var(--space-3);
  }

  .no-match {
    padding: var(--space-6) var(--space-4);
  }

  .empty {
    flex: 1 1 auto;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: var(--space-6);
  }

  .detail-col {
    flex: 1 1 0;
    min-width: 0;
    overflow-y: auto;
    background: var(--panel);
  }

  .back {
    padding: var(--space-3) var(--space-3) 0;
  }

  /* 저장 경고의 파일 상자. */
  .export-file {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    min-height: 64px;
    margin-top: var(--space-2);
    padding: var(--space-2) 14px;
    border: 1px solid var(--line);
    border-radius: var(--radius-md);
    background: var(--bg);
  }

  .export-icon {
    flex: 0 0 20px;
    display: flex;
    justify-content: center;
    color: var(--muted);
  }

  .export-text {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .export-name,
  .export-where {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .export-name {
    font-weight: 500;
  }

  .export-where {
    font-size: 13px;
    color: var(--muted);
  }

  .drawer-layer {
    position: absolute;
    inset: 0;
    z-index: 10;
  }

  .scrim {
    position: absolute;
    inset: 0;
    background: var(--scrim);
  }

  .drawer {
    position: absolute;
    top: 0;
    bottom: 0;
    left: 0;
    width: var(--col-drawer);
    max-width: 100%;
    overflow-y: auto;
  }
</style>
