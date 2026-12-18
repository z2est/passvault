// 한국어 문구입니다. 이 파일이 기준이고, 키의 모양은 `Messages` 타입이 되어 en.ts를 검사합니다.
// 개수, 시간, 이름이 들어가는 문구는 타입이 붙은 매개변수를 받는 함수로 둡니다.

import { withObjectParticle, withWithParticle } from './josa';

/** 시각. 한국어는 목록과 문장 안의 말이 같습니다. */
const WHEN = {
  today: '오늘',
  yesterday: '어제',
  daysAgo: (n: number) => `${n}일 전`,
  lastWeek: '지난주',
};

/** 상세의 칸 이름표. 추가 칸은 이름도 비밀이라 번호로 적습니다. */
const FIELD = {
  username: '아이디',
  password: '비밀번호',
  url: 'URL',
  notes: '메모',
  tags: '태그',
  title: '제목',
  fileName: '파일 이름',
  fileSize: '크기',
  file: '파일',
  extraName: (n: number) => `추가 칸 ${n} 이름`,
  extraValue: (n: number) => `추가 칸 ${n} 값`,
};

/** 충돌한 값의 수("두 값", "값 3개"). */
const bothOrAll = (values: number) => (values === 2 ? '두 값' : `값 ${values}개`);

/** 기기 수를 세는 말(기기 두 대). 다섯 대부터는 숫자로 적습니다. */
const COUNT_WORDS: Record<number, string> = { 1: '한', 2: '두', 3: '세', 4: '네' };

// 목록의 줄마다 부르므로 날짜 형식기는 한 번만 만듭니다(Intl.DateTimeFormat 생성이 format보다 훨씬 무겁습니다).
const DATE = {
  sameYear: new Intl.DateTimeFormat('ko-KR', { month: 'long', day: 'numeric' }),
  otherYear: new Intl.DateTimeFormat('ko-KR', { year: 'numeric', month: 'long', day: 'numeric' }),
};

/**
 * 굵게 적는 부분이 있는 문장입니다. 문자열은 그대로, `{ strong }`은 굵게 그립니다.
 * 줄은 배열의 원소이고 화면이 줄마다 나눠 그립니다.
 */
export type Rich = readonly (string | { readonly strong: string })[];

export const ko = {
  action: {
    copy: '복사',
    edit: '편집',
    show: '보기',
    hide: '가리기',
    save: '저장',
    cancel: '취소',
    unlock: '열기',
    lockNow: '지금 잠그기',
    newItem: '새 항목',
    settings: '설정',
  },
  label: {
    back: '이전',
    close: '닫기',
    showPassword: '비밀번호 보기',
    showValue: (name: string) => `${name} 값 보기`,
    copyValue: (name: string) => `${name} 값 복사`,
    importItem: (title: string) => `${title} 가져오기`,
    hideValue: (name: string) => `${name} 값 가리기`,
    hideField: (name: string) => `${name} 가리기`,
    resolveConflict: (title: string) => `${title} 충돌 해결`,
    useDeviceValue: (device: string) => `${device} 값 사용`,
    recoveryWords: '복구 키 24단어',
  },
  count: {
    variables: (n: number) => `변수 ${n}개`,
  },
  brand: {
    name: 'PassVault',
    orbAlt: 'PassVault 오브',
    appIconAlt: { dark: 'PassVault 앱 아이콘, 다크', light: 'PassVault 앱 아이콘, 라이트' },
  },
  // 앱 시작: 스플래시 다음의 시작 화면과 잠금 화면 제목입니다.
  launch: {
    startTitle: '이 기기에 볼트가 없습니다',
    lockTitle: '볼트가 잠겨 있습니다',
    createVault: '새 볼트 만들기',
    restoreBackup: '백업 파일에서 복원',
    // 볼트 파일은 없고 옛 볼트의 스냅샷·첨부가 남은 폴더입니다.
    remnants:
      '볼트 폴더에 이전 볼트의 스냅샷이나 첨부가 남아 있습니다.\n지워지지 않도록 새 볼트를 만들지 않습니다.',
  },
  // 최초 설정 세 단계.
  setup: {
    step: (n: number, total: number) => `${n} / ${total}`,
    next: '다음',
    passwordTitle: '마스터 비밀번호를 만듭니다',
    passwordBody:
      '이 비밀번호로 볼트를 엽니다.\n어디에도 저장하지 않으므로 잊으면 복구 키가 필요합니다.',
    passwordLabel: '마스터 비밀번호',
    passwordHint: '10자 이상이고 추측하기 어려워야 합니다.',
    confirmLabel: '한 번 더 입력',
    confirmMatch: '두 비밀번호가 같습니다',
    confirmMismatch: '두 비밀번호가 다릅니다. 다시 입력하십시오.',
    passwordUnassigned: '쓸 수 없는 글자가 있습니다. 다른 글자로 바꾸십시오.',
    passwordTooLong: '비밀번호가 너무 깁니다. 더 짧게 정하십시오.',
    recoveryTitle: '복구 키를 적어 두십시오',
    recoveryBody:
      '비밀번호를 잊었을 때 볼트를 여는 유일한 방법입니다.\n이 화면을 닫으면 다시 볼 수 없습니다.',
    recoveryNotice: '사진이나 파일로 남기지 말고 종이에 적어 보관하십시오.',
    recoveryDone: '적어 두었습니다',
    verifyTitle: '세 단어를 확인합니다',
    verifyBody: '적어 둔 복구 키에서 해당 순서의 단어를 입력하십시오.',
    wordLabel: (n: number) => `${n}번째 단어`,
    wordNotInList: '목록에 없는 단어입니다. 철자를 확인하십시오.',
    wordWrong: '적어 둔 단어와 다릅니다. 순서를 확인하십시오.',
    createVault: '볼트 만들기',
    // 3/3 저장 실패. 주요 버튼 위 Notice입니다.
    saveFailed: '볼트를 저장하지 못했습니다. 다시 시도하십시오.',
    // 1/3에서 키를 만들지 못함(setup_failed).
    createFailed: '볼트를 만들지 못했습니다. 다시 시도하십시오.',
    // 3/3에서 단어를 확인하지 못함. 버튼 위 Notice입니다.
    checkFailed: '단어를 확인하지 못했습니다. 다시 시도하십시오.',
  },
  // 잠금 해제.
  unlock: {
    passwordLabel: '마스터 비밀번호',
    forgot: '비밀번호를 잊으셨습니까? 복구 키 사용',
    // 비밀번호가 틀림(unlock_failed). 칸 아래 오류입니다. 연속 두 번째부터 앱 업데이트 안내를 더합니다.
    wrongPassword: '비밀번호가 맞지 않습니다. 다시 입력하십시오.',
    wrongRepeat: '다른 기기에서 새 버전으로 비밀번호를 바꿨다면 앱을 업데이트하십시오.',
    // 볼트 파일을 해석·인증하지 못함(vault_unreadable).
    unreadable: '볼트 파일을 읽지 못했습니다. 파일이 손상되었을 수 있습니다.',
    // 볼트 파일이 없어짐(vault_missing).
    missing: '볼트 파일을 찾지 못했습니다.',
    // 그 밖의 실패(unlock_error, 볼트 폴더 오류).
    failed: '볼트를 열지 못했습니다. 다시 시도하십시오.',
    outdatedTitle: '앱 업데이트가 필요합니다',
    outdatedBody: (required: string, current: string) =>
      `이 볼트는 PassVault ${required} 이상에서 열립니다.\n지금 앱은 ${current}입니다.`,
    howToUpdate: '업데이트 방법',
    // 무거운 볼트 설정(KdfNeedsConfirmation) 대화상자입니다.
    heavyTitle: '이 볼트를 여시겠습니까?',
    // 기준값이 있으면(키체인의 last_kdf) 마지막으로 연 설정과, 없으면 기본 설정과 비교한 문구입니다.
    heavyBody:
      '이 볼트의 설정이 이 기기에서 마지막으로 연 것보다 무겁습니다.\n다른 사람이 볼트 파일을 바꿨을 수 있으면 열지 마십시오.',
    heavyBodyDefault:
      '이 볼트의 설정이 기본 설정보다 무겁습니다.\n다른 사람이 볼트 파일을 바꿨을 수 있으면 열지 마십시오.',
    heavyMemory: '메모리',
    heavyPasses: '반복',
    heavyThreads: '병렬',
    heavyTime: '예상 시간',
    passes: (n: number) => `${n}회`,
    threads: (n: number) => `${n}`,
    about: (seconds: number) => `약 ${seconds}초`,
    heavyBaseline: (memory: string, passes: number, threads: number) =>
      `이 기기에서 마지막으로 연 설정은 메모리 ${memory}, 반복 ${passes}회, 병렬 ${threads}입니다.`,
    heavyBaselineDefault: (memory: string, passes: number, threads: number) =>
      `기본 설정은 메모리 ${memory}, 반복 ${passes}회, 병렬 ${threads}입니다.`,
    continue: '계속',
    // 보안 설정을 기본값으로 되돌림(device.json 확인 실패). 열린 화면의 Notice입니다.
    settingsReset:
      '보안 설정을 확인하지 못해 기본값으로 되돌렸습니다.\n자동 잠금과 클립보드 삭제 시간을 확인하십시오.',
    openSettings: '설정 열기',
    // vault.passvault가 없어 vault.bak으로 엶. 열린 화면의 Notice입니다.
    fromBackup: '볼트 파일이 없어 직전 버전으로 열었습니다.',
    // 볼트 파일이 손상되어 따로 치우고 vault.bak으로 엶(setAside). fromBackup 문구를 대신합니다.
    setAside: '볼트 파일이 손상되어 직전 버전으로 열었습니다.',
  },
  // 복구 키로 열기. 새 비밀번호 단계는 최초 설정 1/3의 문구를 씁니다.
  recover: {
    title: '복구 키로 볼트를 엽니다',
    body: '볼트를 만들 때 적어 둔 24단어를 순서대로 입력하십시오.',
    label: '복구 키',
    hint: '단어 사이는 띄어 씁니다.',
    count: (n: number) => `24단어 중 ${n}단어`,
    notice: '복구 키로 열면 새 마스터 비밀번호를 만들어야 합니다.',
    // 단어 수·목록·체크섬이 맞지 않음(recovery_invalid).
    invalid: '복구 키가 아닙니다. 단어와 순서를 확인하십시오.',
    // 이 볼트의 복구 키가 아님(unlock_failed).
    wrong: '이 볼트의 복구 키가 아닙니다. 적어 둔 단어를 확인하십시오.',
    // 저장하려는 사이 볼트 파일이 바뀜(vault_changed).
    changed: '볼트 파일이 바뀌어 저장하지 않았습니다. 다시 시도하십시오.',
  },
  // 메인 화면.
  main: {
    navLabel: '볼트 탐색',
    listLabel: '항목 목록',
    searchLabel: '볼트 검색',
    searchPlaceholder: '제목, 아이디, URL, 태그 검색',
    all: '전체',
    kinds: { login: '로그인', env: '환경변수', file: '파일', note: '메모' } satisfies Record<
      'login' | 'env' | 'file' | 'note',
      string
    >,
    needsResolving: '충돌 해결 필요',
    tags: '태그',
    tag: (name: string) => `#${name}`,
    sync: '기기 동기화',
    sortRecent: '최근 수정순',
    remaining: (minutes: number, seconds: number) =>
      `${minutes}:${String(seconds).padStart(2, '0')}`,
    lockLabel: (minutes: number, seconds: number) =>
      `지금 잠그기, ${minutes}분 ${seconds}초 뒤 자동 잠금`,
    openSidebar: (current: string) => `사이드바 열기, 지금 ${current}`,
    closeSidebar: '사이드바 닫기',
    // 삭제와 동시에 다른 칸을 고쳐 제목 없이 살아난 항목.
    untitled: '제목 없음',
    // 기기 목록(4단계)이 생기기 전의 충돌 값 기기 이름. 설치 ID 순서입니다.
    device: (n: number) => `기기 ${n}`,
    envCount: (n: number) => `환경변수 ${n}개`,
    copyEnv: '.env 전체 복사',
    addVariable: '변수 추가 또는 .env 붙여넣기',
    // 지난 주(월요일 시작) 안이면 "지난주", 그보다 오래되면 날짜입니다.
    when: WHEN,
    date: (date: Date, sameYear: boolean) => DATE[sameYear ? 'sameYear' : 'otherYear'].format(date),
    // 문장 안의 시각("어제 수정").
    whenInline: WHEN,
    // 기기 이름은 4단계가 정할 때까지 적지 않습니다.
    edited: (when: string) => `${when} 수정`,
    banner: {
      // "API_KEY를 기기 두 대에서 각각 수정했습니다." 칸이 여럿이면 "칸 2개를".
      what: (name: string, devices: number) =>
        `${withObjectParticle(name)} 기기 ${COUNT_WORDS[devices] === undefined ? `${devices}대` : `${COUNT_WORDS[devices]} 대`}에서 각각 수정했습니다.`,
      fields: (n: number) => `칸 ${n}개`,
      safeEnv: (values: number) =>
        `${bothOrAll(values)} 모두 보관 중이며, 하나를 고르면 .env 전체를 복사할 수 있습니다.`,
      // 환경변수가 아닌 항목의 충돌.
      safe: (values: number) => `${bothOrAll(values)} 모두 보관 중입니다.`,
    },
    field: FIELD,
    // 문장 안의 칸 이름("비밀번호 보기"). 한국어는 이름표와 같습니다.
    fieldInline: FIELD,
    showField: (label: string) => `${label} 보기`,
    copyField: (label: string) => `${label} 복사`,
    empty: {
      title: '볼트가 비어 있습니다',
      body: '항목을 새로 만들거나, 메모장에 적어 둔 내용을 한 번에 옮길 수 있습니다.',
      import: '메모장에서 가져오기',
      // 검색 결과가 없을 때.
      noMatch: (query: string) => `'${withWithParticle(query, "'")} 일치하는 항목이 없습니다`,
    },
    // 빠른 검색(⌘K).
    quick: {
      results: (n: number) => `결과 ${n}개`,
      resultsLabel: '검색 결과',
      enter: 'Enter',
      esc: 'Esc',
      // Enter로 복사한 대상의 이름(Toast). field는 문장 안의 칸 이름입니다.
      copyName: (title: string, field: string) => `${title} ${field}`,
      // 환경변수는 "{제목} 환경변수 N개"입니다.
      copyEnvName: (title: string, n: number) => `${title} 환경변수 ${n}개`,
    },
    // 목록·상세를 불러오지 못함(vault_locked 밖의 오류).
    loadFailed: '항목을 불러오지 못했습니다. 다시 시도하십시오.',
    // 클립보드에 넣지 못함(clipboard_failed 등). 목록 위 Notice입니다.
    copyFailed: '복사하지 못했습니다. 다시 시도하십시오.',
    // 키 교체 뒤 새 키로 옮기지 못한 첨부(vault_entry의 unreadable). 상세 위 Notice입니다.
    fileUnreadable: '이 첨부 파일은 열 수 없습니다. 파일이 손상되어 새 키로 옮기지 못했습니다.',
    retry: '다시 시도',
  },
  // 항목 추가·편집.
  edit: {
    headingEdit: '항목 편집',
    headingNew: '새 항목',
    kind: '종류',
    // 새 항목의 종류 칩.
    kinds: { login: '로그인', env: '환경변수', file: '파일', note: '메모' } satisfies Record<
      'login' | 'env' | 'file' | 'note',
      string
    >,
    tagsHint: '쉼표로 구분합니다.',
    body: '본문',
    variables: '변수',
    variableName: (n: number) => `${n}번째 변수 이름`,
    variableValue: (name: string) => `${name} 값`,
    deleteVariable: (name: string) => `${name} 삭제`,
    addVariable: '변수 추가',
    pasteEnv: '.env 붙여넣기',
    pastePlaceholder: 'KEY=value',
    pasteHint: '붙여넣은 줄을 변수로 나눕니다.\n이름이 같은 변수는 새 값으로 바꿉니다.',
    file: '파일',
    replaceFile: '다른 파일로 바꾸기',
    // 새 파일 항목의 첫 고르기.
    chooseFile: '파일 고르기',
    exportFile: '파일로 저장',
    fileLimit: '20MB까지 넣을 수 있습니다.',
    exportNotice:
      '파일로 저장하면 볼트 밖에 평문 사본이 생깁니다.\n클라우드와 동기화되는 폴더나 다운로드 폴더를 고르면 저장하기 전에 한 번 더 묻습니다.',
    deleteItem: '항목 삭제',
    // 삭제 확인 대화상자.
    deleteTitle: (title: string) => `${title} 항목을 삭제하시겠습니까?`,
    deleteBody: '다음 동기화 때 다른 기기에서도 삭제됩니다.',
    delete: '삭제',
    // 입력 오류와 저장 실패.
    nameInvalid: '변수 이름은 영문자, 숫자, _로 쓰고 숫자로 시작하지 않습니다.',
    nameDuplicate: '같은 이름의 변수가 있습니다.',
    tooLong: '입력이 너무 깁니다.',
    failed: {
      vault_changed:
        '볼트 파일이 앱 밖에서 바뀌어 저장하지 않았습니다. 고친 내용은 그대로 있습니다.',
      limit_exceeded: '볼트에 넣을 수 있는 크기를 넘어 저장하지 않았습니다.',
      env_paste_invalid: '붙여넣은 글에 변수가 아닌 줄이 있습니다. KEY=value 줄만 붙여넣으십시오.',
      file_too_large: '20MB를 넘는 파일은 넣을 수 없습니다.',
      file_failed: '파일을 읽거나 쓰지 못했습니다. 다시 시도하십시오.',
      other: '저장하지 못했습니다. 다시 시도하십시오.',
    },
  },
  // 첨부를 동기화 폴더·다운로드 폴더에 저장할 때.
  saveWarning: {
    title: {
      icloud: 'iCloud와 동기화되는 폴더에 저장하시겠습니까?',
      onedrive: 'OneDrive와 동기화되는 폴더에 저장하시겠습니까?',
      dropbox: 'Dropbox와 동기화되는 폴더에 저장하시겠습니까?',
      google_drive: 'Google Drive와 동기화되는 폴더에 저장하시겠습니까?',
      cloud: '클라우드와 동기화되는 폴더에 저장하시겠습니까?',
      downloads: '다운로드 폴더에 저장하시겠습니까?',
    },
    body: {
      icloud: '이 폴더에 저장하면 평문 사본이 iCloud로 올라갑니다.',
      onedrive: '이 폴더에 저장하면 평문 사본이 OneDrive로 올라갑니다.',
      dropbox: '이 폴더에 저장하면 평문 사본이 Dropbox로 올라갑니다.',
      google_drive: '이 폴더에 저장하면 평문 사본이 Google Drive로 올라갑니다.',
      cloud: '이 폴더에 저장하면 평문 사본이 클라우드로 올라갑니다.',
      downloads: '이 폴더에 저장하면 평문 사본이 다운로드 폴더에 남습니다.',
    },
    outside: '볼트 밖에 저장한 사본은 PassVault가 지우거나 잠글 수 없습니다.',
    root: {
      icloud: 'iCloud Drive',
      onedrive: 'OneDrive',
      dropbox: 'Dropbox',
      google_drive: 'Google Drive',
      cloud: '클라우드 저장소',
      downloads: '다운로드',
    },
    saveHere: '여기에 저장',
    chooseOther: '다른 폴더 선택',
  },
  // 설정.
  settings: {
    title: '설정',
    backToVault: '볼트로 돌아가기',
    backToSettings: '설정으로 돌아가기',
    security: '보안',
    autoLock: '자동 잠금',
    clipboard: '클립보드 자동 삭제',
    changePassword: '마스터 비밀번호 변경',
    reissue: '복구 키 재발급',
    // 데이터 묶음. 백업 두 줄과 메모장 가져오기입니다.
    data: '데이터',
    backupExport: '백업 내보내기',
    backupImport: '백업에서 가져오기',
    importNotes: '메모장에서 가져오기',
    seconds: (n: number) => `${n}초`,
    minutes: (n: number) => `${n}분`,
    hours: (n: number) => `${n}시간`,
    // 대화상자 제목 안의 시간(English는 단위를 풀어 씀, "Extend auto-lock to 30 minutes?").
    minutesLong: (n: number) => `${n}분`,
    secondsLong: (n: number) => `${n}초`,
    // 고르는 목록의 기본값 줄 옆에 muted로 적습니다.
    default: '기본',
    autoLockBody: '사용하지 않고 이 시간이 지나면 볼트를 잠급니다.',
    clipboardBody: '복사한 값을 이 시간이 지나면 클립보드에서 지웁니다.',
    longerNotice: '지금보다 길게 정하면 마스터 비밀번호를 다시 확인합니다.',
    // 본인 확인 Dialog 제목. 시간 뒤의 조사는 분·시간 "으로", 초 "로"입니다.
    extendAutoLock: (time: string) =>
      `자동 잠금 시간을 ${time}${time.endsWith('초') ? '로' : '으로'} 늘리시겠습니까?`,
    extendClipboard: (time: string) =>
      `클립보드 삭제 시간을 ${time}${time.endsWith('초') ? '로' : '으로'} 늘리시겠습니까?`,
    confirmBody: '보안 설정을 약하게 바꿀 때는 마스터 비밀번호를 다시 확인합니다.',
    passwordLabel: '마스터 비밀번호',
    apply: '변경',
    wrongPassword: '비밀번호가 맞지 않습니다. 다시 입력하십시오.',
    saveFailed: '설정을 저장하지 못했습니다. 다시 시도하십시오.',
    changeTitle: '마스터 비밀번호를 바꿉니다',
    changeBody: '볼트의 내용은 그대로이고, 여는 비밀번호만 바뀝니다.',
    currentLabel: '지금 비밀번호',
    newLabel: '새 비밀번호',
    leaked: '유출이 의심됩니다',
    // 연결된 기기가 없는 동안(동기화 4단계 전)의 문장입니다.
    changeNotice: '이미 내보낸 백업은 이전 비밀번호로 열립니다.\n백업을 새로 내보내십시오.',
    leakedNotice:
      '볼트 키와 복구 키를 새로 만들고, 24단어를 다시 적습니다.\n이미 내보낸 백업과 동기화 전 기기의 사본은 예전 비밀번호로 열립니다.',
    changeAction: '비밀번호 변경',
    leakedAction: '변경과 키 교체',
    vaultSaveFailed: '볼트를 저장하지 못했습니다. 다시 시도하십시오.',
    vaultChanged: '볼트 파일이 바뀌어 저장하지 않았습니다. 다시 시도하십시오.',
    rotateFailed: '키를 교체하지 못했습니다. 다시 시도하십시오.',
    // 세 단어 확인 뒤 키 교체 저장이 실패함. 디스크에 이미 쓰였을 수 있어
    // 새 단어를 버리지 않고 다시 누르게 합니다. 다시 누르면 쓰인 교체를 마칩니다.
    rotateSaveFailed: '키 교체를 저장하지 못했습니다.\n새 복구 키를 버리지 말고 다시 시도하십시오.',
    // 옛 키 4개로 키 교체가 막힘: 여러 기기 볼트, 혼자 쓰는 볼트.
    blocked: {
      sync: '이전 키 4개가 남아 있어 키를 새로 만들 수 없습니다.\n모든 기기를 동기화하면 이전 키가 정리됩니다. 그 뒤에 다시 시도하십시오.',
      attachments:
        '이전 키 4개가 남아 있어 키를 새로 만들 수 없습니다.\n열 수 없는 첨부가 있어 이전 키를 정리하지 못했습니다. 그 첨부 항목을 지운 뒤 다시 시도하십시오.',
    } as Record<'sync' | 'attachments', string>,
    reissueTitle: '복구 키를 새로 만듭니다',
    reissueBody:
      '지금 쓰는 복구 키가 다른 사람에게 알려졌을 수 있다면 새로 만드십시오.\n새 24단어를 종이에 적을 준비가 필요합니다.',
    reissueNotice:
      '새 키의 세 단어를 확인하면 이전 복구 키는 쓸 수 없게 됩니다.\n이전 키를 적어 둔 종이는 폐기하십시오.',
    reissueAction: '새 복구 키 만들기',
    wordsTitle: '새 복구 키를 적어 두십시오',
    wordsBody:
      '세 단어를 확인하면 이전 복구 키는 쓸 수 없게 됩니다.\n이 화면을 닫으면 다시 볼 수 없습니다.',
    finishReissue: '복구 키 교체 완료',
    // 설정 위 Notice. 비밀번호 변경의 기기 문장은 연결된 기기가 없는 동안 백업 문장입니다.
    donePassword: '마스터 비밀번호를 바꿨습니다.\n이미 내보낸 백업은 이전 비밀번호로 열립니다.',
    doneLeaked:
      '마스터 비밀번호와 복구 키를 바꿨습니다.\n이전 복구 키를 적어 둔 종이는 폐기하십시오.',
    doneReissue: '복구 키를 교체했습니다.\n이전 키를 적어 둔 종이는 폐기하십시오.',
    // 키 교체 뒤 첨부를 다 옮기지 못함(rotate_finish의 blobsLeft, blobsUnreadable). 위 문구 뒤 한 줄입니다.
    doneBlobsLeft: '첨부 일부는 다음에 볼트를 열 때 새 키로 옮깁니다.',
    doneBlobsUnreadable: (n: number) => `첨부 ${n}개는 열 수 없어 새 키로 옮기지 못했습니다.`,
  },
  // 앱 업데이트 방법. 링크 주소는 배포 단계가 정하므로 적지 않습니다.
  // 메모장 가져오기.
  import: {
    title: '메모장에서 가져오기',
    // 주요 버튼의 개수는 고른 줄 수입니다.
    action: (n: number) => `항목 ${n}개 가져오기`,
    // 텍스트 파일을 골라 왼쪽 칸에 넣습니다.
    openFile: '파일 열기',
    source: '붙여넣은 내용',
    placeholder: '메모장의 내용을 여기에 붙여넣으십시오.',
    hint: 'KEY=value 줄과 "아이디 / 비밀번호" 줄을 인식합니다.',
    // 제목의 개수는 인식한 줄(로그인, 환경변수 묶음) 수입니다. 인식하지 못한 줄은 세지 않습니다.
    recognised: (n: number) => `인식한 항목 ${n}개`,
    emptyList: '붙여넣은 내용에서 인식한 항목이 여기에 나옵니다.',
    notice: '가져온 뒤에도 원본 메모에는 평문이 남습니다.\n다음 단계에서 정리 방법을 안내합니다.',
    unrecognised: '인식하지 못한 줄',
    envSet: (n: number) => `환경변수 묶음 ${n}`,
    noteLabel: (title: string) => `"${title}" 줄을 메모로 가져오기`,
    // 첫 줄이 비밀값처럼 보이는 메모의 번호 제목, 가져오지 않는 주석, 연 파일.
    noteNumber: (n: number) => `메모 ${n}`,
    commentsSkipped: (variables: string, n: number) =>
      `${variables}, 주석 ${n}줄은 가져오지 않습니다`,
    fileOpened: (name: string) =>
      `${name} 파일을 열었습니다. 내용은 이 칸에 보이지 않습니다. 붙여넣으면 파일 대신 붙여넣은 내용을 가져옵니다.`,
    failed: {
      import_too_large: '붙여넣은 내용이 너무 큽니다. 512 KB 이하로 나누어 붙여넣으십시오.',
      import_line_too_long: '한 줄이 너무 깁니다. 64 KB 이하로 나누십시오.',
      import_too_many: '인식한 항목이 20,000개를 넘습니다. 나누어 가져오십시오.',
      import_control:
        '붙여넣은 내용에 쓸 수 없는 제어 문자가 있습니다. 지우고 다시 붙여넣으십시오.',
      import_not_utf8: '붙여넣은 내용을 읽을 수 없습니다. UTF-8 텍스트로 붙여넣으십시오.',
    } as Record<
      | 'import_too_large'
      | 'import_line_too_long'
      | 'import_too_many'
      | 'import_control'
      | 'import_not_utf8',
      string
    >,
    saveFailed: '볼트를 저장하지 못했습니다. 다시 시도하십시오.',
  },
  // 흔적 정리 안내. 체크 상자는 사용자가 한 일을 표시할 뿐 저장하지
  // 않습니다.
  cleanup: {
    title: '원본에 남은 평문을 정리하십시오',
    body: (n: number) =>
      `항목 ${n}개를 볼트로 옮겼습니다.\n원본 메모에는 같은 내용이 평문으로 남아 있습니다.`,
    file: '원본 메모 파일을 지우고 휴지통을 비웁니다',
    tabs: '메모장에 열려 있는 탭을 닫습니다',
    tabsSub: 'Windows 메모장은 저장하지 않은 탭도 디스크에 남깁니다.',
    keys: (n: number) => `평문으로 두었던 키 ${n}개를 재발급합니다`,
    passwords: (n: number) => `평문으로 두었던 비밀번호 ${n}개를 바꿉니다`,
    later: '나중에 하기',
    done: '완료',
  },
  // 앱 밖에서 볼트 파일이 바뀜. 합치지 않은 행은
  // changed, reason, kept 세 줄이고 첫 줄과 셋째 줄은 모든 행에서 같습니다.
  fileChanged: {
    merged: '앱 밖에서 볼트 파일이 바뀌어 합쳤습니다.',
    changed: '앱 밖에서 볼트 파일이 바뀌었습니다.',
    kept: '바뀐 파일은 볼트 폴더에 다른 이름으로 남겼습니다.',
    reason: {
      other_vault: '이 볼트의 내용이 아니어서 합치지 않았습니다.',
      stale: '삭제 기록을 정리하기 전의 오래된 사본이어서 합치지 않았습니다.',
      old_key: '교체되기 전 키로 만든 사본이어서 합치지 않았습니다.',
      unreadable: '이 볼트의 파일로 확인하지 못해 합치지 않았습니다.',
      // 이 기기가 모르는 키 세대(다른 기기의 키 교체).
      newer_key: '키가 교체된 파일이어서 합치지 않았습니다.',
      app_too_old: '이 앱보다 새 버전이 필요한 내용이어서 합치지 않았습니다.',
    } as Record<
      'other_vault' | 'stale' | 'old_key' | 'unreadable' | 'newer_key' | 'app_too_old',
      string
    >,
    // 이 볼트의 더 새 상태일 수 있는 파일을 남기지도 덮지도 않고 저장을 멈춤(kept 대신).
    heldLock: '그 파일은 그대로 두었고, 잠근 뒤 다시 열 때까지 저장하지 않습니다.',
    heldUpdate: '그 파일은 그대로 두었고, 앱을 업데이트할 때까지 저장하지 않습니다.',
    pick: '항목 골라서 가져오기',
    // 합친 파일의 비밀번호가 이김(다른 기기의 비밀번호 변경). merged 다음 줄입니다.
    mergedPassword: '그 파일의 비밀번호가 달라 다음 잠금 해제부터는 그 비밀번호를 입력하십시오.',
    // 볼트 파일이 앱 밖에서 지워져 열린 볼트로 곧바로 다시 씀.
    recreated: '앱 밖에서 볼트 파일이 지워져 열린 볼트로 다시 만들었습니다.',
  },
  updateHelp: {
    title: '앱을 업데이트하는 방법',
    body: '배포 페이지에서 새 버전의 설치 파일을 받아 이 앱 위에 설치하십시오.\n설치해도 볼트와 설정은 그대로입니다.\n배포 페이지에서 받은 파일만 설치하십시오.',
    appVersion: '지금 앱 버전',
    vaultVersion: '볼트가 요구하는 버전',
  },
  // 백업 내보내기·복원·가져오기.
  backup: {
    done: '완료',
    retry: '다시 시도',
    // 만든 날. 날짜는 이 기기의 시간대입니다.
    madeOn: (date: Date) =>
      `${new Intl.DateTimeFormat('ko-KR', { year: 'numeric', month: 'long', day: 'numeric' }).format(date)}에 만든 백업`,
    // 파일 수를 세는 말.
    count: (n: number) => `${n}개`,
    export: {
      title: '백업을 저장했습니다',
      summary: (entries: number, size: string, location: string) =>
        `항목 ${entries}개, ${size}, ${location}`,
      notice:
        '백업 파일은 볼트와 같은 방식으로 암호화되어 있습니다.\n나중에 마스터 비밀번호나 복구 키를 바꿔도 이 파일은 지금의 비밀번호와 복구 키로만 열립니다.',
      showInFolder: '폴더에서 보기',
      partialTitle: (n: number) => `백업에 넣지 못한 첨부 ${n}개`,
      partialNote: '열 수 없는 첨부는 이 백업으로 복원할 수 없습니다.',
      // 동기화 폴더·다운로드 폴더에 저장할 때(첨부 저장 경고와 같은 대화상자). 둘째 줄은 saveWarning.outside입니다.
      warnTitle: {
        icloud: 'iCloud와 동기화되는 폴더에 백업하시겠습니까?',
        onedrive: 'OneDrive와 동기화되는 폴더에 백업하시겠습니까?',
        dropbox: 'Dropbox와 동기화되는 폴더에 백업하시겠습니까?',
        google_drive: 'Google Drive와 동기화되는 폴더에 백업하시겠습니까?',
        cloud: '클라우드와 동기화되는 폴더에 백업하시겠습니까?',
        downloads: '다운로드 폴더에 백업하시겠습니까?',
      },
      warnBody: {
        icloud: '백업 파일은 암호화되어 있지만 사본이 iCloud에 남습니다.',
        onedrive: '백업 파일은 암호화되어 있지만 사본이 OneDrive에 남습니다.',
        dropbox: '백업 파일은 암호화되어 있지만 사본이 Dropbox에 남습니다.',
        google_drive: '백업 파일은 암호화되어 있지만 사본이 Google Drive에 남습니다.',
        cloud: '백업 파일은 암호화되어 있지만 사본이 클라우드에 남습니다.',
        downloads: '백업 파일은 암호화되어 있지만 사본이 다운로드 폴더에 남습니다.',
      },
    },
    // 일하는 대화상자: 하는 일마다 제목이 다릅니다.
    working: {
      export: '백업을 만드는 중입니다',
      verify: '백업을 확인하는 중입니다',
      restore: '백업을 복원하는 중입니다',
      import: '백업에서 가져오는 중입니다',
      body: '첨부가 많으면 시간이 걸립니다.',
      progress: (done: number, total: number) => `첨부 ${total}개 중 ${done}개를 확인했습니다`,
    },
    heavy: {
      title: '이 백업을 여시겠습니까?',
      body: (memory: string) =>
        `이 백업은 여는 데 메모리 ${memory}를 씁니다.\n다른 사람에게 받은 파일이면 열지 마십시오.`,
      usual: (memory: string) => `보통 백업은 ${memory}를 씁니다`,
      open: '열기',
      decline: '열지 않음',
    },
    password: {
      title: '백업의 마스터 비밀번호를 입력하십시오',
      body: '백업을 만들 때 쓰던 비밀번호가 필요합니다.',
      recoveryLink: '복구 키로 열기',
      open: '열기',
      // 복구 키가 이 백업의 것이 아님(unlock_failed, 복구 키 화면).
      wrongRecovery: '이 백업의 복구 키가 아닙니다. 적어 둔 단어를 확인하십시오.',
    },
    // 복구 키 입력. 볼트를 여는 문구를 백업에 맞게 바꿉니다.
    recover: {
      title: '복구 키로 백업을 엽니다',
      body: '이 백업을 만들 때의 복구 키 24단어를 순서대로 입력하십시오.',
    },
    remnants: {
      title: '이전 볼트의 스냅샷을 지우고 복원하시겠습니까?',
      body: '볼트 폴더에 이전 볼트의 스냅샷이 남아 있습니다.\n복원하면 이 스냅샷은 지워지고 되돌릴 수 없습니다.',
      restore: '복원',
    },
    blobs: {
      title: (n: number) => `첨부 ${n}개를 열 수 없습니다`,
      body: (whole: boolean) =>
        `이 백업에서 아래 첨부가 깨졌거나 빠져 있습니다.\n계속하면 이 첨부는 ${whole ? '복원하지' : '가져오지'} 않습니다.`,
      unreferenced: (n: number, whole: boolean) =>
        `어느 항목도 쓰지 않는 첨부 ${n}개도 ${whole ? '복원하지' : '가져오지'} 않습니다.`,
    },
    whole: {
      title: '이 백업으로 볼트를 복원하시겠습니까?',
      items: '항목',
      attachments: '첨부',
      notice: '이 기기는 새 기기로 시작합니다.\n다른 기기와는 다시 연결하십시오.',
      restore: '복원',
    },
    // 합치기 확인: 동기화의 대량 변경 확인과 같은 대화상자 규칙입니다.
    merge: {
      title: (n: number) => `항목 ${n}개가 바뀝니다.\n합치시겠습니까?`,
      body: '백업에서 온 변경입니다.\n내용을 확인하십시오.',
      deleted: '삭제',
      modified: '수정',
      added: '추가',
      titles: '바뀌는 항목',
      untitled: '제목 없음',
      notice: '합치기 전 상태를 이 기기에 저장해 두었습니다.',
      merge: '합치기',
    },
    // 합치기와 골라서 가져오기 고르기.
    mode: {
      title: '백업을 어떻게 가져오시겠습니까?',
      body: '이 백업은 지금 볼트와 같은 볼트에서 만든 것입니다.',
      merge: '합치기',
      mergeBody: '백업과 볼트를 하나로 합칩니다.\n볼트가 이미 알고 있는 변경은 되돌리지 않습니다.',
      pick: '골라서 가져오기',
      pickBody: '가져올 항목을 직접 고릅니다.\n지운 항목이나 바꾸기 전 값도 되찾을 수 있습니다.',
      next: '계속',
    },
    // 골라서 가져오기.
    pick: {
      // 남긴 사본(앱 밖 변경으로 거부한 볼트 파일)에서 가져올 때의 제목.
      copyTitle: '항목 골라서 가져오기',
      entries: (n: number) => `항목 ${n}개`,
      list: '가져올 항목',
      // 골라서 가져오기로 온 까닭(Notice).
      reason: {
        before_baseline:
          '이 백업은 삭제 기록을 정리하기 전의 오래된 사본입니다.\n그대로 합치면 지운 항목이 되살아날 수 있어서, 가져올 항목을 직접 고릅니다.',
        other_vault:
          '이 백업은 다른 볼트에서 만든 것입니다.\n합칠 수 없어서, 가져올 항목을 직접 고릅니다.',
        old_key:
          '이 백업은 교체되기 전 키로 만든 사본입니다.\n합칠 수 없어서, 가져올 항목을 직접 고릅니다.',
      },
      // 줄의 상태. 지운 날은 기록이 없어 적지 않습니다.
      status: {
        new: '볼트에 없는 항목',
        vault_newer: '볼트의 값이 더 새롭습니다',
        deleted: '볼트에서 지운 항목',
        differs: '볼트의 값과 다릅니다',
        same: '볼트와 같은 항목',
      },
    },
    result: {
      restored: '볼트를 복원했습니다',
      merged: (n: number) => `항목 ${n}개를 합쳤습니다`,
      imported: (n: number) => `항목 ${n}개를 가져왔습니다`,
      failed: (n: number, whole: boolean) =>
        `첨부 ${n}개는 열 수 없어 ${whole ? '복원하지' : '가져오지'} 못했습니다.`,
    },
    // 열거나 가져오지 못했을 때의 Notice. 아무것도 쓰지 않은 채 끝난 오류입니다.
    notice: {
      invalid: '이 파일은 PassVault 백업이 아니거나 손상되었습니다.\n다른 파일을 고르십시오.',
      appTooOld: '이 백업을 열려면 앱 업데이트가 필요합니다.\n업데이트한 뒤 다시 시도하십시오.',
      kdfOutOfRange:
        '이 백업의 암호화 설정이 허용 범위를 넘어 열지 않았습니다.\n다른 사람에게 받은 파일이면 사용하지 마십시오.',
      changed:
        '백업 파일이 읽는 도중 바뀌었습니다.\n아무것도 가져오지 않았습니다. 다시 시도하십시오.',
      // 기기 동기화가 없는 동안의 문장입니다.
      keyUnknown:
        '이 볼트의 키가 다른 기기에서 바뀌었을 수 있습니다.\n이 백업은 그 백업을 만든 기기에서 가져오십시오.',
      nothingNew:
        '백업에서 새로 더할 내용이 없습니다.\n지운 항목이나 바꾸기 전 값은 골라서 가져오기로 되찾을 수 있습니다.',
      cannotMerge: '이 백업은 합칠 수 없습니다.\n골라서 가져오기를 이용하십시오.',
      // Notice의 버튼.
      pick: '골라서 가져오기',
      inVaultFolder: '볼트 폴더 안에는 저장할 수 없습니다.\n다른 폴더를 고르십시오.',
      tooLarge: '백업이 너무 큽니다.\n첨부를 줄인 뒤 다시 시도하십시오.',
      saveFailed: '백업을 저장하지 못했습니다.\n다른 위치를 고르거나 저장 공간을 확인하십시오.',
      exportChanged: '백업하는 동안 볼트 파일이 바뀌었습니다.\n다시 시도하십시오.',
    },
  },
  conflict: {
    badge: '충돌',
    resolve: '충돌 해결',
    resolveToCopy: '충돌을 해결하면 복사할 수 있습니다',
    needsChoice: (n: number) => `값 ${n}개 · 선택 필요`,
    useValue: '이 값 사용',
  },
  // 크롬 확장 팝업의 화면과 상태 줄입니다.
  ext: {
    searchLabel: '볼트 검색',
    searchPlaceholder: '제목, 아이디, URL 검색',
    siteItems: '이 사이트의 항목',
    results: '검색 결과',
    siteEmpty: '이 주소로 저장한 항목이 없습니다.\n다른 주소로 저장한 항목은 검색하면 나옵니다.',
    noResults: '찾는 항목이 없습니다.',
    unsupported: '이 페이지에서는 사이트 항목을 찾지 않습니다.\n검색해서 찾으십시오.',
    openApp: '앱 열기',
    copyUsername: '아이디 복사',
    copyPassword: '비밀번호 복사',
    confirmCopy: '앱에서 확인 후 복사',
    copyUsernameLabel: (title: string) => `${title} 아이디 복사`,
    copyPasswordLabel: (title: string) => `${title} 비밀번호 복사`,
    confirmCopyLabel: (title: string) => `PassVault 앱에서 확인한 뒤 ${title} 비밀번호 복사`,
    // 맞지 않는 항목의 경고(줄마다 Rich 하나)입니다.
    warn: {
      site: (saved: string, site: string): Rich[] => [
        ['이 항목은 ', { strong: saved }, '용입니다.'],
        ['지금 사이트는 ', { strong: site }, '입니다.'],
      ],
      noAddress: (): Rich[] => [['이 항목에는 저장된 주소가 없습니다.']],
      unreadable: (saved: string): Rich[] => [
        ['이 항목은 ', { strong: saved }, '용입니다.'],
        ['지금 페이지의 주소를 읽을 수 없습니다.'],
      ],
    },
    // 볼트를 읽을 수 없는 상태의 오브 화면입니다.
    orb: {
      locked: {
        title: '볼트가 잠겨 있습니다',
        text: 'PassVault 앱에서 볼트를 열면 여기서 복사할 수 있습니다.',
      },
      offline: {
        title: 'PassVault 앱이 꺼져 있습니다',
        text: '확장은 앱을 거쳐서만 볼트를 읽습니다.\n앱을 켜고 볼트를 여십시오.',
      },
      disabled: {
        title: '브라우저 확장 연결이 꺼져 있습니다',
        text: 'PassVault 설정에서 브라우저 확장 연결을 켜십시오.',
      },
      noHost: {
        title: 'PassVault 앱을 찾을 수 없습니다',
        text: '앱을 설치하고 한 번 실행하십시오.',
      },
      version: {
        title: '앱과 확장의 버전이 맞지 않습니다',
        text: 'PassVault 앱과 확장을 모두 최신 버전으로 바꾸십시오.',
      },
    },
    // 맨 아래 상태 줄(오브 화면에서는 "앱 열기" 아래 한 줄)입니다.
    status: {
      copiedUsername: (seconds: number) => `아이디를 복사했습니다. ${seconds}초 뒤 지웁니다.`,
      copiedPassword: (seconds: number) => `비밀번호를 복사했습니다. ${seconds}초 뒤 지웁니다.`,
      confirmInApp: 'PassVault 앱에서 확인하십시오.',
      rateLimited: (seconds: number) => `요청이 너무 많습니다. ${seconds}초 뒤 다시 시도하십시오.`,
      clipboardFailed: '복사하지 못했습니다. 다시 시도하십시오.',
      conflict: '앱에서 충돌을 해결한 뒤 복사하십시오.',
      fieldEmpty: '복사할 값이 없습니다.',
      notFound: '항목을 찾을 수 없습니다. 목록을 새로 고쳤습니다.',
      confirmPending: 'PassVault 앱에서 열려 있는 확인을 먼저 끝내십시오.',
      siteChanged: '사이트가 바뀌어 목록을 새로 고쳤습니다.',
      launchFailed: '앱을 열지 못했습니다. 직접 여십시오.',
      failed: '처리하지 못했습니다. 다시 시도하십시오.',
    },
  },
  // 앱 쪽 브라우저 확장: 설정 "브라우저 확장" 묶음과 확인 대화상자. 확장 팝업의 문구는 ext.*입니다.
  extension: {
    title: '브라우저 확장',
    connection: '브라우저 확장 연결',
    copyConfirm: '확장에서 복사할 때 앱에서 확인',
    copyConfirmNote: '꺼도 주소가 맞지 않는 항목은 항상 확인합니다.',
    changed: '다른 프로그램이 브라우저 연결 설정을 바꿨습니다.',
    reregister: '다시 등록',
    notificationsOff: '알림이 꺼져 있습니다.\n앱 창이 뒤에 있으면 확장 복사를 앱에서 확인합니다.',
    openSystemSettings: '시스템 설정 열기',
    remains:
      '다시 등록했지만 시스템 폴더에 다른 브라우저 연결 설정이 남아 있습니다.\n앱이 지울 수 없으므로 직접 지우십시오.',
    openFolder: '폴더 열기',
    reregisterFailed: '다시 등록하지 못했습니다. 다시 시도하십시오.',
    // 본인 확인 Dialog 제목.
    turnOnConnection: '브라우저 확장 연결을 켜시겠습니까?',
    turnOffCopyConfirm: '확장에서 복사할 때 앱에서 확인을 끄시겠습니까?',
    // 아이디 문구: 알릴 수 없어 앱 확인으로 돌린 아이디 복사.
    confirm: {
      titleMismatch: {
        password: '다른 사이트에 비밀번호를 복사하시겠습니까?',
        username: '다른 사이트에 아이디를 복사하시겠습니까?',
      } as Record<'password' | 'username', string>,
      titleMatch: {
        password: '확장 요청으로 비밀번호를 복사하시겠습니까?',
        username: '확장 요청으로 아이디를 복사하시겠습니까?',
      } as Record<'password' | 'username', string>,
      requested: (title: string, field: 'password' | 'username') =>
        `브라우저 확장이 ${title} ${field === 'password' ? '비밀번호' : '아이디'}를 요청했습니다.`,
      differs: '지금 브라우저의 주소가 이 항목에 저장된 주소와 다릅니다.',
      item: '항목',
      saved: '저장된 주소',
      browser: '브라우저 주소',
      copy: '복사',
    },
  },
  toast: {
    copied: (name: string) => `${withObjectParticle(name)} 복사했습니다`,
    copiedByExtension: (name: string) => `확장 요청으로 ${withObjectParticle(name)} 복사했습니다`,
    clearsIn: (seconds: number) => `${seconds}초 뒤 삭제`,
  },
  field: {
    // 비밀번호 강도 1~4단계의 이름입니다. 막대 채운 칸 수와 함께 보여 줍니다.
    strength: { 1: '약함', 2: '보통', 3: '강함', 4: '매우 강함' } as Record<1 | 2 | 3 | 4, string>,
    strengthLabel: (level: number, name: string) => `비밀번호 강도 4단계 중 ${level}단계, ${name}`,
    confirmed: '맞습니다',
    suggestions: (typed: string) => `"${typed}"로 시작하는 단어`,
  },
};

export type Messages = typeof ko;
