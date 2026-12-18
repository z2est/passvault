import type { Messages } from './ko';

// English copy. `Messages` comes from ko.ts, so a missing or extra key fails `pnpm check`.
// Sentence case.

const COUNT_WORDS: Record<number, string> = { 1: 'one', 2: 'two', 3: 'three', 4: 'four' };

const bothOrAll = (values: number) =>
  values === 2 ? 'Both values are' : `All ${values} values are`;

// Built once: the list calls `date` for every row, and creating an Intl.DateTimeFormat costs far more than format.
const DATE = {
  sameYear: new Intl.DateTimeFormat('en-US', { month: 'short', day: 'numeric' }),
  otherYear: new Intl.DateTimeFormat('en-US', { year: 'numeric', month: 'short', day: 'numeric' }),
};

export const en: Messages = {
  action: {
    copy: 'Copy',
    edit: 'Edit',
    show: 'Show',
    hide: 'Hide',
    save: 'Save',
    cancel: 'Cancel',
    unlock: 'Unlock',
    lockNow: 'Lock now',
    newItem: 'New item',
    settings: 'Settings',
  },
  label: {
    back: 'Back',
    close: 'Close',
    showPassword: 'Show password',
    showValue: (name: string) => `Show ${name} value`,
    copyValue: (name: string) => `Copy ${name} value`,
    importItem: (title: string) => `Import ${title}`,
    hideValue: (name: string) => `Hide ${name} value`,
    hideField: (name: string) => `Hide ${name}`,
    resolveConflict: (title: string) => `Resolve conflict in ${title}`,
    useDeviceValue: (device: string) => `Use the value from ${device}`,
    recoveryWords: 'Recovery key, 24 words',
  },
  count: {
    variables: (n: number) => (n === 1 ? '1 variable' : `${n} variables`),
  },
  brand: {
    name: 'PassVault',
    orbAlt: 'PassVault orb',
    appIconAlt: { dark: 'PassVault app icon, dark', light: 'PassVault app icon, light' },
  },
  // App launch: titles of the start and lock screens after the splash.
  launch: {
    startTitle: 'No vault on this device',
    lockTitle: 'Vault is locked',
    createVault: 'Create a new vault',
    restoreBackup: 'Restore from a backup file',
    remnants:
      'The vault folder still has snapshots or attachments from an earlier vault.\nA new vault is not created so that they are not deleted.',
  },
  // First-run setup.
  setup: {
    step: (n: number, total: number) => `${n} / ${total}`,
    next: 'Next',
    passwordTitle: 'Create your master password',
    passwordBody:
      'This password opens your vault.\nIt is stored nowhere, so if you forget it you will need your recovery key.',
    passwordLabel: 'Master password',
    passwordHint: 'At least 10 characters and hard to guess.',
    confirmLabel: 'Enter it again',
    confirmMatch: 'Both passwords match',
    confirmMismatch: 'The passwords do not match. Enter them again.',
    passwordUnassigned: 'This password contains characters that cannot be used. Replace them.',
    passwordTooLong: 'This password is too long. Choose a shorter one.',
    recoveryTitle: 'Write down your recovery key',
    recoveryBody:
      'It is the only way into your vault if you forget your password.\nYou cannot see it again after you leave this screen.',
    recoveryNotice: 'Write it on paper; do not keep it as a photo or a file.',
    recoveryDone: 'I wrote it down',
    verifyTitle: 'Confirm three words',
    verifyBody: 'Enter the words at these positions from the key you wrote down.',
    wordLabel: (n: number) => `Word ${n}`,
    wordNotInList: 'This word is not in the list. Check the spelling.',
    wordWrong: 'This is not the word you wrote down. Check the position.',
    createVault: 'Create vault',
    saveFailed: 'Could not save the vault. Try again.',
    createFailed: 'Could not create the vault. Try again.',
    checkFailed: 'Could not check the word. Try again.',
  },
  // Unlock.
  unlock: {
    passwordLabel: 'Master password',
    forgot: 'Forgot password? Use recovery key',
    wrongPassword: 'The password is not correct. Enter it again.',
    wrongRepeat:
      'If you changed the password on another device with a newer version, update this app.',
    unreadable: 'Could not read the vault file. It may be damaged.',
    missing: 'Could not find the vault file.',
    failed: 'Could not open the vault. Try again.',
    outdatedTitle: 'This app needs an update',
    outdatedBody: (required: string, current: string) =>
      `This vault opens in PassVault ${required} or later.\nThis app is ${current}.`,
    howToUpdate: 'How to update',
    heavyTitle: 'Open this vault?',
    heavyBody:
      'This vault asks for more than the last one opened on this device.\nDo not open it if someone else may have changed the file.',
    heavyBodyDefault:
      'This vault asks for more than the default settings.\nDo not open it if someone else may have changed the file.',
    heavyMemory: 'Memory',
    heavyPasses: 'Passes',
    heavyThreads: 'Threads',
    heavyTime: 'Estimated time',
    passes: (n: number) => `${n}`,
    threads: (n: number) => `${n}`,
    about: (seconds: number) => (seconds === 1 ? 'About 1 second' : `About ${seconds} seconds`),
    heavyBaseline: (memory: string, passes: number, threads: number) =>
      `The last vault opened here used ${memory} of memory, ${passes} ${passes === 1 ? 'pass' : 'passes'}, and ${threads} ${threads === 1 ? 'thread' : 'threads'}.`,
    heavyBaselineDefault: (memory: string, passes: number, threads: number) =>
      `The default settings are ${memory} of memory, ${passes} ${passes === 1 ? 'pass' : 'passes'}, and ${threads} ${threads === 1 ? 'thread' : 'threads'}.`,
    continue: 'Continue',
    settingsReset:
      'The security settings could not be verified and were reset to the defaults.\nCheck auto-lock and clipboard clearing.',
    openSettings: 'Open settings',
    fromBackup: 'The vault file was missing, so the previous version was opened.',
    // The vault file was damaged, set aside, and vault.bak was opened.
    setAside: 'The vault file was damaged, so the previous version was opened.',
  },
  // Open with the recovery key. The new password step reuses setup step 1.
  recover: {
    title: 'Open your vault with the recovery key',
    body: 'Enter the 24 words you wrote down when you created the vault, in order.',
    label: 'Recovery key',
    hint: 'Separate words with spaces.',
    count: (n: number) => `${n} of 24 words`,
    notice: 'After opening with the recovery key you will create a new master password.',
    invalid: 'This is not a recovery key. Check the words and their order.',
    wrong: 'This is not the recovery key for this vault. Check the words you wrote down.',
    changed: 'The vault file changed, so nothing was saved. Try again.',
  },
  main: {
    navLabel: 'Vault navigation',
    listLabel: 'Items',
    searchLabel: 'Search vault',
    searchPlaceholder: 'Search title, username, URL, tag',
    all: 'All items',
    kinds: { login: 'Logins', env: 'Env variables', file: 'Files', note: 'Notes' },
    needsResolving: 'Needs resolving',
    tags: 'Tags',
    tag: (name: string) => `#${name}`,
    sync: 'Sync devices',
    sortRecent: 'Recently edited',
    remaining: (minutes: number, seconds: number) =>
      `${minutes}:${String(seconds).padStart(2, '0')}`,
    lockLabel: (minutes: number, seconds: number) =>
      `Lock now, auto-locks in ${minutes} min ${seconds} sec`,
    openSidebar: (current: string) => `Open sidebar, showing ${current}`,
    closeSidebar: 'Close sidebar',
    untitled: 'Untitled',
    // Device names come with the device list (phase 4).
    device: (n: number) => `Device ${n}`,
    envCount: (n: number) => (n === 1 ? '1 env variable' : `${n} env variables`),
    copyEnv: 'Copy as .env',
    addVariable: 'Add variable or paste .env',
    when: {
      today: 'Today',
      yesterday: 'Yesterday',
      daysAgo: (n: number) => `${n} days ago`,
      lastWeek: 'Last week',
    },
    date: (date: Date, sameYear: boolean) => DATE[sameYear ? 'sameYear' : 'otherYear'].format(date),
    // The device name waits for phase 4.
    // Inside a sentence ("Edited yesterday"); dates stay as they are.
    whenInline: {
      today: 'today',
      yesterday: 'yesterday',
      daysAgo: (n: number) => `${n} days ago`,
      lastWeek: 'last week',
    },
    edited: (when: string) => `Edited ${when}`,
    banner: {
      what: (name: string, devices: number) =>
        `${name} was edited on ${COUNT_WORDS[devices] ?? devices} devices.`,
      fields: (n: number) => `${n} fields`,
      safeEnv: (values: number) => `${bothOrAll(values)} kept; choose one to copy the whole .env.`,
      safe: (values: number) => `${bothOrAll(values)} kept.`,
    },
    field: {
      username: 'Username',
      password: 'Password',
      url: 'URL',
      notes: 'Note',
      tags: 'Tags',
      title: 'Title',
      fileName: 'File name',
      fileSize: 'Size',
      file: 'File',
      extraName: (n: number) => `Extra field ${n} name`,
      extraValue: (n: number) => `Extra field ${n} value`,
    },
    // Field names inside a sentence ("Show password", "Copy URL").
    fieldInline: {
      username: 'username',
      password: 'password',
      url: 'URL',
      notes: 'note',
      tags: 'tags',
      title: 'title',
      fileName: 'file name',
      fileSize: 'size',
      file: 'file',
      extraName: (n: number) => `extra field ${n} name`,
      extraValue: (n: number) => `extra field ${n} value`,
    },
    showField: (label: string) => `Show ${label}`,
    copyField: (label: string) => `Copy ${label}`,
    empty: {
      title: 'Your vault is empty',
      body: 'Create an item, or move what you keep in a notes file in one go.',
      import: 'Import from notes',
      noMatch: (query: string) => `No items match ‘${query}’`,
    },
    quick: {
      results: (n: number) => (n === 1 ? '1 result' : `${n} results`),
      resultsLabel: 'Search results',
      enter: 'Enter',
      esc: 'Esc',
      copyName: (title: string, field: string) => `${title} ${field}`,
      copyEnvName: (title: string, n: number) =>
        n === 1 ? `1 ${title} env variable` : `${n} ${title} env variables`,
    },
    loadFailed: 'Could not load the items. Try again.',
    copyFailed: 'Could not copy. Try again.',
    fileUnreadable:
      'This attachment cannot be opened. The file is damaged, so it was not moved to the new key.',
    retry: 'Try again',
  },
  edit: {
    headingEdit: 'Edit item',
    headingNew: 'New item',
    kind: 'Type',
    kinds: { login: 'Login', env: 'Env', file: 'File', note: 'Note' },
    tagsHint: 'Separate with commas.',
    body: 'Body',
    variables: 'Variables',
    variableName: (n: number) => `Variable ${n} name`,
    variableValue: (name: string) => `${name} value`,
    deleteVariable: (name: string) => `Delete ${name}`,
    addVariable: 'Add variable',
    pasteEnv: 'Paste .env',
    pastePlaceholder: 'KEY=value',
    pasteHint: 'Pasted lines become variables.\nA variable with the same name takes the new value.',
    file: 'File',
    replaceFile: 'Replace file',
    chooseFile: 'Choose file',
    exportFile: 'Save to disk',
    fileLimit: 'Up to 20 MB.',
    exportNotice:
      'Saving to disk leaves a plain copy outside the vault.\nIf you pick a folder that syncs to the cloud, or Downloads, PassVault asks once more before saving.',
    deleteItem: 'Delete item',
    deleteTitle: (title: string) => `Delete ${title}?`,
    deleteBody: 'It is also deleted on other devices at the next sync.',
    delete: 'Delete',
    nameInvalid: 'Use letters, digits, and _ for variable names, and do not start with a digit.',
    nameDuplicate: 'Another variable has this name.',
    tooLong: 'The input is too long.',
    failed: {
      vault_changed:
        'The vault file changed outside the app, so nothing was saved. Your edits are still here.',
      limit_exceeded: 'This goes over the vault size limit, so nothing was saved.',
      env_paste_invalid: 'Some pasted lines are not variables. Paste only KEY=value lines.',
      file_too_large: 'Files over 20 MB cannot be added.',
      file_failed: 'The file could not be read or written. Try again.',
      other: 'Could not save. Try again.',
    },
  },
  saveWarning: {
    title: {
      icloud: 'Save to a folder that syncs to iCloud?',
      onedrive: 'Save to a folder that syncs to OneDrive?',
      dropbox: 'Save to a folder that syncs to Dropbox?',
      google_drive: 'Save to a folder that syncs to Google Drive?',
      cloud: 'Save to a folder that syncs to the cloud?',
      downloads: 'Save to the Downloads folder?',
    },
    body: {
      icloud: 'Saving here uploads a plain copy to iCloud.',
      onedrive: 'Saving here uploads a plain copy to OneDrive.',
      dropbox: 'Saving here uploads a plain copy to Dropbox.',
      google_drive: 'Saving here uploads a plain copy to Google Drive.',
      cloud: 'Saving here uploads a plain copy to the cloud.',
      downloads: 'Saving here leaves a plain copy in Downloads.',
    },
    outside: 'PassVault cannot delete or lock a copy saved outside the vault.',
    root: {
      icloud: 'iCloud Drive',
      onedrive: 'OneDrive',
      dropbox: 'Dropbox',
      google_drive: 'Google Drive',
      cloud: 'Cloud storage',
      downloads: 'Downloads',
    },
    saveHere: 'Save here',
    chooseOther: 'Choose another folder',
  },
  settings: {
    title: 'Settings',
    backToVault: 'Back to vault',
    backToSettings: 'Back to settings',
    security: 'Security',
    autoLock: 'Auto-lock',
    clipboard: 'Clear clipboard',
    changePassword: 'Change master password',
    reissue: 'Reissue recovery key',
    data: 'Data',
    backupExport: 'Export backup',
    backupImport: 'Import from backup',
    importNotes: 'Import from notes',
    seconds: (n: number) => `${n} sec`,
    minutes: (n: number) => `${n} min`,
    hours: (n: number) => (n === 1 ? '1 hour' : `${n} hours`),
    minutesLong: (n: number) => (n === 1 ? '1 minute' : `${n} minutes`),
    secondsLong: (n: number) => (n === 1 ? '1 second' : `${n} seconds`),
    default: 'Default',
    autoLockBody: 'The vault locks after this much time without use.',
    clipboardBody: 'Copied values are cleared from the clipboard after this much time.',
    longerNotice: 'Choosing a longer time asks for your master password again.',
    extendAutoLock: (time: string) => `Extend auto-lock to ${time}?`,
    extendClipboard: (time: string) => `Extend clipboard clearing to ${time}?`,
    confirmBody: 'Weakening a security setting needs your master password again.',
    passwordLabel: 'Master password',
    apply: 'Change',
    wrongPassword: 'The password is not correct. Enter it again.',
    saveFailed: 'Could not save the setting. Try again.',
    changeTitle: 'Change your master password',
    changeBody: 'Your vault stays the same.\nOnly the password that opens it changes.',
    currentLabel: 'Current password',
    newLabel: 'New password',
    leaked: 'My password may have leaked',
    changeNotice:
      'Backups already exported still open with the old password.\nExport a new backup.',
    leakedNotice:
      'A new vault key and recovery key are made, and you write down 24 new words.\nBackups already exported and copies on unsynced devices still open with the old password.',
    changeAction: 'Change password',
    leakedAction: 'Change and replace key',
    vaultSaveFailed: 'Could not save the vault. Try again.',
    vaultChanged: 'The vault file changed, so nothing was saved. Try again.',
    rotateFailed: 'Could not replace the key. Try again.',
    // Saving the replacement failed after the three-word check.
    rotateSaveFailed:
      'The key replacement could not be saved.\nKeep the new recovery key and try again.',
    blocked: {
      sync: 'Four old keys are still kept, so a new key cannot be made.\nOld keys are cleared once every device has synced. Try again after that.',
      attachments:
        'Four old keys are still kept, so a new key cannot be made.\nSome attachments cannot be opened, so the old keys were not cleared. Delete those items and try again.',
    },
    reissueTitle: 'Make a new recovery key',
    reissueBody:
      'Make a new one if someone else may have seen your current key.\nBe ready to write 24 new words on paper.',
    reissueNotice:
      'The old recovery key stops working once you confirm three words of the new one.\nDestroy the paper it was written on.',
    reissueAction: 'Make new recovery key',
    wordsTitle: 'Write down your new recovery key',
    wordsBody:
      'The old recovery key stops working once you confirm three words.\nYou cannot see this one again after you leave this screen.',
    finishReissue: 'Finish replacing key',
    donePassword:
      'The master password was changed.\nBackups already exported still open with the old password.',
    doneLeaked:
      'The master password and recovery key were changed.\nDestroy the paper with the old recovery key.',
    doneReissue: 'The recovery key was replaced.\nDestroy the paper with the old key.',
    doneBlobsLeft: 'Some attachments move to the new key the next time you open the vault.',
    doneBlobsUnreadable: (n: number) =>
      n === 1
        ? '1 attachment could not be opened, so it was not moved to the new key.'
        : `${n} attachments could not be opened, so they were not moved to the new key.`,
  },
  import: {
    title: 'Import from notes',
    action: (n: number) => (n === 1 ? 'Import 1 item' : `Import ${n} items`),
    openFile: 'Open file',
    source: 'Pasted text',
    placeholder: 'Paste the contents of your notes here.',
    hint: 'Recognises KEY=value lines and "username / password" lines.',
    recognised: (n: number) => (n === 1 ? '1 recognised item' : `${n} recognised items`),
    emptyList: 'Items recognised in the pasted text appear here.',
    notice:
      'The original note still holds plain text after importing.\nThe next step shows how to clean it up.',
    unrecognised: 'Unrecognised line',
    envSet: (n: number) => `Env set ${n}`,
    noteLabel: (title: string) => `Import the line "${title}" as a note`,
    noteNumber: (n: number) => `Note ${n}`,
    commentsSkipped: (variables: string, n: number) =>
      n === 1
        ? `${variables}, 1 comment line is not imported`
        : `${variables}, ${n} comment lines are not imported`,
    fileOpened: (name: string) =>
      `Opened ${name}. Its contents are not shown in this box. If you paste here, the pasted text is imported instead.`,
    failed: {
      import_too_large: 'The pasted text is too large. Paste it in parts of 512 KB or less.',
      import_line_too_long: 'A line is too long. Split it into parts of 64 KB or less.',
      import_too_many: 'More than 20,000 items were recognised. Import them in parts.',
      import_control:
        'The pasted text contains control characters that cannot be used. Remove them and paste again.',
      import_not_utf8: 'The pasted text cannot be read. Paste it as UTF-8 text.',
    },
    saveFailed: 'Could not save the vault. Try again.',
  },
  cleanup: {
    title: 'Clean up the plain text left in the original',
    body: (n: number) =>
      `${n === 1 ? '1 item is' : `${n} items are`} now in your vault.\nThe original note still holds the same content as plain text.`,
    file: 'Delete the original note file and empty the trash',
    tabs: 'Close the tabs still open in Notepad',
    tabsSub: 'Windows Notepad keeps unsaved tabs on disk.',
    keys: (n: number) =>
      n === 1
        ? 'Reissue the 1 key that was kept as plain text'
        : `Reissue the ${n} keys that were kept as plain text`,
    passwords: (n: number) =>
      n === 1
        ? 'Change the 1 password that was kept as plain text'
        : `Change the ${n} passwords that were kept as plain text`,
    later: 'Later',
    done: 'Done',
  },
  // The vault file changed outside the app.
  fileChanged: {
    merged: 'The vault file was changed outside the app and has been merged.',
    changed: 'The vault file was changed outside the app.',
    kept: 'The changed file was kept in the vault folder under another name.',
    reason: {
      other_vault: 'Its contents do not belong to this vault, so nothing was merged.',
      stale:
        'It is an old copy from before the last clean-up of deleted items, so nothing was merged.',
      old_key: 'It was made with a key that has since been replaced, so nothing was merged.',
      unreadable: 'It could not be verified as a file of this vault, so nothing was merged.',
      // A key generation this device does not know.
      newer_key: 'Its keys have been replaced, so nothing was merged.',
      app_too_old: 'It needs a newer version of this app, so nothing was merged.',
    },
    // The file is left as it is and saving stops (instead of kept).
    heldLock: 'The file was left as it is. Nothing is saved until you lock and unlock again.',
    heldUpdate: 'The file was left as it is. Nothing is saved until you update the app.',
    pick: 'Pick items to import',
    // The merged file's password won.
    mergedPassword: 'It had a different password. Enter that password the next time you unlock.',
    // The vault file was deleted and rewritten from the open vault.
    recreated:
      'The vault file was deleted outside the app, so it was recreated from the open vault.',
  },
  updateHelp: {
    title: 'How to update the app',
    body: 'Download the new version from the release page and install it.\nYour vault and settings stay as they are.\nInstall only files downloaded from the release page.',
    appVersion: 'This app version',
    vaultVersion: 'Version the vault needs',
  },
  // Backup export, restore and import.
  backup: {
    done: 'Done',
    retry: 'Try again',
    madeOn: (date: Date) =>
      `Backup made on ${new Intl.DateTimeFormat('en-GB', { year: 'numeric', month: 'long', day: 'numeric' }).format(date)}`,
    count: (n: number) => `${n}`,
    export: {
      title: 'Backup saved',
      summary: (entries: number, size: string, location: string) =>
        `${entries} ${entries === 1 ? 'item' : 'items'}, ${size}, ${location}`,
      notice:
        'The backup file is encrypted the same way as your vault.\nIf you change your master password or recovery key later, this file still opens only with the ones you have now.',
      showInFolder: 'Show in folder',
      partialTitle: (n: number) => `${n} ${n === 1 ? 'attachment' : 'attachments'} not included`,
      partialNote: 'Attachments that could not be opened cannot be restored from this backup.',
      warnTitle: {
        icloud: 'Back up to a folder that syncs to iCloud?',
        onedrive: 'Back up to a folder that syncs to OneDrive?',
        dropbox: 'Back up to a folder that syncs to Dropbox?',
        google_drive: 'Back up to a folder that syncs to Google Drive?',
        cloud: 'Back up to a folder that syncs to the cloud?',
        downloads: 'Back up to the Downloads folder?',
      },
      warnBody: {
        icloud: 'The backup is encrypted, but a copy stays on iCloud.',
        onedrive: 'The backup is encrypted, but a copy stays on OneDrive.',
        dropbox: 'The backup is encrypted, but a copy stays on Dropbox.',
        google_drive: 'The backup is encrypted, but a copy stays on Google Drive.',
        cloud: 'The backup is encrypted, but a copy stays in the cloud.',
        downloads: 'The backup is encrypted, but a copy stays in Downloads.',
      },
    },
    working: {
      export: 'Making the backup',
      verify: 'Checking the backup',
      restore: 'Restoring the backup',
      import: 'Importing from the backup',
      body: 'This can take a while with many attachments.',
      progress: (done: number, total: number) => `${done} of ${total} attachments checked`,
    },
    heavy: {
      title: 'Open this backup?',
      body: (memory: string) =>
        `Opening this backup uses ${memory} of memory.\nDo not open it if someone else gave you this file.`,
      usual: (memory: string) => `A usual backup uses ${memory}`,
      open: 'Open',
      decline: 'Do not open',
    },
    password: {
      title: 'Enter the master password of this backup',
      body: 'The password you used when the backup was made is needed.',
      recoveryLink: 'Open with recovery key',
      open: 'Open',
      // The recovery key is not the one of this backup.
      wrongRecovery:
        'This is not the recovery key for this backup. Check the words you wrote down.',
    },
    // The recovery screen says "backup" instead of "vault".
    recover: {
      title: 'Open the backup with the recovery key',
      body: 'Enter the 24 words of the recovery key from when this backup was made, in order.',
    },
    remnants: {
      title: 'Restore and erase the snapshots of the previous vault?',
      body: 'The vault folder still holds snapshots of a previous vault.\nRestoring erases them and this cannot be undone.',
      restore: 'Restore',
    },
    blobs: {
      title: (n: number) => `${n} ${n === 1 ? 'attachment' : 'attachments'} cannot be opened`,
      body: (whole: boolean) =>
        `These attachments in the backup are damaged or missing.\nIf you continue, they are not ${whole ? 'restored' : 'imported'}.`,
      unreferenced: (n: number, whole: boolean) =>
        `${n === 1 ? 'One attachment that no item uses is' : `${n} attachments that no item uses are`} not ${whole ? 'restored' : 'imported'} either.`,
    },
    whole: {
      title: 'Restore the vault from this backup?',
      items: 'Items',
      attachments: 'Attachments',
      notice: 'This device starts as a new device.\nConnect your other devices again.',
      restore: 'Restore',
    },
    merge: {
      title: (n: number) => `${n} ${n === 1 ? 'item' : 'items'} will change.\nMerge anyway?`,
      body: 'These changes come from the backup.\nCheck them first.',
      deleted: 'Deleted',
      modified: 'Modified',
      added: 'Added',
      titles: 'Items that change',
      untitled: 'Untitled',
      notice: 'The state before merging is saved on this device.',
      merge: 'Merge',
    },
    mode: {
      title: 'How do you want to import this backup?',
      body: 'This backup was made from the same vault as the one that is open.',
      merge: 'Merge',
      mergeBody:
        'Merges the backup into your vault.\nChanges your vault already knows about are not undone.',
      pick: 'Pick items to import',
      pickBody:
        'You choose which items to import.\nYou can also bring back deleted items or earlier values.',
      next: 'Continue',
    },
    pick: {
      copyTitle: 'Pick items to import',
      entries: (n: number) => (n === 1 ? '1 item' : `${n} items`),
      list: 'Items to import',
      reason: {
        before_baseline:
          'This backup is older than the last clean-up of deleted items.\nMerging it as is could bring deleted items back, so you choose what to import.',
        other_vault:
          'This backup was made from another vault.\nIt cannot be merged, so you choose what to import.',
        old_key:
          'This backup was made with a key that has since been replaced.\nIt cannot be merged, so you choose what to import.',
      },
      status: {
        new: 'Not in your vault',
        vault_newer: 'Your vault has a newer value',
        deleted: 'Deleted from your vault',
        differs: 'Differs from your vault',
        same: 'Same as in your vault',
      },
    },
    result: {
      restored: 'Vault restored',
      merged: (n: number) => `${n} ${n === 1 ? 'item' : 'items'} merged`,
      imported: (n: number) => `${n} ${n === 1 ? 'item' : 'items'} imported`,
      failed: (n: number, whole: boolean) =>
        `${n} ${n === 1 ? 'attachment' : 'attachments'} could not be opened and ${n === 1 ? 'was' : 'were'} not ${whole ? 'restored' : 'imported'}.`,
    },
    notice: {
      invalid: 'This is not a PassVault backup, or it is damaged.\nChoose another file.',
      appTooOld: 'Updating the app is needed to open this backup.\nUpdate it and try again.',
      kdfOutOfRange:
        'This backup asks for more than the allowed encryption settings, so it was not opened.\nDo not use it if someone else gave you this file.',
      changed: 'The backup file changed while it was being read.\nNothing was imported. Try again.',
      keyUnknown:
        'The key of this vault may have been changed on another device.\nImport this backup on the device that made it.',
      nothingNew:
        'The backup has nothing new to add.\nUse Pick items to import to bring back deleted items or earlier values.',
      cannotMerge: 'This backup cannot be merged.\nUse Pick items to import instead.',
      pick: 'Pick items to import',
      inVaultFolder: 'The backup cannot be saved inside the vault folder.\nChoose another folder.',
      tooLarge: 'The backup is too large.\nRemove some attachments and try again.',
      saveFailed: 'Could not save the backup.\nChoose another location or check the free space.',
      exportChanged: 'The vault file changed while the backup was being made.\nTry again.',
    },
  },
  conflict: {
    badge: 'Conflict',
    resolve: 'Resolve',
    resolveToCopy: 'Resolve the conflict to copy',
    needsChoice: (n: number) => `${n} values · choose one`,
    useValue: 'Use this',
  },
  ext: {
    searchLabel: 'Search vault',
    searchPlaceholder: 'Search title, username, URL',
    siteItems: 'For this site',
    results: 'Results',
    siteEmpty:
      'No items are saved for this address.\nSearch to find items saved for other addresses.',
    noResults: 'No items found.',
    unsupported: 'Site items are not looked up on this page.\nSearch to find items.',
    openApp: 'Open app',
    copyUsername: 'Copy username',
    copyPassword: 'Copy password',
    confirmCopy: 'Confirm in app',
    copyUsernameLabel: (title: string) => `Copy ${title} username`,
    copyPasswordLabel: (title: string) => `Copy ${title} password`,
    confirmCopyLabel: (title: string) =>
      `Confirm in the PassVault app, then copy ${title} password`,
    warn: {
      site: (saved: string, site: string) => [
        ['This item is for ', { strong: saved }, '.'],
        ['This site is ', { strong: site }, '.'],
      ],
      noAddress: () => [['This item has no saved address.']],
      unreadable: (saved: string) => [
        ['This item is for ', { strong: saved }, '.'],
        ['The address of this page cannot be read.'],
      ],
    },
    orb: {
      locked: {
        title: 'Vault is locked',
        text: 'Unlock the vault in the PassVault app to copy from here.',
      },
      offline: {
        title: 'The PassVault app is not running',
        text: 'The extension reads the vault only through the app.\nStart the app and unlock the vault.',
      },
      disabled: {
        title: 'Extension connection is off',
        text: 'Turn on the browser extension connection in PassVault settings.',
      },
      noHost: { title: 'PassVault app not found', text: 'Install the app and run it once.' },
      version: {
        title: 'Versions do not match',
        text: 'Update both the PassVault app and the extension to the latest version.',
      },
    },
    status: {
      copiedUsername: (seconds: number) => `Username copied. Clears in ${seconds}s.`,
      copiedPassword: (seconds: number) => `Password copied. Clears in ${seconds}s.`,
      confirmInApp: 'Confirm in the PassVault app.',
      rateLimited: (seconds: number) => `Too many requests. Try again in ${seconds}s.`,
      clipboardFailed: 'Could not copy. Try again.',
      conflict: 'Resolve the conflict in the app, then copy.',
      fieldEmpty: 'There is no value to copy.',
      notFound: 'Item not found. The list was refreshed.',
      confirmPending: 'Finish the confirmation open in the PassVault app first.',
      siteChanged: 'The site changed. The list was refreshed.',
      launchFailed: 'Could not open the app. Open it yourself.',
      failed: 'Could not complete the request. Try again.',
    },
  },
  extension: {
    title: 'Browser extension',
    connection: 'Connect browser extension',
    copyConfirm: 'Confirm in app when the extension copies',
    copyConfirmNote: 'Items whose address does not match are always confirmed.',
    changed: 'Another program changed the browser connection settings.',
    reregister: 'Register again',
    notificationsOff:
      'Notifications are off.\nWhile the app window is in the background, extension copies are confirmed in the app.',
    openSystemSettings: 'Open System Settings',
    remains:
      'Registration was redone, but another browser connection setting remains in a system folder.\nThe app cannot remove it, so delete it yourself.',
    openFolder: 'Open folder',
    reregisterFailed: 'Could not register again. Try again.',
    turnOnConnection: 'Turn on the browser extension connection?',
    turnOffCopyConfirm: 'Turn off in-app confirmation for extension copies?',
    confirm: {
      titleMismatch: {
        password: 'Copy this password for a different site?',
        username: 'Copy this username for a different site?',
      },
      titleMatch: {
        password: 'Copy the password at the extension’s request?',
        username: 'Copy the username at the extension’s request?',
      },
      requested: (title: string, field: 'password' | 'username') =>
        `The browser extension asked for the ${title} ${field}.`,
      differs: 'The address in your browser differs from the one saved with this item.',
      item: 'Item',
      saved: 'Saved address',
      browser: 'Browser address',
      copy: 'Copy',
    },
  },
  toast: {
    copied: (name: string) => `${name} copied`,
    copiedByExtension: (name: string) => `${name} copied at the extension’s request`,
    clearsIn: (seconds: number) => `Clears in ${seconds}s`,
  },
  field: {
    strength: { 1: 'Weak', 2: 'Fair', 3: 'Strong', 4: 'Very strong' },
    strengthLabel: (level: number, name: string) =>
      `Password strength ${level} of 4, ${name.toLowerCase()}`,
    confirmed: 'Correct',
    suggestions: (typed: string) => `Words starting with "${typed}"`,
  },
};
