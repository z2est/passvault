#!/usr/bin/env node
// macOS 서명 설정 검사. 하나라도 어긋나면 이유를 적고 1로 끝납니다.
//
// - node scripts/check-entitlements.mjs repo
//   저장소의 Tauri 설정과 entitlement 파일을 봅니다(scripts/check.sh). Tauri 설정 파일은
//   app/src-tauri/tauri.conf.json 하나이고(플랫폼별 설정 파일이 덮어쓰지 못하게), 그 bundle.macOS가 Hardened
//   Runtime을 켜고 app/src-tauri/entitlements.plist를 가리켜야 합니다. entitlement 파일도 그 하나뿐입니다.
//   cargo가 앱을 빌드할 때 읽는 저장소 안 cargo 설정 파일(.cargo/config.toml)이 없어야 합니다. 앱과 호스트가
//   서로를 확인하는 요구 조건의 값(crates/host/src/identity.rs의 TEAM_ID, APP_IDENTIFIER)이 README.md에
//   고정한 팀 ID와 Tauri 설정의 identifier와 같아야 합니다.
// - node scripts/check-entitlements.mjs identity <이름>
//   crates/host/src/identity.rs의 문자열 상수 하나(HOST_IDENTIFIER 등)를 출력합니다. 배포 스크립트가 서명 식별자를
//   이 값 하나에서 읽게 합니다.
// - node scripts/check-entitlements.mjs identity requirement <식별자 상수 이름>
//   배포판 서명 요구 조건을 출력합니다(identity.rs의 requirement(식별자, None)과 같은 글).
//   verify-macos-app.sh가 Developer ID로 서명한 실행 파일이 이 조건을 만족하는지 봅니다.
// - node scripts/check-entitlements.mjs plist <파일|->
//   plist 하나(-면 표준 입력)를 봅니다. scripts/verify-macos-app.sh가 빌드한 앱의 `codesign -d --entitlements`
//   출력을 넘깁니다.
//
// entitlement는 허용 목록으로 봅니다. 목록에 없는 키는 모두 실패이고, 금지 항목이면 그렇다고
// 적습니다. 허용 목록을 바꾸려면 리뷰를 받습니다.
import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { platform } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));

// 지금은 비어 있습니다. 이유는 app/src-tauri/entitlements.plist의 주석에 있습니다.
const ALLOWED = new Set([]);

// Hardened Runtime의 보호를 끄는 항목입니다.
const FORBIDDEN = new Set([
  'com.apple.security.cs.disable-library-validation',
  'com.apple.security.cs.allow-dyld-environment-variables',
  'com.apple.security.cs.allow-unsigned-executable-memory',
  'com.apple.security.get-task-allow',
]);

const TAURI_CONFIG = 'app/src-tauri/tauri.conf.json';
const ENTITLEMENTS = 'app/src-tauri/entitlements.plist';
const IDENTITY = 'crates/host/src/identity.rs';
const INSTALL_GUIDE = 'README.md';

const errors = [];

// 커밋하지 않은 새 파일도 봅니다. git 경로 패턴은 대소문자를 가리므로 icase로 봅니다(macOS 파일 시스템은
// 가리지 않아 Tauri.MacOS.Conf.json도 읽힐 수 있음).
function gitFiles(...patterns) {
  const out = execFileSync(
    'git',
    [
      'ls-files',
      '--cached',
      '--others',
      '--exclude-standard',
      '--',
      ...patterns.map((p) => `:(glob,icase)${p}`),
    ],
    { cwd: root, encoding: 'utf8' },
  );
  return out.split('\n').filter(Boolean);
}

// Tauri는 설정 폴더(app/src-tauri)의 플랫폼별 설정을 git 무시 여부와 관계없이 합칩니다. 그 폴더는 직접 읽어
// git이 무시하는 파일(예: tauri.macos.conf.json의 build.features로 test-params 켜기)도 찾습니다.
function tauriConfigs() {
  const dir = 'app/src-tauri';
  const onDisk = readdirSync(join(root, dir))
    .filter((name) => /^tauri.*\.(conf\.json5?|toml)$/i.test(name))
    .map((name) => `${dir}/${name}`);
  return [...new Set([...gitFiles('**/tauri*.conf.json*', '**/tauri*.toml'), ...onDisk])];
}

// cargo는 작업 폴더와 그 위 폴더의 .cargo/config(.toml)을 읽습니다. 앱 빌드의 작업 폴더(저장소 루트, app,
// app/src-tauri)에 그 파일이 있으면 git 무시 여부와 관계없이 실패로 둡니다. rustflags의 --cfg로 test-params
// 코드를 켜거나 rustc-wrapper·linker·[patch]로 빌드를 바꿀 수 있습니다. 루트 .cargo/audit.toml은
// cargo 설정이 아니라 그대로 둡니다(check.sh가 .cargo 폴더의 다른 파일을 막음).
function cargoConfigs() {
  return ['', 'app', 'app/src-tauri']
    .flatMap((dir) => ['config', 'config.toml'].map((name) => join(dir, '.cargo', name)))
    .filter((path) => existsSync(join(root, path)));
}

function expectOnly(what, found, expected) {
  if (found.length !== 1 || found[0] !== expected) {
    errors.push(`${what}은 ${expected} 하나만 둡니다. 찾은 파일: ${found.join(', ') || '없음'}`);
  }
}

// XML plist에서 <key> 이름을 모두 꺼냅니다(중첩 포함). 주석은 뺍니다. 꺼내지 못한 <key>가 있으면 실패로
// 둡니다. 이름은 디코딩하지 않으므로 문자 참조(&#45; 등)로 적은 키는 허용 목록과 맞지 않아 실패합니다.
function xmlKeys(name, text) {
  const body = text.trimStart(); // BOM도 지웁니다.
  if (!/^<(\?xml|!DOCTYPE|plist)/.test(body)) {
    errors.push(`${name}: XML plist가 아닙니다.`);
    return [];
  }
  const xml = body.replace(/<!--[\s\S]*?-->/g, '');
  const keys = [...xml.matchAll(/<key(?:\s[^>]*)?>([\s\S]*?)<\/key\s*>/g)].map((m) => m[1]);
  const tags = xml.match(/<key[\s>/]/g) ?? [];
  if (tags.length !== keys.length) {
    errors.push(`${name}: <key> 태그 ${tags.length}개 중 ${keys.length}개만 읽었습니다.`);
  }
  return keys;
}

// macOS에서는 plutil로도 읽어 최상위 키가 위에서 꺼낸 키 안에 있는지 봅니다(두 해석이 다르면 실패).
function plutilKeys(name, text) {
  if (platform() !== 'darwin') return null;
  try {
    const json = execFileSync('/usr/bin/plutil', ['-convert', 'json', '-o', '-', '-'], {
      input: text,
      encoding: 'utf8',
      stdio: 'pipe',
    });
    const value = JSON.parse(json);
    if (value === null || typeof value !== 'object' || Array.isArray(value)) {
      errors.push(`${name}: 최상위가 dict가 아닙니다.`);
      return [];
    }
    return Object.keys(value);
  } catch (error) {
    errors.push(`${name}: plutil이 읽지 못했습니다. ${String(error.stderr ?? error).trim()}`);
    return [];
  }
}

function checkPlist(name, text) {
  const keys = xmlKeys(name, text);
  for (const key of new Set(keys)) {
    if (FORBIDDEN.has(key)) {
      errors.push(`${name}: 금지 entitlement ${key}`);
    } else if (!ALLOWED.has(key)) {
      errors.push(`${name}: 허용 목록에 없는 entitlement ${key}`);
    }
  }
  const parsed = plutilKeys(name, text);
  for (const key of parsed ?? []) {
    if (!keys.includes(key)) errors.push(`${name}: plutil만 읽은 키 ${key}`);
  }
}

// Rust 소스의 `pub const 이름: &str = "값";` 한 줄에서 값을 꺼냅니다. 없거나 둘 이상이면 undefined입니다.
function rustConst(text, name) {
  const found = [...text.matchAll(new RegExp(`^pub const ${name}: &str = "([^"]*)";$`, 'gm'))];
  return found.length === 1 ? found[0][1] : undefined;
}

// 배포판의 서명 요구 조건이 쓰는 팀 ID와 앱 식별자를 대조합니다. 팀 ID가 고정값과 다르면 배포한
// 앱과 호스트가 서로를 거절하고, 앱 식별자가 다르면 호스트가 앱을 거절합니다.
function checkIdentity(config) {
  const text = readFileSync(join(root, IDENTITY), 'utf8');
  const team = rustConst(text, 'TEAM_ID');
  const app = rustConst(text, 'APP_IDENTIFIER');
  const pinned = readFileSync(join(root, INSTALL_GUIDE), 'utf8').match(
    /^- \*\*Signing Team ID\*\*: `([A-Z0-9]{10})`/m,
  )?.[1];
  if (pinned === undefined) {
    errors.push(`${INSTALL_GUIDE}: "Signing Team ID" 줄에 팀 ID(10자)가 없습니다.`);
  } else if (team !== pinned) {
    errors.push(
      `${IDENTITY}: TEAM_ID(${team ?? '없음'})가 ${INSTALL_GUIDE}의 팀 ID(${pinned})와 다릅니다.`,
    );
  }
  if (app !== config.identifier) {
    errors.push(
      `${IDENTITY}: APP_IDENTIFIER(${app ?? '없음'})가 ${TAURI_CONFIG}의 identifier(${config.identifier})와 다릅니다.`,
    );
  }
}

function checkRepo() {
  expectOnly('Tauri 설정 파일', tauriConfigs(), TAURI_CONFIG);
  expectOnly(
    'entitlement 파일',
    gitFiles('**/*.entitlements', '**/*entitlements*.plist'),
    ENTITLEMENTS,
  );
  for (const path of cargoConfigs()) {
    errors.push(
      `${path}: 저장소 안에 cargo 설정 파일을 두지 않습니다. 릴리스 빌드를 바꿀 수 있습니다.`,
    );
  }
  const config = JSON.parse(readFileSync(join(root, TAURI_CONFIG), 'utf8'));
  const mac = config.bundle?.macOS;
  if (mac?.hardenedRuntime !== true) {
    errors.push(`${TAURI_CONFIG}: bundle.macOS.hardenedRuntime이 true가 아닙니다.`);
  }
  if (mac?.entitlements !== 'entitlements.plist') {
    errors.push(`${TAURI_CONFIG}: bundle.macOS.entitlements가 entitlements.plist가 아닙니다.`);
  }
  checkPlist(ENTITLEMENTS, readFileSync(join(root, ENTITLEMENTS), 'utf8'));
  checkIdentity(config);
}

// identity.rs의 문자열 상수를 읽습니다. 없으면 이유를 적고 끝냅니다.
function identityConst(name) {
  const value = rustConst(readFileSync(join(root, IDENTITY), 'utf8'), name);
  if (value === undefined) {
    console.error(`${IDENTITY}: 상수 ${name}을 찾지 못했습니다.`);
    process.exit(1);
  }
  return value;
}

const [mode, file, extra] = process.argv.slice(2);
if (mode === 'identity' && file === 'requirement' && extra) {
  // identity::requirement(식별자, None)의 글과 같아야 합니다. Rust 테스트 release_check_builds_the_same_requirement가
  // 이 출력을 그 함수와 대조하므로 한쪽만 고치면 cargo test가 실패합니다.
  const developerId = identityConst('DEVELOPER_ID');
  const team = identityConst('TEAM_ID');
  console.log(
    `${developerId} and certificate leaf[subject.OU] = "${team}" and identifier "${identityConst(extra)}"`,
  );
  process.exit(0);
} else if (mode === 'identity' && file) {
  console.log(identityConst(file));
  process.exit(0);
} else if (mode === 'repo') {
  checkRepo();
} else if (mode === 'plist' && file) {
  checkPlist(file, readFileSync(file === '-' ? 0 : file, 'utf8'));
} else {
  errors.push('사용: check-entitlements.mjs repo | identity [requirement] <이름> | plist <파일|->');
}

if (errors.length > 0) {
  for (const error of errors) console.error(error);
  process.exit(1);
}
console.log(
  mode === 'repo' ? '서명 설정 검사를 통과했습니다.' : 'entitlement 검사를 통과했습니다.',
);
