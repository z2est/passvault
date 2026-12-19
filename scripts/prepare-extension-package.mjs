// 웹 스토어에 올릴 확장 폴더를 확인하고 매니페스트에서 key를 뺍니다(scripts/package-extension.sh가 부름).
// 폴더를 고치므로(key 빼기) 빌드 결과의 사본에만 씁니다.
//
// 사용: node scripts/prepare-extension-package.mjs <빌드 폴더 사본> <원본 extension/manifest.json>
//   - 폴더의 manifest.json에서 key를 빼고 다시 씁니다. 웹 스토어는 새 항목에 key가 든 매니페스트를 받지 않습니다.
//   - 넣을 파일 모양(아래 ALLOWED)만 있는지 봅니다. 소스 맵, 테스트·시험 화면, .DS_Store, 링크는 거부합니다.
//   - 매니페스트가 가리키는 파일(팝업, 아이콘과 웹 스토어가 쓰는 128 아이콘, 기본 언어 설명)이 있는지 봅니다. 권한 등 나머지 규칙은
//     extension/src/manifest.test.ts가 check.sh에서 봅니다.
//   - 버전이 원본 매니페스트와 같고 Chrome 버전 꼴인지 봅니다. 맞으면 버전을 출력합니다.
import { lstatSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, relative } from 'node:path';

/** 넣을 수 있는 파일 경로입니다. 빌드가 만드는 것만 둡니다. */
const ALLOWED = [
  /^manifest\.json$/,
  /^popup\.html$/,
  /^icons\/[a-z0-9-]+\.png$/,
  /^_locales\/[a-z]{2}(_[A-Z]{2})?\/messages\.json$/,
  /^assets\/[A-Za-z0-9_-]+\.(js|css|woff2|webp|png)$/,
];

function fail(message) {
  process.stderr.write(`${message}\n`);
  process.exit(1);
}

/** 폴더 안의 모든 파일 경로(폴더 기준 상대 경로)입니다. 링크와 파일·폴더 밖의 것은 거부합니다. */
function files(root, dir = root) {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    const stat = lstatSync(path);
    if (stat.isSymbolicLink()) fail(`링크가 있습니다: ${relative(root, path)}`);
    if (stat.isDirectory()) return files(root, path);
    if (!stat.isFile()) fail(`파일이 아닌 것이 있습니다: ${relative(root, path)}`);
    return [relative(root, path)];
  });
}

/** Chrome 확장 버전 꼴: 점으로 나눈 1~4개 정수(0~65535), 앞자리 0 없음. */
function isChromeVersion(version) {
  return (
    /^(0|[1-9][0-9]{0,4})(\.(0|[1-9][0-9]{0,4})){0,3}$/.test(version) &&
    version.split('.').every((part) => Number(part) <= 65535)
  );
}

const [dir, sourceManifest] = process.argv.slice(2);
if (!dir || !sourceManifest)
  fail('사용: node scripts/prepare-extension-package.mjs <폴더> <manifest.json>');

const list = files(dir).sort();
const unexpected = list.filter((path) => !ALLOWED.some((pattern) => pattern.test(path)));
if (unexpected.length > 0) fail(`넣지 않는 파일이 있습니다:\n${unexpected.join('\n')}`);

for (const path of list.filter((p) => /\.(js|css)$/.test(p))) {
  if (readFileSync(join(dir, path), 'utf8').includes('sourceMappingURL')) {
    fail(`소스 맵 주소가 있습니다: ${path}`);
  }
}

// 주석이 있으면 JSON.parse가 실패합니다(웹 스토어도 "Cannot parse the manifest"로 거부).
const manifestPath = join(dir, 'manifest.json');
const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
const source = JSON.parse(readFileSync(sourceManifest, 'utf8'));

if (manifest.manifest_version !== 3) fail('manifest_version이 3이 아닙니다.');
if (!isChromeVersion(manifest.version)) fail(`버전이 Chrome 꼴이 아닙니다: ${manifest.version}`);
if (manifest.version !== source.version) {
  fail(`빌드의 버전(${manifest.version})이 extension/manifest.json(${source.version})과 다릅니다.`);
}

const needed = [
  manifest.action?.default_popup,
  manifest.icons?.['128'],
  ...Object.values(manifest.icons ?? {}),
  ...Object.values(manifest.action?.default_icon ?? {}),
  `_locales/${manifest.default_locale}/messages.json`,
];
const missing = needed.filter((path) => typeof path !== 'string' || !list.includes(path));
if (missing.length > 0) fail(`매니페스트가 가리키는 파일이 없습니다: ${missing.join(', ')}`);

delete manifest.key;
writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);

process.stdout.write(`${manifest.version}\n`);
