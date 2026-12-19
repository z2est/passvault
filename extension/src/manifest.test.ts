// 매니페스트 검사입니다. 권한은 nativeMessaging과 activeTab뿐이고, content script,
// scripting, web_accessible_resources, 배경 스크립트, 호스트 권한이 없어야 합니다. 검사 함수가 금지 항목을 실제로
// 잡는지도 일부러 틀린 매니페스트로 봅니다.
import { describe, expect, it } from 'vitest';
import identity from '../../crates/host/src/identity.rs?raw';
import manifest from '../manifest.json';

/**
 * 호스트와 앱이 쓰는 확장 ID(`crates/host/src/identity.rs`의 `EXTENSION_ID`)입니다. 호스트 매니페스트의
 * allowed_origins와 호스트의 첫 인자 확인이 이 값을 씁니다. 한 곳에만 적고 여기서는 읽어 옵니다.
 */
const EXTENSION_ID = /pub const EXTENSION_ID: &str = "([a-p]{32})";/.exec(identity)?.[1];

const ALLOWED_KEYS = [
  'manifest_version',
  'name',
  'version',
  'description',
  'default_locale',
  'key',
  'minimum_chrome_version',
  'permissions',
  'action',
  'icons',
  'content_security_policy',
  'externally_connectable',
];
/** 언어별 설명입니다(`_locales/<언어>/messages.json`). 웹 스토어는 이 폴더로 등록 글의 언어 목록을 만듭니다. */
const LOCALES = import.meta.glob<Record<string, { message: string }>>(
  '../_locales/*/messages.json',
  {
    eager: true,
    import: 'default',
  },
);
/** 웹 스토어 요약(매니페스트 description)의 글자 수 상한입니다. */
const MAX_DESCRIPTION = 132;

const ALLOWED_PERMISSIONS = ['nativeMessaging', 'activeTab'];
const CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; " +
  "connect-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/** 매니페스트의 문제를 찾습니다. 비어 있어야 합니다. */
function problems(json: Record<string, unknown>): string[] {
  const found: string[] = [];
  for (const key of Object.keys(json)) {
    // content_scripts, web_accessible_resources, background, host_permissions, optional_permissions,
    // commands, side_panel, options_page 등은 목록 밖이라 여기서 걸립니다.
    if (!ALLOWED_KEYS.includes(key)) found.push(`허용하지 않는 키: ${key}`);
  }
  if (json['manifest_version'] !== 3) found.push('manifest_version은 3입니다');
  const permissions = json['permissions'];
  if (!Array.isArray(permissions) || permissions.length !== ALLOWED_PERMISSIONS.length) {
    found.push('권한은 nativeMessaging, activeTab 둘입니다');
  }
  for (const permission of Array.isArray(permissions) ? permissions : []) {
    if (!ALLOWED_PERMISSIONS.includes(String(permission))) {
      found.push(`허용하지 않는 권한: ${String(permission)}`);
    }
  }
  const csp = json['content_security_policy'];
  if (
    typeof csp !== 'object' ||
    csp === null ||
    Object.keys(csp).join() !== 'extension_pages' ||
    (csp as Record<string, unknown>)['extension_pages'] !== CSP
  ) {
    found.push('CSP가 기대값과 다릅니다');
  }
  const external = json['externally_connectable'];
  if (JSON.stringify(external) !== JSON.stringify({ ids: [], matches: [] })) {
    found.push('externally_connectable은 빈 ids와 matches입니다');
  }
  const action = json['action'];
  if (typeof action !== 'object' || action === null || !('default_popup' in action)) {
    found.push('툴바 팝업(action.default_popup)이 있어야 합니다');
  }
  return found;
}

/** Chrome의 확장 ID: 공개 키(DER) SHA-256의 앞 16바이트를 16진수로 적고 0-f를 a-p로 바꿉니다. */
async function extensionId(key: string): Promise<string> {
  const der = Uint8Array.from(atob(key), (c) => c.charCodeAt(0));
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', der));
  return [...digest.slice(0, 16)]
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('')
    .replace(/[0-9a-f]/g, (c) => String.fromCharCode('a'.charCodeAt(0) + Number.parseInt(c, 16)));
}

describe('매니페스트', () => {
  it('문서의 권한과 구성만 씁니다', () => {
    expect(problems(manifest)).toEqual([]);
  });

  it('검사가 금지 항목을 잡습니다', () => {
    const bad = {
      ...manifest,
      permissions: ['nativeMessaging', 'activeTab', 'scripting', 'tabs'],
      content_scripts: [{ matches: ['<all_urls>'], js: ['x.js'] }],
      web_accessible_resources: [{ resources: ['x.html'], matches: ['<all_urls>'] }],
      background: { service_worker: 'bg.js' },
      host_permissions: ['<all_urls>'],
    };
    const found = problems(bad);
    expect(found).toContain('허용하지 않는 권한: scripting');
    expect(found).toContain('허용하지 않는 권한: tabs');
    expect(found).toContain('허용하지 않는 키: content_scripts');
    expect(found).toContain('허용하지 않는 키: web_accessible_resources');
    expect(found).toContain('허용하지 않는 키: background');
    expect(found).toContain('허용하지 않는 키: host_permissions');
  });

  it('CSP를 넓히면 잡습니다', () => {
    const loose = {
      ...manifest,
      content_security_policy: { extension_pages: "script-src 'self'; connect-src *" },
    };
    expect(problems(loose)).toContain('CSP가 기대값과 다릅니다');
  });

  it('설명은 언어마다 있고 132자 이하입니다', () => {
    expect(manifest.description).toBe('__MSG_description__');
    const locales = Object.entries(LOCALES).map(
      ([path, messages]) => [path.split('/').at(-2) ?? '', messages] as const,
    );
    expect(locales.map(([locale]) => locale).sort()).toEqual(['en', 'ko']);
    expect(locales.map(([locale]) => locale)).toContain(manifest.default_locale);
    for (const [locale, messages] of locales) {
      expect(Object.keys(messages), locale).toEqual(['description']);
      const text = messages['description']?.message ?? '';
      expect(text.trim().length, locale).toBeGreaterThan(0);
      expect([...text].length, locale).toBeLessThanOrEqual(MAX_DESCRIPTION);
    }
  });

  it('아이콘은 크기마다 그 크기의 확장 아이콘 파일입니다', () => {
    const icon = (size: string) => `icons/extension-icon-${size}.png`;
    expect(manifest.icons).toEqual(
      Object.fromEntries(['16', '32', '48', '128'].map((size) => [size, icon(size)])),
    );
    expect(manifest.action.default_icon).toEqual({ '16': icon('16'), '32': icon('32') });
  });

  it('key가 호스트·앱의 확장 ID(identity.rs)를 만듭니다', async () => {
    expect(EXTENSION_ID).toMatch(/^[a-p]{32}$/);
    expect(await extensionId(manifest.key)).toBe(EXTENSION_ID);
  });
});
