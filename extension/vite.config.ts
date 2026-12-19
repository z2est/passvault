// 확장 빌드입니다. dist/를 Chrome의 "압축해제된 확장 프로그램을 로드합니다"로 불러옵니다(tests/visual/README.md).
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { svelte } from '@sveltejs/vite-plugin-svelte';
import { defineConfig, type Plugin, type Rollup } from 'vite';

type OutputBundle = Rollup.OutputBundle;

/** 확장 아이콘 크기입니다(툴바 16·32, 확장 관리 48, 설치·스토어 128). manifest.json이 같은 파일을 가리킵니다. */
const ICON_SIZES = [16, 32, 48, 128];

/** 이 폴더(extension/) 기준 경로의 절대 경로입니다. */
const here = (path: string): string => fileURLToPath(new URL(path, import.meta.url));

/**
 * 매니페스트, 언어별 설명(_locales), 확장 아이콘을 dist/에 둡니다. 아이콘은 design/brand/store의 확장 아이콘(투명
 * 바탕 오브)을 그대로 씁니다(복사본을 두지 않음).
 */
function extensionFiles(): Plugin {
  return {
    name: 'passvault-extension-files',
    apply: 'build',
    // 다른 플러그인이 모두 쓴 뒤(order: post)에 돌아 CSS·HTML까지 보고 판단합니다.
    generateBundle: {
      order: 'post',
      handler(_options, bundle) {
        dropUnreferencedAssets(bundle);
        this.emitFile({
          type: 'asset',
          fileName: 'manifest.json',
          source: readFileSync(here('./manifest.json')),
        });
        // 매니페스트의 __MSG_description__과 웹 스토어의 언어 목록이 이 폴더에서 나옵니다.
        // 언어 코드 꼴(ko, en, pt_BR)인 폴더만 봅니다(.DS_Store 같은 파일 제외).
        for (const locale of readdirSync(here('./_locales'))) {
          if (!/^[a-z]{2}(_[A-Z]{2})?$/.test(locale)) continue;
          const fileName = `_locales/${locale}/messages.json`;
          this.emitFile({ type: 'asset', fileName, source: readFileSync(here(`./${fileName}`)) });
        }
        for (const size of ICON_SIZES) {
          const fileName = `icons/extension-icon-${size}.png`;
          this.emitFile({
            type: 'asset',
            fileName,
            source: readFileSync(here(`../design/brand/store/extension-icon-${size}.png`)),
          });
        }
      },
    },
  };
}

/**
 * 어느 파일도 가리키지 않는 자산(assets/)을 뺍니다. ui 진입 파일(barrel)을 거치면 팝업이 쓰지 않는 컴포넌트의
 * 자산(AppIcon의 앱 아이콘 PNG 둘)까지 나오기 때문입니다. JS·CSS·HTML이 파일 이름을 담고 있으면 쓰는 것으로 봅니다.
 */
function dropUnreferencedAssets(bundle: OutputBundle): void {
  const texts = Object.values(bundle).flatMap((file) =>
    file.type === 'chunk' ? [file.code] : typeof file.source === 'string' ? [file.source] : [],
  );
  for (const [name, file] of Object.entries(bundle)) {
    const base = name.slice(name.lastIndexOf('/') + 1);
    if (
      file.type === 'asset' &&
      name.startsWith('assets/') &&
      !texts.some((t) => t.includes(base))
    ) {
      // 출력 묶음(Rollup)은 파일 이름을 키로 둔 객체라 키로 지웁니다.
      Reflect.deleteProperty(bundle, name);
    }
  }
}

/** 저장소 뿌리입니다. CSS 범위 이름을 이 뿌리에서 본 경로로 만듭니다. */
const REPO_ROOT = here('..');

export default defineConfig({
  plugins: [
    svelte({
      compilerOptions: {
        // Svelte는 CSS 범위 이름(svelte-xxxx)을 파일의 절대 경로로 만듭니다. 그러면 꺼낸 폴더(임시 작업 트리)마다 빌드가
        // 달라지므로, 저장소 뿌리에서 본 경로로 만들어 같은 커밋이면 같은 zip이 나오게 합니다(scripts/package-extension.sh).
        // 앱 빌드는 같은 커밋의 결과를 서로 대조하지 않으므로(서명이 매번 다름) 여기서만 둡니다.
        cssHash: ({ hash, css, filename }) =>
          `svelte-${hash(filename?.startsWith(REPO_ROOT) ? filename.slice(REPO_ROOT.length) : (filename ?? css))}`,
      },
    }),
    extensionFiles(),
  ],
  clearScreen: false,
  server: { host: '127.0.0.1', port: 1432, strictPort: true },
  build: {
    target: 'es2022',
    // 작은 글꼴·이미지를 data: URI로 넣지 않고 파일로 둡니다. 확장 CSP(img-src·font-src 'self')가 data:를 막고,
    // 막지 않으려고 data:를 열면 정책이 넓어집니다(앱 빌드와 같은 규칙).
    assetsInlineLimit: 0,
    // 팝업 하나만 만듭니다. 배경 스크립트와 content script가 없습니다.
    rollupOptions: { input: 'popup.html' },
    // 소스 맵은 넣지 않습니다(배포물에 원본을 싣지 않음).
    sourcemap: false,
  },
});
