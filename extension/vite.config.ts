// 확장 빌드입니다. dist/를 Chrome의 "압축해제된 확장 프로그램을 로드합니다"로 불러옵니다(tests/visual/README.md).
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { svelte } from '@sveltejs/vite-plugin-svelte';
import { defineConfig, type Plugin, type Rollup } from 'vite';

type OutputBundle = Rollup.OutputBundle;

/** 매니페스트와 툴바 아이콘을 dist/에 둡니다. 아이콘은 design/brand의 앱 아이콘을 그대로 씁니다(복사본을 두지 않음). */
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
          source: readFileSync(fileURLToPath(new URL('./manifest.json', import.meta.url))),
        });
        this.emitFile({
          type: 'asset',
          fileName: 'icons/app-icon.png',
          source: readFileSync(
            fileURLToPath(new URL('../design/brand/app-icon-dark.png', import.meta.url)),
          ),
        });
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

export default defineConfig({
  plugins: [svelte(), extensionFiles()],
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
