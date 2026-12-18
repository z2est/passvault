import { svelte } from '@sveltejs/vite-plugin-svelte';
import { defineConfig } from 'vite';

// Tauri가 띄우는 개발 서버입니다. 포트는 tauri.conf.json의 devUrl과 같아야 합니다.
export default defineConfig({
  plugins: [svelte()],
  clearScreen: false,
  server: {
    host: '127.0.0.1',
    port: 1420,
    strictPort: true,
    watch: { ignored: ['**/src-tauri/**'] },
  },
  build: {
    target: 'es2022',
    // 작은 글꼴·이미지를 data: URI로 넣지 않고 파일로 둡니다. 앱 CSP(default-src 'self')는 data:를 막습니다.
    assetsInlineLimit: 0,
  },
});
