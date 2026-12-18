import { svelte } from '@sveltejs/vite-plugin-svelte';
import { svelteTesting } from '@testing-library/svelte/vite';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  // .svelte 파일을 컴파일합니다. svelteTesting은 Svelte의 브라우저 빌드를 고르고 테스트마다 DOM을 비웁니다.
  plugins: [svelte(), svelteTesting()],
  test: {
    include: ['{ui,app,extension}/src/**/*.test.ts', 'app/tests/**/*.test.ts'],
    // 컴포넌트의 키보드·초점·aria 동작을 jsdom에서 확인합니다. 네트워크를 쓰지 않습니다.
    environment: 'jsdom',
    // 테스트 하나의 제한 시간(기본 5초)은 멈춘 테스트를 잡는 장치입니다. 앱 화면 테스트는 App 전체를 jsdom에 그려
    // 실제 시간을 기다리지 않고 CPU만 씁니다(CPU 프로필: Svelte 다시 그리기와 역할 쿼리의 이름 계산). 키마다 도는
    // 입력은 붙여넣기로 줄였고, 남은 일은 줄일 수 없어 load 50 이상(코어 10개에 열 배 느려짐)에서는 5초를
    // 넘습니다. 그래서 제한만 20초로 둡니다. findBy·waitFor의 기다림(1초)은 그대로입니다.
    testTimeout: 20_000,
    // design/tokens.css의 원문을 ?raw로 읽는 테스트(d14.test.ts)가 있어 이 파일만 비우지 않습니다.
    css: { include: /design\/tokens\.css/ },
  },
});
