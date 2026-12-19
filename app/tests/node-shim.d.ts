// 테스트 코드가 쓰는 Node 기능만 적은 최소 타입 선언입니다. @types/node를 더하지 않으려는 것입니다
// (허용 의존성은 @playwright/test뿐). Playwright 설정과 시각 테스트의 지원 코드는 Node에서 돌고
// 파일을 읽고 경로를 만드는 데 이 몇 가지만 씁니다. @types/node를 허용하면 이 파일을 지웁니다.

declare class Buffer extends Uint8Array {
  toString(encoding?: 'base64'): string;
}

declare const process: { env: Record<string, string | undefined> };

declare module 'node:fs' {
  export function readFileSync(path: string, encoding: 'utf8'): string;
  export function readFileSync(path: string): Buffer;
  export function writeFileSync(path: string, data: Buffer | string): void;
  export function copyFileSync(from: string, to: string): void;
  export function mkdirSync(path: string, options?: { recursive?: boolean }): void;
  export function readdirSync(path: string): string[];
}

declare module 'node:path' {
  export function join(...parts: string[]): string;
  export function dirname(path: string): string;
}

declare module 'node:url' {
  export function fileURLToPath(url: string | URL): string;
  export function pathToFileURL(path: string): URL;
}
