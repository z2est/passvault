// design/icons/의 SVG 27종을 번들에 넣고, 이 모듈을 불러올 때 도형 목록으로 바꿉니다.
// 복사본을 두지 않습니다. 원본의 선 색은 버리고 Icon.svelte가 currentColor로 그립니다.
// 원본이 규칙을 벗어나면 불러올 때 실패하고, Icon.test.ts가 이 모듈을 불러오므로 검사에서 먼저 잡힙니다.

export const iconNames = [
  'add',
  'check',
  'chevron-left',
  'chevron-right',
  'close',
  'copied',
  'copy',
  'desktop',
  'device',
  'env',
  'error',
  'eye',
  'eye-off',
  'face-id',
  'file',
  'import',
  'info',
  'lock',
  'login',
  'note',
  'orb',
  'search',
  'settings',
  'sync',
  'tag',
  'trash',
  'warning',
] as const;

export type IconName = (typeof iconNames)[number];

export interface IconShape {
  readonly tag: 'path' | 'circle' | 'rect';
  readonly attrs: Readonly<Record<string, string>>;
}

// 도형의 모양만 받습니다. fill, stroke 같은 색 속성이 원본 도형에 생기면 실패합니다.
const GEOMETRY = new Set(['d', 'cx', 'cy', 'r', 'x', 'y', 'width', 'height', 'rx']);
const SVG = /^<svg\b[^>]*\bviewBox="0 0 20 20"[^>]*>([\s\S]*)<\/svg>\s*$/;
const SHAPE = /<(path|circle|rect)\b([^>]*?)\/>/g;
const ATTRS = /^(?:\s*[a-z-]+="[^"]*")*\s*$/;
const ATTR = /([a-z-]+)="([^"]*)"/g;

export function parseIcon(name: string, source: string): IconShape[] {
  const body = SVG.exec(source.trim())?.[1];
  if (body === undefined) throw new Error(`${name}.svg: 20×20 viewBox의 svg가 아닙니다`);
  const shapes: IconShape[] = [];
  for (const [, tag, rawAttrs = ''] of body.matchAll(SHAPE)) {
    if (!ATTRS.test(rawAttrs)) throw new Error(`${name}.svg: 읽을 수 없는 속성이 있습니다`);
    const attrs: Record<string, string> = {};
    for (const [, key = '', value = ''] of rawAttrs.matchAll(ATTR)) {
      if (!GEOMETRY.has(key)) throw new Error(`${name}.svg: 도형에 ${key} 속성이 있습니다`);
      attrs[key] = value;
    }
    shapes.push({ tag: tag as IconShape['tag'], attrs });
  }
  if (shapes.length === 0 || body.replace(SHAPE, '').trim() !== '') {
    throw new Error(`${name}.svg: path, circle, rect 밖의 내용이 있습니다`);
  }
  return shapes;
}

const sources = import.meta.glob<string>('../../../design/icons/*.svg', {
  query: '?raw',
  import: 'default',
  eager: true,
});

// 원본 파일 이름(확장자 뺀 것)과 그 파일의 SVG 문자열입니다.
const iconSources: ReadonlyMap<string, string> = new Map(
  Object.entries(sources).map(([path, source]) => [
    path.slice(path.lastIndexOf('/') + 1, -'.svg'.length),
    source,
  ]),
);

if (iconSources.size !== iconNames.length) {
  throw new Error(
    `design/icons/의 SVG ${iconSources.size}개와 iconNames ${iconNames.length}개가 다릅니다`,
  );
}
const parsed = {} as Record<IconName, readonly IconShape[]>;
for (const name of iconNames) {
  const source = iconSources.get(name);
  if (source === undefined) throw new Error(`design/icons/${name}.svg가 없습니다`);
  parsed[name] = parseIcon(name, source);
}

export const icons: Readonly<Record<IconName, readonly IconShape[]>> = parsed;
