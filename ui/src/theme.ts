// 테마는 시스템 설정을 따르고, 설정에서 고른 값이 있으면 그것으로 덮어씁니다.
// design/tokens.css는 다크를 :root에, 라이트를 [data-theme="light"]에 둡니다.

export type Theme = 'dark' | 'light';
export type ThemePreference = Theme | 'system';

/** 시스템 설정이 라이트가 아니면 다크입니다. 다크가 첫 테마입니다. */
export function resolveTheme(preference: ThemePreference, systemIsLight: boolean): Theme {
  if (preference !== 'system') return preference;
  return systemIsLight ? 'light' : 'dark';
}

/** `document.documentElement`처럼 `data-theme`를 받을 요소입니다. */
export interface ThemeRoot {
  readonly dataset: DOMStringMap;
}

/** `matchMedia('(prefers-color-scheme: light)')`의 결과입니다. */
export type SystemThemeQuery = Pick<
  MediaQueryList,
  'matches' | 'addEventListener' | 'removeEventListener'
>;

export interface ThemeController {
  /** 설정에서 고른 값을 반영합니다. `'system'`이면 시스템 설정을 다시 따릅니다. */
  setPreference(preference: ThemePreference): void;
  /** 시스템 설정 변경을 더 듣지 않습니다. */
  stop(): void;
}

/**
 * 지금 테마를 `root`의 `data-theme`에 적고, 시스템 설정이 바뀌면 다시 적습니다.
 * 앱과 확장은 인자 없이 부르고, 테스트는 가짜 `root`와 `system`을 넘깁니다.
 */
export function startTheme(
  preference: ThemePreference = 'system',
  root: ThemeRoot = document.documentElement,
  system: SystemThemeQuery = window.matchMedia('(prefers-color-scheme: light)'),
): ThemeController {
  let current = preference;
  const apply = () => {
    root.dataset['theme'] = resolveTheme(current, system.matches);
  };
  system.addEventListener('change', apply);
  apply();
  return {
    setPreference(next) {
      current = next;
      apply();
    },
    stop() {
      system.removeEventListener('change', apply);
    },
  };
}
