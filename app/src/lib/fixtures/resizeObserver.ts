// 테스트 전용: jsdom에는 ResizeObserver가 없어 크기를 직접 알리는 가짜를 둡니다.
// installFakeResizeObserver()가 전역에 넣고, resize(width, height)로 관찰 중인 모든 요소에 크기를 알립니다.
import { vi } from 'vitest';

const observers = new Set<FakeResizeObserver>();

class FakeResizeObserver {
  private readonly targets = new Set<Element>();

  constructor(private readonly callback: ResizeObserverCallback) {}

  observe(target: Element): void {
    this.targets.add(target);
    observers.add(this);
  }

  unobserve(target: Element): void {
    this.targets.delete(target);
  }

  disconnect(): void {
    this.targets.clear();
    observers.delete(this);
  }

  notify(width: number, height: number): void {
    const entries = [...this.targets].map(
      (target) => ({ target, contentRect: { width, height } }) as unknown as ResizeObserverEntry,
    );
    if (entries.length > 0) this.callback(entries, this as unknown as ResizeObserver);
  }
}

export function installFakeResizeObserver(): void {
  observers.clear();
  vi.stubGlobal('ResizeObserver', FakeResizeObserver);
}

/** 관찰 중인 요소의 크기가 바뀐 것처럼 알립니다. */
export function resize(width: number, height: number): void {
  for (const observer of observers) observer.notify(width, height);
}

/** 관찰 중인 ResizeObserver 수입니다. */
export function observerCount(): number {
  return observers.size;
}
