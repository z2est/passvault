// 확장 복사의 OS 알림 문장(Rust `ext::notification_body`)이 화면 Toast 문장과 같은지 봅니다.
// Rust 테스트 `notification_text_follows_the_toast`가 고정한 문장이 ui i18n으로 만든 Toast 문장과 글자까지 같아야
// 합니다. 한쪽만 바꾸면 이 테스트가 실패합니다.
import { messages } from '@passvault/ui';
import { describe, expect, it } from 'vitest';
import rust from '../../src-tauri/src/ext/mod.rs?raw';

describe('확장 복사 OS 알림 문장', () => {
  for (const locale of ['ko', 'en'] as const) {
    for (const field of ['username', 'password'] as const) {
      it(`${locale} ${field}: Rust 테스트의 문장이 Toast 문장과 같습니다`, () => {
        const t = messages[locale];
        const sentence = t.toast.copiedByExtension(
          t.main.quick.copyName('GitHub', t.main.fieldInline[field]),
        );
        expect(rust).toContain(`"${sentence}"`);
      });
    }
  }
});
