// 새 마스터 비밀번호 두 칸(새 비밀번호, 한 번 더 입력)의 강도와 같음 판단입니다. 처음 설정(SetupPassword)과 비밀번호
// 변경(ChangePassword)이 함께 씁니다.
//
// 비밀번호 처리: 칸의 값은 상태에 담지 않습니다. 필요할 때 `read`로 그 자리에서 읽고, 상태에는 강도
// 단계, 받아들일 수 있는지, 두 칸이 같은지(참·거짓)만 둡니다. 강도는 입력을 STRENGTH_DELAY_MS 동안 멈추면 Rust
// (setup_password_strength)에 묻습니다. zxcvbn은 Rust에만 있습니다.
import { MAX_SECRET_INPUT, errorCode, type CommandError, type PasswordStrength } from './ipc';

/** 입력을 이만큼 멈추면 강도를 묻습니다. 비밀번호가 IPC로 가는 횟수를 줄입니다. */
const STRENGTH_DELAY_MS = 150;

export type PasswordField = 'password' | 'confirm';

export class NewPassword {
  level = $state<0 | 1 | 2 | 3 | 4>(0);
  acceptable = $state(false);
  /** 둘째 칸이 비어 있지 않고 첫 칸과 같은지입니다. */
  same = $state(false);
  /** 둘째 칸에서 초점이 떠났을 때 다르면 true입니다. */
  showMismatch = $state(false);

  /** 강도를 Rust에 묻습니다(setup_password_strength). */
  readonly #strength: (password: string) => Promise<PasswordStrength>;
  readonly #read: (field: PasswordField) => string;
  /** 너무 길어 강도를 묻지 않았을 때 부릅니다(칸 아래 "너무 깁니다"). */
  readonly #tooLong: () => void;
  #timer: ReturnType<typeof setTimeout> | undefined;
  #asked = 0;
  /** 마지막 강도 확인입니다. 제출이 이 결과를 기다립니다. */
  #measuring: Promise<void> = Promise.resolve();

  constructor(
    strength: (password: string) => Promise<PasswordStrength>,
    read: (field: PasswordField) => string,
    tooLong: () => void,
  ) {
    this.#strength = strength;
    this.#read = read;
    this.#tooLong = tooLong;
  }

  /** 두 칸이 같은지 다시 봅니다. 칸에 입력이 있을 때마다 부릅니다. */
  compare(): void {
    const confirm = this.#read('confirm');
    this.same = confirm !== '' && confirm === this.#read('password');
    if (this.same || confirm === '') this.showMismatch = false;
  }

  /** 첫 칸이 바뀌었습니다. 바뀐 값의 강도를 받기 전에는 받아들이지 않습니다. */
  changed(): void {
    this.acceptable = false;
    this.#asked += 1;
    clearTimeout(this.#timer);
    this.#timer = setTimeout(() => this.#measure(), STRENGTH_DELAY_MS);
  }

  /** 둘째 칸에서 초점이 떠났습니다. */
  confirmLeft(): void {
    this.showMismatch = this.#read('confirm') !== '' && !this.same;
  }

  #measure(): void {
    this.#timer = undefined;
    const id = ++this.#asked;
    const password = this.#read('password');
    const result =
      password === ''
        ? Promise.resolve({ level: 0 as const, acceptable: false })
        : password.length > MAX_SECRET_INPUT
          ? Promise.reject({ code: 'password_too_long' } satisfies CommandError)
          : this.#strength(password);
    this.#measuring = result.then(
      (strength) => {
        if (id !== this.#asked) return;
        this.level = strength.level;
        this.acceptable = strength.acceptable;
      },
      (reason: unknown) => {
        if (id !== this.#asked) return;
        this.acceptable = false;
        // 너무 길면 칸 아래에 알립니다. 그 밖의 강도 확인 실패는 막대를 숨기고 제출만 막습니다.
        if (errorCode(reason) === 'password_too_long') this.#tooLong();
        else this.level = 0;
      },
    );
  }

  /**
   * 제출 전: 입력 직후라 강도를 아직 모르면 지금 재고 결과를 기다립니다. 받아들일 수 있고 두 칸이 같으면 true이고,
   * 아니면 다른 둘째 칸을 알립니다.
   */
  async settle(): Promise<boolean> {
    if (this.#timer !== undefined) {
      clearTimeout(this.#timer);
      this.#measure();
    }
    await this.#measuring;
    if (this.acceptable && this.same) return true;
    if (!this.same && this.#read('confirm') !== '') this.showMismatch = true;
    return false;
  }

  /** 칸을 비운 뒤 상태를 처음으로 돌립니다. 도는 강도 확인의 결과는 버립니다. */
  reset(): void {
    this.stop();
    this.#asked += 1;
    this.level = 0;
    this.acceptable = false;
    this.same = false;
  }

  /** 화면이 사라질 때 기다리는 강도 확인을 멈춥니다. */
  stop(): void {
    clearTimeout(this.#timer);
  }
}
