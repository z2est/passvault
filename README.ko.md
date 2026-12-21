<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="design/brand/app-icon-dark.png">
  <img src="design/brand/app-icon-light.png" alt="PassVault" width="128" height="128">
</picture>

# PassVault

**기기 밖으로 나가지 않는 개인용 비밀정보 관리 프로그램입니다.**

비밀번호, `.env` 환경변수, 자격증명 파일, 메모를 암호화한 볼트 하나에 둡니다.<br>
클라우드, 계정, 원격 수집, 자동 업데이트가 없습니다.

[![CI](https://github.com/z2est/passvault/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/z2est/passvault/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/z2est/passvault?label=release&color=2ea44f)](https://github.com/z2est/passvault/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/z2est/passvault/total?color=2ea44f)](https://github.com/z2est/passvault/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#라이선스)
[![Platform: macOS Apple Silicon](https://img.shields.io/badge/platform-macOS%2011%2B%20%C2%B7%20Apple%20Silicon-lightgrey?logo=apple)](https://github.com/z2est/passvault/releases/latest)
[![Chrome Web Store](https://img.shields.io/chrome-web-store/v/lnilkcdnhbmhbihemmlijccnlakglljd?label=Chrome%20Web%20Store&logo=googlechrome&logoColor=white&color=4285F4)](https://chromewebstore.google.com/detail/passvault/lnilkcdnhbmhbihemmlijccnlakglljd)

[![Rust](https://img.shields.io/badge/Rust-1.100-orange?logo=rust)](rust-toolchain.toml)
[![Tauri 2](https://img.shields.io/badge/Tauri-2-24C8DB?logo=tauri&logoColor=white)](https://tauri.app)
[![Svelte 5](https://img.shields.io/badge/Svelte-5-FF3E00?logo=svelte&logoColor=white)](https://svelte.dev)
[![TypeScript](https://img.shields.io/badge/TypeScript-6-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org)
[![pnpm](https://img.shields.io/badge/pnpm-workspace-F69220?logo=pnpm&logoColor=white)](pnpm-workspace.yaml)
[![Chrome MV3](https://img.shields.io/badge/Chrome-Manifest%20V3-4285F4?logo=googlechrome&logoColor=white)](extension/manifest.json)

[![Network: local only](https://img.shields.io/badge/network-local%20only-success)](#보안-설계)
[![Telemetry: none](https://img.shields.io/badge/telemetry-none-success)](#보안-설계)
[![OpenSSL: none](https://img.shields.io/badge/OpenSSL-none-success)](deny.toml)
[![Crypto: RustCrypto](https://img.shields.io/badge/crypto-RustCrypto-informational)](https://github.com/RustCrypto)

[**다운로드**](https://github.com/z2est/passvault/releases/latest) ·
[크롬 확장](https://chromewebstore.google.com/detail/passvault/lnilkcdnhbmhbihemmlijccnlakglljd) ·
[웹사이트](https://passvault.dev) ·
[기능](#기능) ·
[보안 설계](#보안-설계) ·
[소스에서 빌드](#소스에서-빌드) ·
[로드맵](#로드맵) ·
[English](README.md)

</div>

---

## 만든 까닭

비밀번호 관리 프로그램은 무겁고 클라우드 볼트는 불안해서, 비밀번호와 API 키, `.env` 파일을 메모장에 그대로
두는 개발자가 많습니다. PassVault는 검색하고 복사하면 끝나는 메모장만큼의 빠르기를 목표로 하면서, 모든
내용을 내 기기 안에서 암호화해 둡니다.

- **구조로 보장하는 로컬 전용.** 서버가 없고, 기기 간 동기화(아직 배포 전) 밖에는 네트워크 코드가 없습니다.
  앱은 스스로 업데이트하지 않고 어디에도 접속하지 않습니다.
- **개발자의 비밀값을 위해.** 환경변수와 자격증명 파일이 메모의 변형이 아닌 독립된 항목 종류입니다.
- **표준 암호만.** Argon2id, XChaCha20-Poly1305, HKDF-SHA256, BIP39를 모두 RustCrypto 크레이트로 씁니다.
  직접 만든 알고리즘은 없습니다.
- **조용한 화면.** 다크·라이트 테마와 한국어·English를 지원합니다.

## 기능

지금 macOS 데스크톱 앱에서 쓸 수 있는 기능입니다.

| 기능 | 내용 |
|---|---|
| **항목 네 종류** | 로그인, 환경변수(`.env` 텍스트로 붙여 넣고 내보내기), 20MB까지의 파일, 메모 |
| **마스터 비밀번호와 복구 키** | 24단어 BIP39 복구 키를 처음 설정할 때 한 번만 보여 주고, 무작위 3단어를 다시 입력해 확인합니다 |
| **검색과 복사** | 가상화한 목록, 즉시 검색, 아이디와 비밀번호를 따로 복사 |
| **클립보드 정리** | 30초 뒤(설정 가능) 복사한 값이 그대로 있을 때만 비웁니다. 클립보드 관리 앱이 기록하지 않도록 표시합니다 |
| **자동 잠금** | 10분 동안 쓰지 않으면(설정 가능), 그리고 절전·화면 잠금·사용자 전환 때 바로 잠급니다 |
| **비밀번호 변경과 키 교체** | 볼트 키를 다시 감싸거나, 유출이 의심되면 볼트 키 자체를 바꿉니다 |
| **암호화 백업** | 내보내기와 복원, 기존 볼트에 합치기 |
| **메모장 가져오기** | 텍스트 파일에서 비밀값을 가져오고, 남길 것을 고른 뒤 원본을 정리하는 방법을 안내합니다 |
| **앱 밖 변경 감지** | 볼트 폴더를 지켜보다가 다른 프로그램이 바꾼 파일을 덮어쓰지 않습니다 |
| **충돌 없는 데이터 모델** | 자체 상태 기반 CRDT로 모든 수정을 남겨 기기 간 동기화에 대비합니다 |

<!--
## 스크린샷

여기에 스크린샷을 넣습니다. 예:
<p align="center">
  <img src="assets/screenshots/main-dark.png" width="45%" alt="메인 화면, 다크">
  <img src="assets/screenshots/main-light.png" width="45%" alt="메인 화면, 라이트">
</p>
-->

> 스크린샷은 곧 올립니다.

## 다운로드

macOS 앱의 공식 배포 위치는 이 저장소의 [**Releases**](https://github.com/z2est/passvault/releases/latest)입니다.
Developer ID로 서명하고 Apple 공증을 거친 파일만 올립니다. 다른 곳에서 받은 앱은 설치하지 않습니다. 공식 웹사이트는
[passvault.dev](https://passvault.dev)입니다.

- Apple Silicon Mac(M1 이후), macOS 11 이상이 필요합니다. Intel Mac용은 아직 없습니다.
- **서명 팀 ID**: `6YQ436K769`

**설치와 확인**

1. `PassVault-<버전>-arm64.dmg`와 같은 이름의 `.sha256` 파일을 한 폴더에 받습니다. 터미널에서 그 폴더로 가서
   체크섬을 확인합니다. `OK`가 나와야 합니다.

   ```bash
   shasum -a 256 -c PassVault-0.2.1-arm64.dmg.sha256
   ```

2. `.dmg`를 열고, 끌어다 놓기 전에 서명 팀을 확인합니다. `TeamIdentifier=6YQ436K769`가 나와야 합니다. 다른 팀의
   유효한 서명은 PassVault가 아닙니다.

   ```bash
   codesign -dv "/Volumes/PassVault 0.2.1/PassVault.app" 2>&1 | grep TeamIdentifier
   ```

3. PassVault를 Applications로 끌어다 놓고 `.dmg`를 꺼낸 뒤 Gatekeeper를 확인합니다. `accepted`와
   `source=Notarized Developer ID`가 나와야 합니다.

   ```bash
   spctl --assess --type execute --verbose=4 /Applications/PassVault.app
   ```

4. 응용 프로그램 폴더에서 PassVault를 엽니다.

확인이 하나라도 맞지 않거나, macOS가 "확인되지 않은 개발자" 또는 "손상되었기 때문에 열 수 없습니다"라고 하면 열지
않습니다. 파일을 지웁니다.

**크롬 확장**

[**크롬 웹 스토어**](https://chromewebstore.google.com/detail/passvault/lnilkcdnhbmhbihemmlijccnlakglljd)에서 설치합니다.
지금 사이트로 저장한 로그인 항목을 찾아 데스크톱 앱에 복사를 요청합니다. 확장은 비밀번호를 받지 않습니다.

1. 같은 Mac에 PassVault 0.2.1 이상을 설치하고 볼트를 엽니다.
2. PassVault의 **설정 → 브라우저 확장**에서 **브라우저 확장 연결**을 켭니다. 기본은 꺼져 있습니다.
3. Chrome 툴바의 PassVault 아이콘을 누릅니다.

확장은 Chrome이 자동으로 업데이트합니다. 데스크톱 앱은 스스로 업데이트하지 않습니다.

## 보안 설계

```
마스터 비밀번호 ──NFKC──▶ Argon2id ──▶ 비밀번호 KEK ─┐
                                                      ├─ 감쌈 ─▶ 볼트 키 (256비트, 무작위)
24단어 복구 키 ──▶ HKDF ──▶ 복구 KEK ────────────────┘                │
                                                                       ├─ HKDF ─▶ 항목 키
                                                                       └─ HKDF ─▶ 블롭 키
```

| 용도 | 알고리즘 |
|---|---|
| 비밀번호 → 키 | Argon2id, 기본 256MiB, 3회, 병렬 4. 파일에서 읽은 값은 정해 둔 범위 안이어야 합니다 |
| 암호화 | XChaCha20-Poly1305, 192비트 무작위 nonce |
| 키 파생 | HKDF-SHA256, 용도마다 다른 키 |
| 복구 키 | BIP39 영어 24단어, 256비트 엔트로피(PBKDF2 시드 변환은 쓰지 않음) |
| 문맥 고정 | 볼트 ID, 키 세대, 용도, 항목 ID를 AAD에 묶어 암호문을 다른 자리로 옮기지 못하게 합니다 |

**PassVault가 하는 것**

- 볼트가 열려 있어도 비밀 칸은 메모리에서 암호문으로 두고, 복사하거나 볼 때만 풉니다.
- 키 메모리는 스왑되지 않게 고정하고 보호 페이지로 감싸며, 쓴 뒤 0으로 덮습니다. 코어 덤프를 끕니다.
- 잠글 때 웹 화면을 버리고 새로 만들어, 입력한 비밀값이 렌더러 메모리에 남지 않게 합니다.
- 저장은 임시 파일, fsync, 이름 바꾸기 순서로 하고, 볼트는 클라우드와 동기화되지 않는 폴더에 둡니다.
- macOS 앱은 Hardened Runtime을 켜고 추가 entitlement를 쓰지 않습니다.
- 공급망은 `cargo deny`와 `cargo audit`로 봅니다. 네트워크 크레이트는 Tauri 내부와 앞으로의 동기화 크레이트
  밖에서 쓰지 못합니다. JS 의존성은 설치 스크립트를 실행하지 않고, 공개된 지 7일이 지난 버전만 고릅니다.

**막지 못하는 것**

- 볼트가 열린 동안 같은 사용자 권한으로 도는 악성코드는 메모리에서 키를 읽을 수 있습니다. 모든 비밀번호
  관리 프로그램에 공통된 한계입니다.
- 마스터 비밀번호와 복구 키를 모두 잃으면 볼트를 되살릴 방법이 없습니다. 설계상 의도한 동작입니다.

## 소스에서 빌드

**준비물**

- Apple Silicon macOS(데스크톱 앱은 지금 macOS를 대상으로 하고, Windows는 작업 중입니다)
- [rustup](https://rustup.rs). 툴체인(Rust 1.100.1)은 `rust-toolchain.toml`에 고정되어 있습니다.
- Node.js 22(`>=22.12.0 <23`)
- pnpm 12.28.0(`corepack enable`이 `package.json`에서 버전을 읽습니다)
- Xcode Command Line Tools

**앱 실행**

```bash
pnpm install --frozen-lockfile --ignore-scripts
pnpm tauri dev
```

**검사**

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
pnpm lint && pnpm check && pnpm test
```

`scripts/check.sh`는 위 검사와 함께 의존 그래프 규칙, `cargo deny`, `cargo audit`, 확장 끝에서 끝까지 테스트,
Playwright 시각 테스트를 모두 돌립니다. `cargo-deny`, `cargo-audit`, 로컬 Playwright Chromium이 필요합니다.

GitHub Actions는 `main` 푸시와 풀 리퀘스트마다 macOS에서 `scripts/check.sh --ci`를 돌립니다. `--ci`는 확장 끝에서
끝까지 테스트, `cargo audit`, Playwright 시각 테스트를 건너뜁니다.

**macOS 앱 번들 빌드**

```bash
scripts/build-macos.sh
```

`target/aarch64-apple-darwin/release/bundle/macos/`에 ad-hoc 서명과 Hardened Runtime을 적용한 `PassVault.app`을
만듭니다. Developer ID 서명과 공증은 관리자의 인증서로 `scripts/release-macos.sh`가 합니다.

## 프로젝트 구조

```
.
├── crates/
│   ├── types/           공용 타입(암호 없음)
│   ├── core/            볼트 포맷, 키 파생, 암호화, 보호 메모리, 저장
│   ├── crdt/            충돌 없는 데이터 모델(복호화하지 않음)
│   ├── crdt-scenarios/  core와 crdt를 함께 쓰는 시나리오 테스트
│   ├── sync/            기기 간 동기화(자리만 있음)
│   └── host/            크롬 네이티브 메시징 호스트
├── app/
│   ├── src/             데스크톱 화면(Svelte 5)
│   ├── src-tauri/       데스크톱 앱(Tauri 2, Rust)
│   └── tests/           Playwright 시각·깨짐 테스트
├── ui/                  앱과 확장이 함께 쓰는 Svelte 컴포넌트
├── extension/           크롬 확장(Manifest V3)
├── design/              빌드가 읽는 디자인 토큰, 아이콘, 브랜드 이미지
└── scripts/             검사, macOS 빌드·배포 스크립트
```

의존 방향은 한쪽입니다: `types ← core ← sync`, `types ← crdt ← sync`, 앱은 모두를 씁니다. 확장 호스트는 볼트
크레이트를 하나도 쓰지 않습니다. `scripts/check.sh`가 이 규칙을 확인합니다.

## 로드맵

| 플랫폼 | 상태 |
|---|---|
| macOS 데스크톱(Apple Silicon) | **배포됨**([최신 버전](https://github.com/z2est/passvault/releases/latest)) |
| Windows 데스크톱 | 예정 |
| 크롬 확장 | **배포됨**([크롬 웹 스토어](https://chromewebstore.google.com/detail/passvault/lnilkcdnhbmhbihemmlijccnlakglljd), macOS 앱 0.2.1 이상 필요) |
| 기기 간 와이파이 동기화 | 예정(QR 페어링, Noise 채널) |
| iOS | 예정 |
| Android | 예정 |

1차 범위 밖: 클라우드 동기화, 공유·팀 기능, 웹 로그인 폼 자동 채우기, CLI 환경변수 주입.

## 기여

이슈와 풀 리퀘스트를 환영합니다. 풀 리퀘스트를 열기 전에 위 검사를 돌려 주십시오. 예시 데이터에는 실제 계정이나
비밀값을 쓰지 않고, 이메일은 `dev@example.com`을 씁니다.

## 라이선스

다음 중 하나를 골라 쓸 수 있습니다.

- Apache License, Version 2.0([LICENSE-APACHE](LICENSE-APACHE))
- MIT license([LICENSE-MIT](LICENSE-MIT))

따로 밝히지 않는 한, 이 프로젝트에 넣으려고 제출한 기여는 Apache-2.0 라이선스의 정의에 따라 추가 조건 없이 위와
같이 이중 라이선스로 제공됩니다.
