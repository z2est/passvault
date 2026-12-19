#!/usr/bin/env bash
# 모든 검사를 한 번에 실행합니다. 하나라도 실패하면 멈추고 0이 아닌 값으로 끝납니다.
# 사용: scripts/check.sh [--ci]
# --ci: GitHub Actions(.github/workflows/ci.yml)가 씁니다. 확장 끝에서 끝까지 테스트, cargo audit, Playwright
# 시각 테스트를 건너뜁니다. 오래 걸리거나 서버에 없는 도구(Playwright Chromium)가 필요한 단계입니다.
set -euo pipefail

ci=false
case "${1:-}" in
  '') ;;
  --ci) ci=true ;;
  *)
    echo "사용: scripts/check.sh [--ci]" >&2
    exit 2
    ;;
esac

cd "$(dirname "$0")/.."

step() {
  printf '\n==> %s\n' "$*"
  "$@"
}

# 낱말이 나오는 .rs 파일 목록이 허용 목록(한 줄에 파일 하나, sort 순서)과 같은지 봅니다. 커밋하지 않은 새 파일도
# 봅니다. 사용: check_file_allowlist <이름> <허용 목록> <git grep 옵션과 패턴…>
check_file_allowlist() {
  local name=$1 allowed=$2 found
  shift 2
  found=$(git grep --untracked "$@" -- '*.rs' | sort || true)
  if [ "$found" != "$allowed" ]; then
    printf '%s가 나오는 파일이 허용 목록과 다릅니다.\n허용 목록:\n%s\n찾은 파일:\n%s\n' \
      "$name" "$allowed" "$found" >&2
    exit 1
  fi
}

# unsafe는 메모리 보호·OS 호출 모듈에서만 씁니다. 허용 목록을 바꾸려면 리뷰를 받습니다.
# 속성 문법 대신 낱말로 찾아 rustfmt가 여러 줄로 나눈 속성도 잡습니다. 커밋하지 않은 새 파일도 봅니다.
printf '\n==> unsafe_code 허용 목록과 워크스페이스 린트 확인\n'
# 한 줄에 파일 하나, sort 순서로 적습니다. crates/core/src/protected.rs: 키 보호 메모리.
# crates/core/src/storage/windows.rs: 볼트 폴더의 소유자 전용 DACL과 쓰기 보장 이름 바꾸기.
# app/src-tauri/src/webview2.rs: WebView2 설정. app/src-tauri/src/process_guard.rs: 프로세스 보호
# (디버거 차단, 코어 덤프·WER 끄기, DLL 검색 경로, 프로세스 DACL, abort 없이 끝내기).
# app/src-tauri/src/keychain.rs: macOS 키체인의 last_kdf 항목. app/src-tauri/src/lock.rs: macOS
# 절전·화면 잠금·사용자 전환 알림. app/src-tauri/src/file_watch.rs: macOS kqueue 볼트 폴더 감시.
# crates/host/src/bin/passvault-host/macos.rs: 호스트의 상대 확인(LOCAL_PEERTOKEN, 코드 서명), 토큰 파일, 앱 열기,
# 프로세스 보호.
unsafe_allowed='app/src-tauri/src/ext/macos.rs
app/src-tauri/src/file_watch.rs
app/src-tauri/src/keychain.rs
app/src-tauri/src/lock.rs
app/src-tauri/src/process_guard.rs
app/src-tauri/src/webview2.rs
crates/core/src/protected.rs
crates/core/src/storage/windows.rs
crates/host/src/bin/passvault-host/macos.rs'
check_file_allowlist 'unsafe_code' "$unsafe_allowed" -lw unsafe_code
# 루트의 unsafe_code = "deny"가 그대로이고, 모든 크레이트가 워크스페이스 린트를 이어받아야 합니다.
if ! grep -qx 'unsafe_code = "deny"' Cargo.toml; then
  echo '루트 Cargo.toml의 unsafe_code = "deny"가 바뀌었습니다.' >&2
  exit 1
fi
for manifest in $(git ls-files --cached --others --exclude-standard '*/Cargo.toml'); do
  if ! awk '/^\[/ { section = $0 } section == "[lints]" && /^workspace *= *true/ { ok = 1 } END { exit !ok }' "$manifest"; then
    echo "$manifest에 [lints] workspace = true가 없습니다." >&2
    exit 1
  fi
done

# 표준 라이브러리 소켓·DNS 조회·외부 프로그램 실행 금지(clippy.toml의 disallowed_types·disallowed_methods)를 끄는
# 곳도 unsafe_code처럼 파일 허용 목록으로 봅니다. 낱말로 찾아 여러 줄로 나눈 속성도
# 잡습니다. 두 린트가 속한 그룹(clippy::style, clippy::all)을 끄는 곳도 찾습니다. 그룹을 끄면 낱말
# clippy::disallowed_가 없어도 두 린트가 꺼지고, clippy -D warnings도 꺼진 린트는 알리지 않습니다.
# raw 식별자(clippy::r#disallowed_types, clippy::r#style)와 :: 앞뒤 공백도 잡습니다. rustfmt는 r#를 그대로 두고
# 명령줄 forbid가 없어 이 검색이 유일한 장치입니다.
# clippy.toml은 설정 자체라 뺍니다. 한 줄에 파일 하나, sort 순서.
# app/src-tauri/src/ext/e2e.rs: 끝에서 끝까지 테스트가 테스트용 HOME에 복사한 호스트 바이너리를 띄움(Command::new,
# 테스트만).
# crates/core/src/protected.rs: 보호 페이지 테스트가 자기 자신을 자식 프로세스로 띄움(Command::new, 테스트만).
# crates/host/tests/requirement.rs: 요구 조건 통합 테스트가 scripts/check-entitlements.mjs를 node로 실행해 글을
# 대조함(Command::new, 테스트만). 보안 상수 파일(identity.rs)은 목록에 두지 않습니다.
printf '\n==> clippy disallowed_*·style·all 해제 허용 목록 확인\n'
disallowed_off_allowed='app/src-tauri/src/ext/e2e.rs
crates/core/src/protected.rs
crates/host/tests/requirement.rs'
check_file_allowlist 'clippy::disallowed_*·style·all' "$disallowed_off_allowed" \
  -lE 'clippy[[:space:]]*::[[:space:]]*(r#)?(disallowed_|(style|all)([^a-z0-9_]|$))'

# clippy는 크레이트 폴더(와 그 위 폴더) 중 가장 가까운 clippy.toml·.clippy.toml 하나만 읽습니다. 크레이트 폴더에
# 설정을 두면 루트의 소켓·DNS 조회·외부 프로그램 금지가 그 크레이트에서 조용히 빠지므로 루트 설정 하나만 둡니다.
printf '\n==> clippy 설정은 루트 clippy.toml 하나\n'
clippy_configs=$(git ls-files --cached --others --exclude-standard -- ':(icase)*clippy.toml' | sort)
if [ "$clippy_configs" != 'clippy.toml' ]; then
  printf '%s\n' "$clippy_configs" >&2
  echo 'clippy 설정은 루트 clippy.toml 하나만 둡니다. 크레이트 폴더의 설정은 루트 금지 항목을 덮어씁니다.' >&2
  exit 1
fi
# 저장소의 .cargo/config.toml(또는 config)은 rustflags(-Aclippy::disallowed_types 등)나 [env]로 위 금지를
# 워크스페이스 전체에서 끌 수 있습니다. .cargo 폴더에는 cargo audit 예외(audit.toml)만 둡니다. 크레이트 폴더의
# .cargo도 그 폴더에서 cargo를 부르면 읽히므로 함께 봅니다. git 경로 패턴은
# core.ignorecase와 관계없이 대소문자를 가리므로 icase로 봅니다. 대소문자를 가리지 않는 파일 시스템(macOS,
# Windows)에서는 .CARGO/config.toml도 .cargo/config.toml로 풀려 cargo가 읽습니다. 위 clippy 설정 검사도 같습니다.
printf '\n==> .cargo 폴더에는 audit.toml만\n'
cargo_dir_files=$(git ls-files --cached --others --exclude-standard -- ':(glob,icase)**/.cargo/**' | sort)
if [ "$cargo_dir_files" != '.cargo/audit.toml' ]; then
  printf '%s\n' "$cargo_dir_files" >&2
  echo '.cargo 폴더에는 .cargo/audit.toml만 둡니다. cargo 설정(config.toml)은 clippy 금지를 끌 수 있습니다.' >&2
  exit 1
fi

# 워크스페이스 크레이트의 직접 의존. cargo metadata --no-deps는 매니페스트에 선언된
# 의존을 종류(일반 null·dev·build)별로 모두 보여 줍니다. 선택 여부, 대상(target), 바꾼 이름(package =)과 관계없이
# 실제 패키지 이름으로 봅니다. JSON은 pnpm이 쓰는 node로 한 번 읽어 "패키지 종류 이름…" 줄로 둡니다.
declared_table=$(cargo metadata --format-version 1 --no-deps --locked | node -e '
  const meta = JSON.parse(require("fs").readFileSync(0, "utf8"));
  for (const pkg of meta.packages) {
    for (const kind of ["normal", "dev", "build"]) {
      const names = pkg.dependencies.filter((d) => (d.kind ?? "normal") === kind).map((d) => d.name);
      console.log([pkg.name, kind, ...[...new Set(names)].sort()].join(" "));
    }
  }
')
# 사용: declared_deps <패키지> <normal|dev|build>. 없는 패키지면 실패합니다.
declared_deps() {
  awk -v p="$1" -v k="$2" '$1 == p && $2 == k { found = 1; $1 = $2 = ""; sub(/^ +/, ""); print }
    END { if (!found) print "cargo metadata에 없는 패키지: " p > "/dev/stderr"; exit !found }' \
    <<<"$declared_table"
}
# 사용: check_declared_deps <패키지> <normal|dev|build> <허용 목록(sort 순서, 공백 구분)>
check_declared_deps() {
  local declared
  declared=$(declared_deps "$1" "$2")
  if [ "$declared" != "$3" ]; then
    printf '%s의 %s 의존이 허용 목록과 다릅니다.\n허용 목록: %s\n선언된 의존: %s\n' "$1" "$2" "$3" "$declared" >&2
    exit 1
  fi
}

# passvault-crdt는 복호화하지 않습니다. core를 어떤 종류로도 의존하지 않아 crdt
# 코드(라이브러리, 테스트, 예제, 빌드 스크립트)는 core의 키·비밀 타입 이름을 쓸 수 없습니다. core 실제 키를 쓰는
# 시나리오 테스트는 crates/crdt-scenarios에 있습니다. 직접 의존은 종류별 허용 목록과 맞춥니다
# (deny.toml 이름 목록에 없는 네트워크 크레이트도 여기서 걸림). 바꾸려면 리뷰를 받습니다.
# 하위 크레이트를 거쳐 core가 들어오는 길은 모든 기능·대상·의존 종류의 cargo tree로 봅니다. 출력 형식이 바뀌어
# 검색이 헛돌지 않도록 passvault-types 줄이 보이는지도 확인합니다.
printf '\n==> passvault-crdt의 직접 의존 허용 목록, 모든 의존 종류에 passvault-core 없음\n'
check_declared_deps passvault-crdt normal 'passvault-types serde serde_json thiserror'
check_declared_deps passvault-crdt dev 'proptest'
check_declared_deps passvault-crdt build ''
crdt_tree=$(cargo tree -p passvault-crdt -e normal,build,dev --all-features --target all --locked --prefix none)
if ! grep -q '^passvault-types ' <<<"$crdt_tree"; then
  printf '%s\n' "$crdt_tree" >&2
  echo 'cargo tree 출력에서 passvault-types 줄을 찾지 못했습니다.' >&2
  exit 1
fi
if grep -q '^passvault-core ' <<<"$crdt_tree"; then
  printf '%s\n' "$crdt_tree" >&2
  echo 'passvault-crdt의 의존 그래프에 passvault-core가 있습니다.' >&2
  exit 1
fi

# passvault-crdt-scenarios(core 실제 키를 쓰는 시나리오 테스트)는 의존을 모두 dev로 둡니다. 그래야 그 크레이트에
# 라이브러리를 더해도 core·crdt를 함께 내주지 못하고, core의 test-params가 테스트 밖으로 번지지 않습니다.
printf '\n==> passvault-crdt-scenarios의 의존은 dev만\n'
check_declared_deps passvault-crdt-scenarios normal ''
check_declared_deps passvault-crdt-scenarios build ''

# 호스트는 볼트를 열지 않습니다. 일반·빌드 의존 그래프(모든 기능, 모든 대상)에
# passvault-core·passvault-crdt·passvault-sync가 없어야 합니다. 출력 형식이 바뀌어 검색이 헛돌지
# 않도록 passvault-host 줄이 보이는지도 확인합니다. 직접 의존은 crdt처럼 허용 목록과 맞춥니다
# (이름 목록에 없는 네트워크 크레이트도 걸림). 바꾸려면 리뷰를 받습니다.
printf '\n==> passvault-host의 직접 의존 허용 목록, 의존 그래프에 core·crdt·sync 없음\n'
check_declared_deps passvault-host normal 'getrandom hex hmac libc objc2-app-kit objc2-core-foundation objc2-foundation objc2-security serde serde_json sha2 subtle thiserror zeroize'
check_declared_deps passvault-host dev 'ts-rs'
check_declared_deps passvault-host build ''
host_tree=$(cargo tree -p passvault-host -e normal,build --all-features --target all --locked --prefix none)
if ! grep -q '^passvault-host ' <<<"$host_tree"; then
  printf '%s\n' "$host_tree" >&2
  echo 'cargo tree 출력에서 passvault-host 줄을 찾지 못했습니다.' >&2
  exit 1
fi
if grep -qE '^passvault-(core|crdt|sync) ' <<<"$host_tree"; then
  printf '%s\n' "$host_tree" >&2
  echo 'passvault-host의 의존 그래프에 passvault-core·crdt·sync가 있습니다.' >&2
  exit 1
fi

# types는 암호 크레이트와 zeroize를 쓰지 않습니다. 직접 일반 의존을 허용 목록과 맞춥니다.
# 모든 기능의 실제 트리(깊이 1)도 같은지 봅니다. 이름만 비교하므로 같은 이름의 경로 의존은 리뷰로 봅니다.
printf '\n==> passvault-types의 일반 의존 허용 목록 확인\n'
types_allowed='base64 getrandom hex serde serde_json thiserror'
check_declared_deps passvault-types normal "$types_allowed"
types_tree=$(cargo tree -p passvault-types -e normal --all-features --target all --locked --depth 1 --prefix none |
  sed 1d | cut -d' ' -f1 | sort -u | paste -sd' ' -)
if [ "$types_tree" != "$types_allowed" ]; then
  printf 'passvault-types의 일반 의존 트리가 허용 목록과 다릅니다.\n허용 목록: %s\n모든 기능의 트리: %s\n' \
    "$types_allowed" "$types_tree" >&2
  exit 1
fi

# passvault-core의 test-params 기능(낮은 Argon2 설정)은 테스트 전용입니다.
# 앱과 다른 워크스페이스 크레이트의 기능 그래프(dev 의존 제외, 모든 대상, 각 크레이트의 모든 기능)에서
# 켜지지 않아야 합니다. core 자신은 빼야 --all-features가 이 기능을 직접 켜지 않습니다. crdt-scenarios처럼
# dev 의존(테스트)에서 켜는 것은 허용됩니다. 출력 형식이 바뀌어 검색이 헛돌지 않도록 passvault-core의 기능 줄이
# 하나 이상 보이는지도 확인합니다.
printf '\n==> 앱과 다른 크레이트의 일반 의존에서 passvault-core의 test-params 꺼짐 확인\n'
core_features=$(cargo tree --workspace --exclude passvault-core -e features,no-dev --all-features \
  --target all --locked -i passvault-core --prefix none)
if ! grep -q '^passvault-core feature ' <<<"$core_features"; then
  printf '%s\n' "$core_features" >&2
  echo 'cargo tree 출력에서 passvault-core의 기능 줄을 찾지 못했습니다.' >&2
  exit 1
fi
if grep -q '^passvault-core feature "test-params"' <<<"$core_features"; then
  printf '%s\n' "$core_features" >&2
  echo '일반 의존에서 passvault-core의 test-params가 켜집니다. 테스트 전용 기능입니다.' >&2
  exit 1
fi

# macOS 서명 설정: Tauri 설정 파일은 tauri.conf.json 하나이고 bundle.macOS가 Hardened Runtime과
# app/src-tauri/entitlements.plist를 씁니다. entitlement는 허용 목록(지금은 비어 있음)으로 보고, 금지 항목
# (disable-library-validation 등)이면 그렇다고 적습니다. 앱·호스트 서명 요구 조건의 팀 ID와 앱 식별자를 설치 문서와
# Tauri 설정에 대조합니다. 빌드한 앱의 서명은 scripts/verify-macos-app.sh가 봅니다.
printf '\n==> macOS 서명 설정, entitlement 허용 목록, 요구 조건의 팀 ID\n'
node scripts/check-entitlements.mjs repo

# passvault-core가 기대는 zeroize 기능은 코드에서 부르지 않아 빼도 컴파일과
# 테스트가 통과합니다. 실제 기능 그래프(dev 의존 제외)에서 켜졌는지 봅니다. argon2: 메모리 블록, blake2: Argon2
# H0의 Blake2b 상태, hmac·sha2: HMAC·SHA-256 상태, chacha20poly1305·chacha20: 봉인 키와 ChaCha 상태, poly1305:
# Poly1305 키(r, s)와 상태, cipher·block-buffer: 스트림 래퍼의 키스트림 버퍼, bip39: 복구 키 엔트로피.
# 같은 크레이트의 판이 둘이면 기능 줄이 어느 판의 것인지 가릴 수 없어 실패로 둡니다.
printf '\n==> passvault-core의 의존 크레이트 zeroize 기능 확인\n'
core_feature_tree=$(cargo tree -p passvault-core -e features,no-dev --locked --prefix none)
for crate in argon2 blake2 hmac sha2 chacha20poly1305 chacha20 poly1305 cipher block-buffer bip39; do
  versions=$(grep -E "^$crate v[0-9]" <<<"$core_feature_tree" | cut -d' ' -f2 | sort -u)
  if [ "$(grep -c . <<<"$versions")" != 1 ]; then
    printf '%s의 판이 하나가 아닙니다:\n%s\n' "$crate" "$versions" >&2
    exit 1
  fi
  if ! grep -qx "$crate feature \"zeroize\"\( (\*)\)\{0,1\}" <<<"$core_feature_tree"; then
    echo "passvault-core의 의존 그래프에서 $crate $versions의 zeroize 기능이 꺼져 있습니다." >&2
    exit 1
  fi
done

# 몇 초 걸리는 포맷·린트를 먼저 돌려, 오래 걸리는 Rust 빌드·테스트 뒤에야 실패를 알게 되지 않게 합니다.
step cargo fmt --all --check
# pnpm-workspace.yaml의 ignoreScripts와 같은 설정을 명령에도 둡니다(설정 파일이 바뀌어도 막히도록).
step pnpm install --frozen-lockfile --ignore-scripts
step pnpm lint
# 자동 검사: 토큰 밖 색·그림자·그라데이션과 12px 미만 글자, 해요체·금지 기호.
# 문구 키 누락은 아래 pnpm check의 타입 검사가 잡습니다.
step pnpm lint:css
step pnpm lint:copy

# Rust
step cargo clippy --workspace --all-targets --locked -- -D warnings
# 문서 경고(깨진 내부 링크 등)를 실패로 봅니다. 앱(passvault-app)도 함께 봅니다.
step env RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --workspace --all-features --locked
step cargo test --workspace --locked
# 워크스페이스 테스트는 dev 의존(앱, crdt-scenarios)이 test-params를 켜므로 기능 없는 core를 따로 돌립니다.
# 일반 빌드의 VaultFile::parse_stored가 테스트 비용 파일을 거부하는지 봅니다.
step cargo test -p passvault-core --locked --test fixtures
# 끝에서 끝까지: 실제 호스트 바이너리와 앱의 확장 통로를 테스트용 HOME에서 잇습니다.
# 호스트는 e2e-home 기능(홈 폴더만 환경변수에서 받음)으로 따로 된 target 폴더에 빌드합니다. target/debug의 개발 빌드
# 호스트(pnpm tauri dev가 앱 옆에서 찾는 것)를 이 빌드로 바꾸지 않기 위해서입니다. 배포 빌드에 이 기능이 없는지는
# verify-macos-app.sh가 봅니다. macOS만이고, --ci에서는 건너뜁니다.
if [ "$ci" = false ] && [ "$(uname -s)" = Darwin ]; then
  # clippy는 실행 파일을 쓰지 않으므로 기본 target 폴더에서 돌립니다. 테스트는 위 워크스페이스 테스트와 같은 기능
  # 조합(--workspace)으로 불러 그 테스트 바이너리를 다시 씁니다(-p로 부르면 기능이 달라 core·app을 다시 빌드함).
  step cargo clippy -p passvault-host --bin passvault-host --features e2e-home --locked -- -D warnings
  step cargo build -p passvault-host --bin passvault-host --features e2e-home --locked --target-dir target/e2e-host
  step env PASSVAULT_E2E_HOST="$PWD/target/e2e-host/debug/passvault-host" \
    cargo test --workspace --lib --locked ext::e2e -- --ignored
fi
step cargo deny --locked check
# 예외는 .cargo/audit.toml에 이유와 함께 둡니다.
if [ "$ci" = false ]; then
  step cargo audit --deny warnings
fi

printf '\n==> cargo tree -i openssl-sys (비어 있어야 합니다)\n'
# deny.toml도 openssl-sys를 막지만, 모든 타깃을 보는 이 확인을 따로 남깁니다.
if openssl=$(cargo tree --workspace --target all --locked -i openssl-sys 2>&1); then
  printf '%s\n' "$openssl"
  echo 'openssl-sys가 의존성 트리에 있습니다.' >&2
  exit 1
elif ! grep -q 'did not match any packages' <<<"$openssl"; then
  printf '%s\n' "$openssl" >&2
  exit 1
fi

# JS(타입 검사·테스트·시각 테스트). 설치와 린트는 위 Rust 앞에서 했습니다.
step pnpm check
step pnpm test
if [ "$ci" = true ]; then
  printf '\n--ci 검사를 모두 통과했습니다.\n'
  exit 0
fi
# 화면 시각 테스트: 깨짐 검사(10개 크기, 2배 화면, 글자 배율 2), 구간 전환, 외부 요청 차단, 오브
# 위치는 실패로 봅니다.
# Chromium은 Playwright 캐시(chromium-1228)를 씁니다. 없으면 이 단계가 실패하고, 설치(playwright install)는
# 이 스크립트가 하지 않습니다. 결과 이미지는 app/test-results/visual/에 쌓이고 커밋하지 않습니다.
# 개발 서버 포트는 빈 포트를 골라 넘깁니다(같은 Mac에서 check.sh를 둘 이상 돌려도 부딪히지 않습니다).
# 직접 정하려면 PASSVAULT_VISUAL_PORT를 줍니다.
free_port() {
  node -e '
    const server = require("node:net").createServer().listen(0, "127.0.0.1", () => {
      console.log(server.address().port);
      server.close();
    });
  '
}
PASSVAULT_VISUAL_PORT=${PASSVAULT_VISUAL_PORT:-$(free_port)}
export PASSVAULT_VISUAL_PORT
step pnpm --filter @passvault/app test:visual
# 확장 팝업 시각 테스트: 360×520의 깨짐 검사(1배·2배·글자 배율 2). 포트는 앱과 같은
# 방식으로 빈 포트를 고릅니다. 직접 정하려면 PASSVAULT_EXT_VISUAL_PORT를 줍니다.
PASSVAULT_EXT_VISUAL_PORT=${PASSVAULT_EXT_VISUAL_PORT:-$(free_port)}
export PASSVAULT_EXT_VISUAL_PORT
step pnpm --filter @passvault/extension test:visual

printf '\n모든 검사를 통과했습니다.\n'
