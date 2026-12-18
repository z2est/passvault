#!/usr/bin/env bash
# 이 Mac에서 Apple Silicon 앱(.app)을 빌드하고 서명 설정을 확인합니다.
# 서명은 ad-hoc(-)과 Hardened Runtime입니다. Developer ID 서명, 공증, .dmg는 scripts/release-macos.sh가 이 스크립트
# 뒤에 합니다.
# 크롬 확장의 호스트(passvault-host)도 빌드해 번들의 Contents/MacOS에 넣고, 식별자 com.passvault.host로 따로
# 서명한 뒤 앱을 다시 서명합니다. Tauri의 bundle.externalBin은 쓰지 않습니다. 그 설정은 앱
# 크레이트의 모든 빌드(check.sh, tauri dev)가 미리 빌드한 호스트 파일을 요구하고, 호스트 식별자를 정하지 못합니다.
# 결과: target/aarch64-apple-darwin/release/bundle/macos/PassVault.app. 설치(/Applications로 옮기기)는 하지 않습니다.
# 사용: scripts/build-macos.sh (인자 없음)
set -euo pipefail

cd "$(dirname "$0")/.."

fail() {
  printf '%s\n' "$*" >&2
  exit 1
}

# 기능 플래그와 cargo·Tauri 설정을 바꾸는 인자는 받지 않습니다(test-params, 서명 설정을 명령줄로 켜는 길).
[ $# -eq 0 ] || fail '인자를 받지 않습니다. 사용: scripts/build-macos.sh'
[ "$(uname -s)" = Darwin ] || fail 'macOS에서만 돌립니다.'

target=aarch64-apple-darwin
app=target/$target/release/bundle/macos/PassVault.app

# cargo와 Tauri는 정해 둔 환경변수만 넘겨 돌립니다(env -i 허용 목록). 다른 변수는 빌드를 바꿀 수 있습니다.
# - RUSTFLAGS·CARGO_*: --cfg 'feature="test-params"'로 기능을 켜거나 릴리스 프로필을 바꿉니다.
# - TAURI_CONFIG: tauri.conf.json 위에 설정(bundle.macOS 포함)을 덮습니다.
# - APPLE_*: 인증서를 키체인에 넣거나(APPLE_CERTIFICATE) ad-hoc 서명을 바꾸거나 공증을 올립니다.
# cargo 설정 파일(저장소 밖의 ~/.cargo/config.toml 등)은 env -i로 막히지 않아 다음 빈 값으로 덮습니다. 환경변수는
# 모든 설정 파일보다 앞섭니다. CARGO_ENCODED_RUSTFLAGS가 비어 있으면 cargo는 RUSTFLAGS와 설정 파일의
# build.rustflags·target.*.rustflags를 읽지 않고, 빈 RUSTC_WRAPPER·RUSTC_WORKSPACE_WRAPPER는 설정의 wrapper를
# 끕니다. 저장소 안 cargo 설정 파일은 check-entitlements.mjs repo가 거부합니다.
# 툴체인은 rust-toolchain.toml의 channel로 고정합니다. env -i가 RUSTUP_TOOLCHAIN을 지우면 rustup은 디렉터리
# 재정의(rustup override, ~/.rustup/settings.toml)를 rust-toolchain.toml보다 먼저 따르고, 재정의는 rustup
# toolchain link로 이은 임의의 툴체인을 가리킬 수 있습니다.
toolchain=$(sed -nE 's/^channel = "([0-9]+\.[0-9]+\.[0-9]+)"$/\1/p' rust-toolchain.toml)
[ -n "$toolchain" ] || fail 'rust-toolchain.toml에서 channel = "x.y.z"를 찾지 못했습니다.'
clean=(env -i "HOME=$HOME" "PATH=$PATH" "TMPDIR=${TMPDIR:-/tmp}" "LANG=${LANG:-en_US.UTF-8}"
  "RUSTUP_TOOLCHAIN=$toolchain" CARGO_ENCODED_RUSTFLAGS= RUSTC_WRAPPER= RUSTC_WORKSPACE_WRAPPER=)
# 서명 도구는 macOS 기본 경로와 정해 둔 환경으로 부릅니다. codesign은 CODESIGN_ALLOCATE가 가리키는
# codesign_allocate로 실행 파일을 다시 씁니다(release-macos.sh와 같음).
sys=(env -i "HOME=$HOME" PATH=/usr/bin:/bin:/usr/sbin:/sbin "TMPDIR=${TMPDIR:-/tmp}")

printf '\n==> 저장소의 Tauri 설정, entitlement 파일, cargo 설정 파일\n'
node scripts/check-entitlements.mjs repo

# 저장소 밖 cargo 설정 파일도 거부합니다. 위 빈 값은 rustflags와 wrapper만 덮고, [profile]·linker·[patch]·
# build.rustc는 덮지 못합니다. 예를 들어 [profile.release.package.passvault-app]의 debug-assertions = true는
# CARGO_PROFILE_RELEASE_* 환경변수보다도 앞서, 릴리스 앱에 개발자 도구와 개발 서버 출처를 켭니다(window.rs).
# cargo는 작업 폴더(app/src-tauri)와 그 위 모든 폴더, CARGO_HOME(env -i라 ~/.cargo)의
# .cargo/config(.toml)을 읽습니다. 저장소 안 자리는 위 repo 검사도 봅니다. cargo는 실제 경로(getcwd)의 조상을
# 거슬러 오르므로 심볼릭 링크를 푼 경로(pwd -P)에서 시작합니다.
printf '\n==> cargo 설정 파일 없음(작업 폴더 위 모든 폴더와 ~/.cargo)\n'
cargo_configs=()
dir=$(cd app/src-tauri && pwd -P)
while :; do
  for name in config config.toml; do
    [ ! -e "$dir/.cargo/$name" ] || cargo_configs+=("$dir/.cargo/$name")
  done
  [ "$dir" != / ] || break
  dir=$(dirname "$dir")
done
# 저장소가 홈 폴더 밖에 있으면 위 반복이 ~/.cargo를 지나지 않습니다.
home=$(cd "$HOME" && pwd -P)
case $(pwd -P)/ in
  "$home"/*) ;;
  *)
    for name in config config.toml; do
      [ ! -e "$home/.cargo/$name" ] || cargo_configs+=("$home/.cargo/$name")
    done
    ;;
esac
[ ${#cargo_configs[@]} -eq 0 ] || fail "cargo 설정 파일이 있으면 빌드하지 않습니다. 릴리스 빌드를 바꿀 수 있습니다.
빌드하는 동안 다른 곳으로 옮겨 두십시오.
$(printf '%s\n' "${cargo_configs[@]}")"
echo '없음'

printf '\n==> 툴체인 (rust-toolchain.toml: %s)\n' "$toolchain"
rustc_version=$("${clean[@]}" rustc -vV)
printf '%s\n' "$rustc_version"
grep -qx "release: $toolchain" <<<"$rustc_version" || fail "rustc 판이 $toolchain이 아닙니다."

# Tauri는 앱(app/src-tauri)만 빌드합니다. 그 그래프(dev 의존 제외)에서 passvault-core의 test-params가 꺼져
# 있어야 합니다. check.sh는 모든 대상·기능의 넓은 그래프를 보고, 여기서는 이 빌드의 그래프를
# 봅니다. 출력 형식이 바뀌어 검색이 헛돌지 않도록 passvault-core의 기능 줄이 하나 이상 보이는지도 확인합니다.
printf '\n==> 앱 릴리스 그래프에서 passvault-core의 test-params 꺼짐\n'
core_features=$("${clean[@]}" cargo tree -p passvault-app -e features,no-dev --target "$target" --locked \
  -i passvault-core --prefix none)
grep -q '^passvault-core feature ' <<<"$core_features" ||
  fail "cargo tree 출력에서 passvault-core의 기능 줄을 찾지 못했습니다.
$core_features"
if grep -q '^passvault-core feature "test-params"' <<<"$core_features"; then
  fail "앱의 릴리스 그래프에서 passvault-core의 test-params가 켜집니다.
$core_features"
fi
grep '^passvault-core feature ' <<<"$core_features" | sort -u

# 호스트는 볼트를 열지 않고 core에 의존하지 않습니다. 앱과 같은 릴리스 프로필(lto, panic=abort,
# strip)과 같은 cargo 환경으로, 긴 앱 빌드보다 먼저 빌드합니다.
printf '\n==> 호스트 빌드 (passvault-host, %s)\n' "$target"
"${clean[@]}" cargo build -p passvault-host --bin passvault-host --release --target "$target" --locked
host_bin=target/$target/release/passvault-host
[ -f "$host_bin" ] || fail "$host_bin이 없습니다."

printf '\n==> pnpm tauri build (%s, .app)\n' "$target"
rm -rf "$app"
# -- 뒤는 cargo 인자입니다. Cargo.lock을 고치지 않고 위에서 본 그래프 그대로 빌드합니다.
"${clean[@]}" pnpm tauri build --ci --target "$target" --bundles app -- --locked
[ -d "$app" ] || fail "$app이 없습니다."

# 호스트를 번들에 넣고 안쪽부터 ad-hoc으로 서명합니다. 앱 번들의 서명은 Contents/MacOS의 다른 실행 파일을 봉인에
# 넣으므로, 호스트를 넣은 뒤 앱을 다시 서명합니다. 둘 다 Hardened Runtime과 같은 빈 entitlement입니다.
host_id=$(node scripts/check-entitlements.mjs identity HOST_IDENTIFIER)
printf '\n==> 호스트 넣기와 ad-hoc 다시 서명 (%s)\n' "$host_id"
/usr/bin/install -m 0755 "$host_bin" "$app/Contents/MacOS/passvault-host"
sign=("${sys[@]}" /usr/bin/codesign --force --options runtime --entitlements app/src-tauri/entitlements.plist
  --sign -)
"${sign[@]}" --identifier "$host_id" "$app/Contents/MacOS/passvault-host"
"${sign[@]}" "$app"

scripts/verify-macos-app.sh "$app" adhoc

printf '\n%s를 만들었습니다.\n' "$app"
