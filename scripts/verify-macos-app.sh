#!/usr/bin/env bash
# 빌드한 macOS 앱(.app)의 서명 설정을 확인합니다. scripts/build-macos.sh와 scripts/release-macos.sh가
# 부릅니다. 하나라도 어긋나면 이유를 적고 1로 끝납니다.
# 사용: scripts/verify-macos-app.sh <앱 경로> adhoc
#       scripts/verify-macos-app.sh <앱 경로> 'Developer ID Application: 이름 (팀ID)'
set -euo pipefail

fail() {
  printf '%s\n' "$*" >&2
  exit 1
}

[ $# -eq 2 ] || fail "사용: $0 <앱 경로> adhoc|'Developer ID Application: 이름 (팀ID)'"
app=$1
signer=$2
[ -d "$app" ] || fail "$app이 없습니다."
root=$(cd "$(dirname "$0")/.." && pwd)

if [ "$signer" != adhoc ]; then
  team=$(sed -nE 's/^Developer ID Application: .+ \(([A-Z0-9]{10})\)$/\1/p' <<<"$signer")
  [ -n "$team" ] || fail "서명자는 adhoc이거나 'Developer ID Application: 이름 (팀ID)'입니다: $signer"
fi

# 이 스크립트가 서명을 확인하는 자리는 Contents/MacOS의 실행 파일(앱과 호스트)뿐입니다. 다른 자리에 중첩 코드(프레임워크, 도우미
# 앱, 플러그인)가 생기면 서명 순서(scripts/release-macos.sh)와 이 확인을 함께 고칩니다.
for dir in Frameworks PlugIns Helpers XPCServices Library; do
  [ ! -e "$app/Contents/$dir" ] || fail "$app/Contents/$dir가 있습니다. 서명과 확인 대상을 먼저 정합니다."
done
# 이름을 정한 자리 밖(Contents/Resources 등)에 든 Mach-O도 찾습니다. 번들 서명은 그것을 코드가 아닌 리소스로
# 봉인하므로 --deep --strict가 통과하고, 아래 반복도 Contents/MacOS만 봅니다. 파일 머리 4바이트가
# Mach-O(feedface·feedfacf, 양쪽 바이트 순서)나 유니버설(cafebabe·cafebabf)이면 실패입니다.
while IFS= read -r -d '' file; do
  case $(/usr/bin/od -An -tx1 -N4 "$file" | tr -d ' \n') in
    feedface | feedfacf | cefaedfe | cffaedfe | cafebabe | cafebabf | bebafeca | bfbafeca)
      fail "$file은 Mach-O입니다. 실행 코드는 Contents/MacOS에만 둡니다."
      ;;
  esac
done < <(find "$app" -type f ! -path "$app/Contents/MacOS/*" -print0)

# 확인 도구는 macOS 기본 경로로 부릅니다. PATH 앞쪽의 다른 판이 확인을 바꾸지 않게 합니다.
exe_name=$(/usr/bin/plutil -extract CFBundleExecutable raw "$app/Contents/Info.plist")
exe="$app/Contents/MacOS/$exe_name"
host="$app/Contents/MacOS/passvault-host"

# 앱과 호스트가 서로에게 요구하는 서명 식별자를 crates/host/src/identity.rs에서 읽습니다.
const_of() {
  node "$root/scripts/check-entitlements.mjs" identity "$1"
}
app_exe=$(const_of APP_EXECUTABLE)
# 호스트는 같은 폴더의 앱 실행 파일을 이름으로 찾습니다(ad-hoc 빌드의 cdhash 고정).
[ "$exe_name" = "$app_exe" ] || fail "앱 실행 파일 이름($exe_name)이 APP_EXECUTABLE($app_exe)과 다릅니다."

# Contents/MacOS에는 앱 실행 파일과 호스트 둘만 둡니다. 다른 파일이 생기면 서명 순서(release-macos.sh)와 이
# 확인을 함께 고칩니다.
listing=$(cd "$app/Contents/MacOS" && /usr/bin/find . -mindepth 1 | LC_ALL=C sort)
expected_listing=$(printf './%s\n' "$exe_name" passvault-host | LC_ALL=C sort)
[ "$listing" = "$expected_listing" ] || fail "$app/Contents/MacOS에는 $exe_name과 passvault-host만 둡니다.
$listing"
for file in "$exe" "$host"; do
  [ -f "$file" ] && [ ! -L "$file" ] || fail "$file이 일반 파일이 아닙니다."
done

# 끝에서 끝까지 테스트 빌드의 호스트(e2e-home 기능, 홈 폴더를 환경변수에서 받음)는 배포하지 않습니다. 그 기능이 켜진
# 바이너리에만 있는 환경변수 이름으로 확인합니다.
if /usr/bin/grep -q PASSVAULT_E2E_HOME "$host"; then
  fail "$host가 끝에서 끝까지 테스트 빌드(e2e-home)입니다."
fi

printf '\n==> 서명 확인 (%s)\n' "$app"
/usr/bin/codesign --verify --strict --deep --verbose=2 "$app"

# 앱 안의 실행 파일마다 Hardened Runtime(runtime 플래그), 서명자, 허용 목록 안의 entitlement를 봅니다.
# 실행 파일이 더해지면(호스트 바이너리 등) 따로 서명되어도 각각 봅니다.
while IFS= read -r -d '' file; do
  name=${file#"$app"/}
  info=$(/usr/bin/codesign --display --verbose=4 "$file" 2>&1)
  flags=$(grep -o 'flags=0x[0-9a-f]*([^)]*)' <<<"$info" | head -n 1)
  printf '%s: %s\n' "$name" "$flags"
  grep -q '[(,]runtime[,)]' <<<"$flags" || fail "$file에 Hardened Runtime이 없습니다."
  if [ "$file" = "$host" ]; then id_name=HOST_IDENTIFIER; else id_name=APP_IDENTIFIER; fi
  id=$(const_of "$id_name")
  grep -qxF "Identifier=$id" <<<"$info" || fail "$file의 서명 식별자가 $id가 아닙니다.
$(grep '^Identifier=' <<<"$info")"
  echo "Identifier=$id"
  if [ "$signer" = adhoc ]; then
    grep -qx 'Signature=adhoc' <<<"$info" || fail "$file이 ad-hoc 서명이 아닙니다."
    echo 'Signature=adhoc'
  else
    # 인증서 사슬이 Apple의 Developer ID 사슬인지 봅니다. 같은 이름의 자체 서명 인증서로 서명하면 사슬이 다릅니다.
    chain=$(grep '^Authority=' <<<"$info" || true)
    expected="Authority=$signer
Authority=Developer ID Certification Authority
Authority=Apple Root CA"
    [ "$chain" = "$expected" ] || fail "$file의 인증서 사슬이 다릅니다.
기대:
$expected
실제:
$chain"
    grep -qx "TeamIdentifier=$team" <<<"$info" || fail "$file의 팀 ID가 $team이 아닙니다."
    # 공증은 보안 타임스탬프(--timestamp)를 요구합니다. 없으면 Timestamp 대신 Signed Time 줄이 나옵니다.
    grep -q '^Timestamp=' <<<"$info" || fail "$file에 보안 타임스탬프가 없습니다."
    printf '%s\n' "$chain" "TeamIdentifier=$team" "$(grep '^Timestamp=' <<<"$info")"
    # 앱과 호스트가 실행 중에 서로에게 요구하는 조건(Developer ID 인증서, 팀 ID, 식별자)을
    # 이 파일이 실제로 만족하는지 봅니다.
    requirement=$(node "$root/scripts/check-entitlements.mjs" identity requirement "$id_name")
    /usr/bin/codesign --verify -R "=$requirement" "$file" || fail "$file이 실행 중 요구 조건을 만족하지 않습니다.
$requirement"
    echo '실행 중 요구 조건 만족'
  fi
  entitlements=$(/usr/bin/codesign --display --entitlements - --xml "$file" 2>/dev/null)
  if [ -n "$entitlements" ]; then
    printf '%s\n' "$entitlements"
    node "$root/scripts/check-entitlements.mjs" plist - <<<"$entitlements"
  else
    echo '서명에 entitlement가 없습니다.'
  fi
done < <(find "$app/Contents/MacOS" -type f -print0)

# 앱(process_guard.rs)과 호스트(macos.rs) 모두 빌드 종류와 관계없이 PT_DENY_ATTACH를 겁니다. 릴리스 실행
# 파일에 ptrace 호출이 남아 있는지 동적 기호로 봅니다(strip은 가져오는 기호를 지우지 않습니다).
for file in "$exe" "$host"; do
  printf '\n==> 실행 파일 %s\n' "${file#"$app"/}"
  archs=$(/usr/bin/lipo -archs "$file")
  printf '아키텍처: %s\n' "$archs"
  [ "$archs" = arm64 ] || fail "$file의 아키텍처가 arm64 하나가 아닙니다."
  /usr/bin/nm -u "$file" | grep -qx '_ptrace' || fail "$file에 ptrace 호출이 없습니다(PT_DENY_ATTACH)."
  echo 'ptrace 호출 있음(PT_DENY_ATTACH)'
done
