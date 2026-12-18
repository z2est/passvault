#!/usr/bin/env bash
# Mac 배포 파일(.dmg)과 체크섬을 만듭니다.
#
# 사용
#   scripts/release-macos.sh 'Developer ID Application: 이름 (팀ID)' <키체인 프로필>
#     배포용. 앱과 .dmg를 Developer ID로 서명하고 공증·스테이플한 뒤 확인합니다. 키체인 프로필은 사용자가
#     `xcrun notarytool store-credentials`로 미리 만듭니다. 이 스크립트는 인증서와 암호를 읽거나 적지 않습니다.
#   scripts/release-macos.sh --adhoc
#     확인용. scripts/build-macos.sh의 ad-hoc 서명 그대로 .dmg와 체크섬을 만듭니다. 다른 Mac에서는 열리지 않으므로
#     배포하지 않습니다(파일 이름에 -adhoc).
#
# HEAD 커밋을 임시 폴더의 새 git 작업 트리로 꺼내, 잠금 파일대로 새로 설치한 node_modules와 빈 target/으로
# 빌드합니다. 이 작업 트리의 무시된 파일(node_modules, target, dist)은 쓰지 않습니다. 끝나면 임시 작업 트리를 지웁니다.
# 결과: target/release-macos/PassVault-<버전>-arm64.dmg와 .sha256. 작업 트리에 커밋하지 않은 변경이 있으면 멈춥니다.
# 서명·공증에 쓰는 도구는 macOS 기본 도구(codesign, hdiutil, xcrun notarytool·stapler, spctl, shasum)뿐입니다.
set -euo pipefail

cd "$(dirname "$0")/.."

fail() {
  printf '%s\n' "$*" >&2
  exit 1
}

usage="사용: scripts/release-macos.sh 'Developer ID Application: 이름 (팀ID)' <키체인 프로필>
      scripts/release-macos.sh --adhoc"
[ "$(uname -s)" = Darwin ] || fail 'macOS에서만 돌립니다.'
# devid가 참이면 Developer ID로 서명하고 공증합니다. 거짓(--adhoc)이면 build-macos.sh의 ad-hoc 서명 그대로 둡니다.
if [ $# -eq 1 ] && [ "$1" = --adhoc ]; then
  devid=false
  signer=adhoc
elif [ $# -eq 2 ] && [ -n "$2" ]; then
  devid=true
  signer=$1
  profile=$2
else
  fail "$usage"
fi

# 서명·공증·.dmg 도구는 정해 둔 환경으로 부릅니다. codesign은 CODESIGN_ALLOCATE가 가리키는 codesign_allocate로
# 실행 파일을 다시 쓰고, xcrun은 DEVELOPER_DIR·TOOLCHAINS를 따르기 때문입니다. 빌드는
# build-macos.sh가 같은 방식(env -i)으로 돌립니다.
sys=(env -i "HOME=$HOME" PATH=/usr/bin:/bin:/usr/sbin:/sbin "TMPDIR=${TMPDIR:-/tmp}")

# 사용자가 배포할 커밋을 보고 있는지 확인하려고, 커밋하지 않은 변경(추적하지 않는 파일 포함)이 있으면 멈춥니다.
[ -z "$(git status --porcelain --untracked-files=all)" ] ||
  fail "커밋하지 않은 변경이 있습니다. 배포 파일은 HEAD 커밋에서 만듭니다.
$(git status --short --untracked-files=all)"
commit=$(git rev-parse --verify 'HEAD^{commit}')

# 긴 빌드 전에 서명 준비를 봅니다. 인증서 이름만 보고 인증서나 키를 읽지 않습니다.
if $devid; then
  [[ $signer =~ ^Developer\ ID\ Application:\ .+\ \(([A-Z0-9]{10})\)$ ]] ||
    fail "인증서 이름은 'Developer ID Application: 이름 (팀ID)' 꼴입니다: $signer
$usage"
  team=${BASH_REMATCH[1]}
  # 받는 사람은 설치 전에 서명의 팀 ID를 README.md에 고정한 값과 비교합니다. 다른 팀의 인증서로 서명하면
  # 공증과 Gatekeeper는 통과해도 받는 사람마다 설치를 거부하게 되므로, 서명 전에 같은 값인지 봅니다.
  guide='README.md'
  pinned=$(sed -nE 's/^- \*\*Signing Team ID\*\*: `([A-Z0-9]{10})`.*/\1/p' "$guide")
  [ -n "$pinned" ] || fail "$guide의 \"Signing Team ID\" 줄에 팀 ID(10자)가 없습니다. 첫 배포 전에 그 줄에 적고
커밋합니다."
  [ "$team" = "$pinned" ] || fail "인증서의 팀 ID($team)가 $guide에 고정한 팀 ID($pinned)와 다릅니다."
  # 앱과 호스트가 서로에게 요구하는 팀 ID(crates/host/src/identity.rs의 TEAM_ID)도 같은 고정값이어야 합니다.
  # 그 대조는 build-macos.sh가 부르는 check-entitlements.mjs repo가 합니다.
  if ! "${sys[@]}" /usr/bin/security find-identity -v -p codesigning | grep -qF "\"$signer\""; then
    fail "키체인에서 서명 인증서 \"$signer\"를 찾지 못했습니다.
- 이 Mac의 로그인 키체인에 Developer ID Application 인증서와 개인 키가 있어야 합니다.
- 있는 인증서 이름은 'security find-identity -v -p codesigning'으로 봅니다.
- Apple Developer 계정에서 Developer ID Application 인증서를 만들어 이 키체인에 넣습니다."
  fi
  # 프로필이 없거나 암호가 틀리면 여기서 멈춥니다(Apple 공증 서비스에 접속).
  "${sys[@]}" /usr/bin/xcrun notarytool history --keychain-profile "$profile" >/dev/null ||
    fail "키체인 프로필 \"$profile\"로 공증 서비스에 접속하지 못했습니다.
- 'xcrun notarytool store-credentials \"$profile\"'로 프로필을 먼저 만듭니다.
- 앱 전용 암호와 팀 ID를 확인합니다."
fi

repo=$(pwd -P)
out=$repo/target/release-macos
work=$(mktemp -d "${TMPDIR:-/tmp}/passvault-release.XXXXXX")
work=$(cd "$work" && pwd -P)
src=$work/src
mnt=$work/mnt
# 끝날 때(실패 포함) 붙인 .dmg를 떼고, 임시 작업 트리와 폴더를 지웁니다. 강제로 끊겨 남으면 git worktree prune으로
# 등록을 지웁니다.
cleanup() {
  cd "$repo"
  if [ -d "$mnt" ]; then
    "${sys[@]}" /usr/bin/hdiutil detach -quiet "$mnt" 2>/dev/null || true
  fi
  if [ -d "$src" ]; then
    git worktree remove --force "$src" 2>/dev/null || true
  fi
  rm -rf "${work:?}"
}
trap cleanup EXIT

# HEAD 커밋을 새 작업 트리로 꺼내 그 안에서 빌드합니다. 이 작업 트리의 무시된 파일(손으로 고친 node_modules,
# 이전 target/의 산출물)이 빌드에 들어가지 않고, 빌드 중에 이 작업 트리의 체크아웃이 바뀌어도 상관없습니다.
# JS 의존성은 잠금 파일대로 설치 스크립트 없이 새로 깝니다(pnpm 저장소에서 연결).
# 꺼낼 때 저장소 밖 git 설정이 파일을 바꾸지 못하게 합니다. post-checkout 훅은
# core.hooksPath=/dev/null로 끄고, 전역 속성 파일과 줄 끝 변환도 끕니다. 저장소의 info/attributes와 각 파일의
# 속성으로 붙는 필터(smudge)·ident·인코딩·줄 끝 변환은 꺼낸 뒤 확인해 하나라도 있으면 멈춥니다.
printf '\n==> 커밋 %s를 새 작업 트리로 꺼냄 (%s)\n' "$commit" "$src"
info_attributes=$(git rev-parse --path-format=absolute --git-common-dir)/info/attributes
[ ! -e "$info_attributes" ] || fail "$info_attributes가 있습니다. 꺼내는 파일에 필터나 변환을 붙일 수 있어 멈춥니다."
git -c core.hooksPath=/dev/null -c core.attributesFile=/dev/null -c core.autocrlf=false \
  worktree add --quiet --detach "$src" "$commit"
cd "$src"
# 경로는 NUL로 넘깁니다. 줄 단위로 넘기면 한글 파일 이름이 따옴표로 감싸여 속성 패턴과 맞지 않습니다.
attrs=$(git ls-files -z |
  git -c core.attributesFile=/dev/null check-attr --stdin -z filter ident working-tree-encoding eol |
  tr '\0' '\n' | paste - - - | awk -F '\t' '$3 != "unspecified"')
[ -z "$attrs" ] || fail "필터나 변환 속성이 붙은 파일이 있습니다. 배포 빌드는 커밋 내용 그대로 꺼내야 합니다.
$attrs"
printf '\n==> pnpm install --frozen-lockfile --ignore-scripts\n'
env -i "HOME=$HOME" "PATH=$PATH" "TMPDIR=${TMPDIR:-/tmp}" "LANG=${LANG:-en_US.UTF-8}" \
  pnpm install --frozen-lockfile --ignore-scripts --prefer-offline
scripts/build-macos.sh

app=$src/target/aarch64-apple-darwin/release/bundle/macos/PassVault.app
version=$(/usr/bin/plutil -extract CFBundleShortVersionString raw "$app/Contents/Info.plist")
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "앱 버전이 x.y.z가 아닙니다: $version"
name=PassVault-$version-arm64
$devid || name=$name-adhoc
dmg=$out/$name.dmg
rm -rf "$out"
mkdir -p "$out"

# .dmg를 만듭니다(앱과 /Applications 바로가기). 볼륨 이름에 버전을 넣습니다.
make_dmg() {
  local root=$work/dmg-root
  rm -rf "$root"
  mkdir "$root"
  cp -R "$app" "$root/"
  ln -s /Applications "$root/Applications"
  "${sys[@]}" /usr/bin/hdiutil create -quiet -volname "PassVault $version" -srcfolder "$root" -fs HFS+ \
    -format UDZO -ov "$1"
  rm -rf "$root"
}

sign_dmg() {
  "${sys[@]}" /usr/bin/codesign --force --timestamp --sign "$signer" "$1"
  "${sys[@]}" /usr/bin/codesign --verify --strict --verbose=2 "$1"
}

# 공증에 올리고 끝날 때까지 기다립니다. notarytool은 거절(Invalid)에도 0으로 끝나므로 상태를 읽어 봅니다.
notarize() {
  local result status id
  result=$("${sys[@]}" /usr/bin/xcrun notarytool submit "$1" --keychain-profile "$profile" --wait \
    --timeout 2h --output-format json) || fail "공증 제출이 실패했습니다.
$result"
  status=$(/usr/bin/plutil -extract status raw -o - - <<<"$result")
  id=$(/usr/bin/plutil -extract id raw -o - - <<<"$result")
  printf '공증 %s: %s\n' "$id" "$status"
  [ "$status" = Accepted ] || fail "공증이 통과하지 못했습니다($status). 이유:
xcrun notarytool log $id --keychain-profile \"$profile\""
}

staple() {
  "${sys[@]}" /usr/bin/xcrun stapler staple "$1"
  "${sys[@]}" /usr/bin/xcrun stapler validate "$1"
}

# Gatekeeper가 받아들이고 공증된 Developer ID로 보는지 확인합니다. 인자는 spctl --assess의 종류 옵션과 경로입니다.
gatekeeper() {
  local result
  result=$("${sys[@]}" /usr/sbin/spctl --assess --verbose=4 "$@" 2>&1) || fail "Gatekeeper가 거부했습니다.
$result"
  printf '%s\n' "$result"
  grep -q 'source=Notarized Developer ID' <<<"$result" ||
    fail "공증된 Developer ID로 확인되지 않았습니다: ${*: -1}"
}

if $devid; then
  # 앱 안쪽부터 서명합니다. 실행 코드는 Contents/MacOS의 앱 실행 파일과 호스트뿐입니다(다른 자리의 Mach-O와 다른
  # 파일은 verify-macos-app.sh가 거부). 호스트는 식별자를 정해 먼저 서명하고, 앱을 서명합니다.
  printf '\n==> Developer ID 서명\n'
  host_id=$(node scripts/check-entitlements.mjs identity HOST_IDENTIFIER)
  sign=("${sys[@]}" /usr/bin/codesign --force --options runtime --timestamp
    --entitlements app/src-tauri/entitlements.plist --sign "$signer")
  "${sign[@]}" --identifier "$host_id" "$app/Contents/MacOS/passvault-host"
  "${sign[@]}" "$app"
  scripts/verify-macos-app.sh "$app" "$signer"

  # 앱 자체에 공증 표(ticket)를 붙여, .dmg에서 꺼낸 앱도 오프라인 첫 실행에서 확인되게 합니다. 공증에는 임시
  # .dmg로 올리고, 받은 표를 앱에 붙인 뒤 배포할 .dmg를 다시 만들어 한 번 더 공증합니다.
  printf '\n==> 앱 공증과 스테이플\n'
  make_dmg "$work/notarize-app.dmg"
  sign_dmg "$work/notarize-app.dmg"
  notarize "$work/notarize-app.dmg"
  rm -f "$work/notarize-app.dmg"
  staple "$app"
fi

printf '\n==> .dmg 만들기 (%s)\n' "$dmg"
make_dmg "$dmg"
if $devid; then
  sign_dmg "$dmg"
  printf '\n==> .dmg 공증과 스테이플\n'
  notarize "$dmg"
  staple "$dmg"
fi

# 만든 .dmg를 읽기 전용으로 붙여 안의 앱을 다시 확인합니다. 배포 파일 그대로의 서명을 봅니다.
printf '\n==> .dmg 안의 앱 확인\n'
"${sys[@]}" /usr/bin/hdiutil verify -quiet "$dmg"
mkdir "$mnt"
"${sys[@]}" /usr/bin/hdiutil attach -quiet -nobrowse -readonly -noautoopen -mountpoint "$mnt" "$dmg"
listing=$(cd "$mnt" && find . -mindepth 1 -maxdepth 1 ! -name '.*' | sort)
[ "$listing" = $'./Applications\n./PassVault.app' ] || fail ".dmg에 앱과 Applications 바로가기 말고 다른 것이 있습니다.
$listing"
[ "$(readlink "$mnt/Applications")" = /Applications ] || fail '.dmg의 Applications 바로가기가 /Applications가 아닙니다.'
scripts/verify-macos-app.sh "$mnt/PassVault.app" "$signer"
if $devid; then
  printf '\n==> Gatekeeper(spctl)\n'
  "${sys[@]}" /usr/bin/xcrun stapler validate "$mnt/PassVault.app"
  gatekeeper --type execute "$mnt/PassVault.app"
  gatekeeper --type open --context context:primary-signature "$dmg"
  printf '\n팀 ID: %s (README.md에 고정한 값과 같음)\n' "$team"
fi

printf '\n==> SHA-256 체크섬\n'
(cd "$out" && /usr/bin/shasum -a 256 "$name.dmg" >"$name.dmg.sha256" && /usr/bin/shasum -a 256 -c "$name.dmg.sha256")
cat "$out/$name.dmg.sha256"

printf '\n커밋 %s에서 %s를 만들었습니다.\n' "$commit" "$dmg"
$devid || echo 'ad-hoc 서명이라 다른 Mac에서는 열리지 않습니다. 배포하지 않습니다.'
