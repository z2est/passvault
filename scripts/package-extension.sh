#!/usr/bin/env bash
# 크롬 웹 스토어에 올릴 확장 zip과 체크섬을 만듭니다.
#
# 사용
#   scripts/package-extension.sh
#
# HEAD 커밋을 임시 폴더의 새 git 작업 트리로 꺼내, 잠금 파일대로 새로 설치한 node_modules로 확장을 빌드합니다. 이
# 작업 트리의 무시된 파일(node_modules, dist)은 쓰지 않습니다. 꺼내는 방법은 scripts/release-macos.sh와 같으므로 한쪽을
# 고치면 다른 쪽도 고칩니다.
# 결과: target/release-extension/PassVault-extension-<버전>.zip과 .zip.sha256. 작업 트리에 커밋하지 않은 변경이 있으면
# 멈춥니다.
#
# zip의 manifest.json에는 key가 없습니다. 웹 스토어는 새 항목에 key가 든 매니페스트를 받지 않고, 항목 ID는 스토어가
# 정합니다. 압축 해제 로드용 extension/manifest.json의 key는 그대로 둡니다.
# 스토어에 올리는 일은 하지 않습니다(네트워크 없음). 사용자가 대시보드에서 손으로 올립니다.
set -euo pipefail

cd "$(dirname "$0")/.."

fail() {
  printf '%s\n' "$*" >&2
  exit 1
}

[ $# -eq 0 ] || fail '사용: scripts/package-extension.sh'

# 올릴 커밋을 사용자가 보고 있는지 확인하려고, 커밋하지 않은 변경(추적하지 않는 파일 포함)이 있으면 멈춥니다.
[ -z "$(git status --porcelain --untracked-files=all)" ] ||
  fail "커밋하지 않은 변경이 있습니다. 확장 zip은 HEAD 커밋에서 만듭니다.
$(git status --short --untracked-files=all)"
commit=$(git rev-parse --verify 'HEAD^{commit}')

repo=$(pwd -P)
out=$repo/target/release-extension
work=$(mktemp -d "${TMPDIR:-/tmp}/passvault-extension.XXXXXX")
work=$(cd "$work" && pwd -P)
src=$work/src
stage=$work/stage
# 끝날 때(실패 포함) 임시 작업 트리와 폴더를 지웁니다. 강제로 끊겨 남으면 git worktree prune으로 등록을 지웁니다.
cleanup() {
  cd "$repo"
  if [ -d "$src" ]; then
    git worktree remove --force "$src" 2>/dev/null || true
  fi
  rm -rf "${work:?}"
}
trap cleanup EXIT

# HEAD 커밋을 새 작업 트리로 꺼냅니다. 저장소 밖 git 설정(훅, 전역 속성, 줄 끝 변환)이 파일을 바꾸지 못하게 하고,
# 필터·변환 속성이 붙은 파일이 있으면 멈춥니다(release-macos.sh와 같음).
printf '\n==> 커밋 %s를 새 작업 트리로 꺼냄 (%s)\n' "$commit" "$src"
info_attributes=$(git rev-parse --path-format=absolute --git-common-dir)/info/attributes
[ ! -e "$info_attributes" ] || fail "$info_attributes가 있습니다. 꺼내는 파일에 필터나 변환을 붙일 수 있어 멈춥니다."
git -c core.hooksPath=/dev/null -c core.attributesFile=/dev/null -c core.autocrlf=false \
  worktree add --quiet --detach "$src" "$commit"
cd "$src"
attrs=$(git ls-files -z |
  git -c core.attributesFile=/dev/null check-attr --stdin -z filter ident working-tree-encoding eol |
  tr '\0' '\n' | paste - - - | awk -F '\t' '$3 != "unspecified"')
[ -z "$attrs" ] || fail "필터나 변환 속성이 붙은 파일이 있습니다. 확장 zip은 커밋 내용 그대로 꺼내야 합니다.
$attrs"

# 확장과 그 작업 공간 의존(ui)만 설치합니다. 앱·검사 도구(Tauri CLI, eslint, Playwright 등)는 빌드에 쓰지 않습니다.
printf '\n==> pnpm install --frozen-lockfile --ignore-scripts (확장과 의존만)\n'
nodeenv=(env -i "HOME=$HOME" "PATH=$PATH" "TMPDIR=${TMPDIR:-/tmp}" "LANG=${LANG:-en_US.UTF-8}")
"${nodeenv[@]}" pnpm install --frozen-lockfile --ignore-scripts --prefer-offline --filter '@passvault/extension...'

printf '\n==> 확장 빌드\n'
"${nodeenv[@]}" pnpm --filter @passvault/extension build

# dist를 따로 옮겨 key를 뺀 매니페스트를 쓰고, 넣을 파일만 있는지 봅니다. 버전을 받아 파일 이름에 씁니다.
printf '\n==> 매니페스트와 파일 확인\n'
cp -R extension/dist "$stage"
version=$(node scripts/prepare-extension-package.mjs "$stage" extension/manifest.json)

name=PassVault-extension-$version
zip=$out/$name.zip
rm -rf "$out"
mkdir -p "$out"

# 같은 커밋이면 같은 zip이 나오도록 시각·권한을 고정하고 이름순으로 넣습니다. zip은 시각을 그 시간대로 적으므로 UTC로
# 부릅니다. -X는 소유자·확장 시각 같은 추가 필드를 빼고, -D는 폴더 항목을 넣지 않습니다.
printf '\n==> zip 만들기 (%s)\n' "$zip"
cd "$stage"
find . -type f -exec chmod 0644 {} +
find . -exec env TZ=UTC touch -h -t 198001010000 {} +
find . -type f | LC_ALL=C sort | sed 's|^\./||' | TZ=UTC /usr/bin/zip -X -D -q "$zip" -@
cd "$repo"

printf '\n==> zip 안의 파일\n'
/usr/bin/zipinfo -l "$zip" | sed '1,2d'

printf '\n==> SHA-256 체크섬\n'
(cd "$out" && /usr/bin/shasum -a 256 "$name.zip" >"$name.zip.sha256" && /usr/bin/shasum -a 256 -c "$name.zip.sha256")
cat "$out/$name.zip.sha256"

printf '\n커밋 %s에서 %s를 만들었습니다. zip의 매니페스트에는 key가 없습니다.\n' "$commit" "$zip"
