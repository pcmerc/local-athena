#!/usr/bin/env bash
# Prints the next semver tag for HEAD, or nothing if no release is due.
#
#   scripts/next-version.sh [auto|patch|minor|major]
#
# With "auto" (the default) the bump comes from the commit messages since
# the last v* tag, Conventional Commits style:
#   "feat!:", "fix(x)!:" or a "BREAKING CHANGE:" footer  -> major (minor while 0.x)
#   "feat:" / "feat(scope):"                             -> minor
#   anything else                                        -> patch
# With "auto", nothing is printed when HEAD is already tagged, there are no
# new commits, or every new commit says [skip release]. A forced bump always
# prints a version, so a release can be re-cut as minor or major after the
# fact (the commit then carries both tags; the higher one counts).
set -euo pipefail

bump="${1:-auto}"
case "$bump" in auto|patch|minor|major) ;; *) echo "usage: $0 [auto|patch|minor|major]" >&2; exit 2 ;; esac

# The highest version tag on HEAD's history (not the nearest one, which is
# ambiguous when a commit carries two tags).
last="$(git tag --merged HEAD --list 'v[0-9]*.[0-9]*.[0-9]*' --sort=-v:refname | head -n1)"
if [[ -n "$last" ]]; then
  if [[ "$bump" == auto && "$(git rev-list -n1 "$last")" == "$(git rev-parse HEAD)" ]]; then
    exit 0 # already released
  fi
  range="$last..HEAD"
  version="${last#v}"
else
  range="HEAD"
  version="0.0.0"
fi

# Commit bodies, NUL-separated so multi-line messages stay together.
mapfile -d '' commits < <(git log --format='%B%x00' "$range")
releasable=0
level=0 # 0 patch, 1 minor, 2 major
for msg in "${commits[@]}"; do
  [[ -z "${msg//[$'\n\r\t ']/}" ]] && continue
  if [[ "$msg" == *"[skip release]"* ]]; then continue; fi
  releasable=1
  subject="${msg%%$'\n'*}"
  if [[ "$subject" =~ ^[a-zA-Z]+(\([^\)]*\))?!: ]] || [[ "$msg" =~ (^|$'\n')BREAKING[\ -]CHANGE: ]]; then
    level=2
  elif [[ "$subject" =~ ^feat(\([^\)]*\))?: ]] && (( level < 1 )); then
    level=1
  fi
done

if [[ "$bump" == auto ]]; then
  (( releasable )) || exit 0
  [[ -z "$last" ]] && (( level < 1 )) && level=1 # first release: v0.1.0
  bump=(patch minor major); bump="${bump[$level]}"
fi

IFS=. read -r major minor patch <<<"${version%%-*}"
if [[ "$bump" == major && "$major" == 0 ]]; then
  bump=minor # breaking changes before 1.0 bump the minor version
fi
case "$bump" in
  major) major=$((major + 1)); minor=0; patch=0 ;;
  minor) minor=$((minor + 1)); patch=0 ;;
  patch) patch=$((patch + 1)) ;;
esac
echo "v$major.$minor.$patch"
