#!/usr/bin/env bash
# Runs every test, as go test ./... does, but those of internal/engine in three
# parts at the same time. They are most of the suite and run one after another,
# which takes a slow Windows runner the 20 minutes that a package is allowed.
#
# Two parts name their tests, and the third runs whatever those two don't, so a
# test can't be left out.
set -euo pipefail
cd "$(dirname "$0")/.."

engine=internal/engine
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

# part N: every third test of the package, from the Nth, as one pattern.
part() {
  grep -hoE '^func (Test|Fuzz|Example)[A-Za-z0-9_]*' "$engine"/*_test.go |
    cut -d' ' -f2 | LC_ALL=C sort | awk -v n="$1" 'NR % 3 == n' | paste -sd'|' -
}
one=$(part 1)
two=$(part 2)
if [ -z "$one" ] || [ -z "$two" ]; then
  echo "no tests found in $engine" >&2
  exit 1
fi

go test -timeout 20m -run "^($one)\$" "./$engine" > "$out/1" 2>&1 & a=$!
go test -timeout 20m -run "^($two)\$" "./$engine" > "$out/2" 2>&1 & b=$!
go test -timeout 20m -skip "^($one|$two)\$" "./$engine" > "$out/3" 2>&1 & c=$!

# The other packages' results show as they come.
failed=0
go list ./... | grep -v "/$engine\$" | xargs go test -timeout 20m || failed=1
n=0
for pid in "$a" "$b" "$c"; do
  n=$((n + 1))
  wait "$pid" || failed=1
  echo "$engine, part $n of 3:"
  cat "$out/$n"
done
exit "$failed"
