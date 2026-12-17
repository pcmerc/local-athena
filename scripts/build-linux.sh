#!/usr/bin/env bash
# Builds a Linux binary that runs on any distro with glibc 2.28 or newer
# (Ubuntu 20.04+, Debian 10+, RHEL/Alma/Rocky 8+, Amazon Linux 2 and 2023).
#
#   scripts/build-linux.sh OUTPUT [VERSION]
#
# A plain `go build` links against the build machine's glibc and libstdc++,
# so a binary built on a new distro refuses to start on an older one
# ("GLIBC_2.43 not found"). This builds inside the manylinux_2_28 image
# (AlmaLinux 8, glibc 2.28, GCC Toolset 14) with libstdc++ and libgcc linked
# statically, reusing the host's Go toolchain and module cache. Needs Docker.
# Set MANYLINUX_IMAGE to use another image built on manylinux_2_28.
set -euo pipefail

out="${1:?usage: $0 OUTPUT [VERSION]}"
version="${2:-dev}"
max_glibc="2.28"
image="${MANYLINUX_IMAGE:-quay.io/pypa/manylinux_2_28_$(uname -m)}"

cd "$(dirname "$0")/.."
go mod download
mkdir -p "$(dirname "$out")"
outdir="$(cd "$(dirname "$out")" && pwd)"
name="$(basename "$out")"

docker run --rm --entrypoint bash \
  -u "$(id -u):$(id -g)" \
  -v "$(go env GOROOT):/goroot:ro" \
  -v "$(go env GOMODCACHE):/gomod" \
  -v "$PWD:/src:ro" \
  -v "$outdir:/out" \
  -w /src \
  -e HOME=/tmp -e GOCACHE=/tmp/gocache -e GOMODCACHE=/gomod \
  -e GOTOOLCHAIN=local -e GOPROXY=off -e GOFLAGS=-buildvcs=false -e CGO_ENABLED=1 \
  -e VERSION="$version" -e NAME="$name" \
  "$image" -c '
    set -e
    toolset="$(ls -d /opt/rh/gcc-toolset-* | sort -V | tail -1)"
    source "$toolset/enable"
    /goroot/bin/go build -trimpath \
      -ldflags "-s -w -X main.version=$VERSION -extldflags '\''-static-libstdc++ -static-libgcc'\''" \
      -o "/out/$NAME" .
  '

# Refuse a binary that needs a newer glibc than promised.
need="$(objdump -T "$out" | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -Vu | tail -1)"
if [[ "$(printf '%s\n%s\n' "$need" "$max_glibc" | sort -V | tail -1)" != "$max_glibc" ]]; then
  echo "error: $out needs glibc $need; it must run on glibc $max_glibc" >&2
  exit 1
fi
echo "built $out (needs glibc $need or newer)"
