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
#
# The image is pinned by digest, so a release builds with the compiler it
# was tested with and a changed tag can't slip into it. To move to a newer
# one, pull quay.io/pypa/manylinux_2_28_<arch>:latest and copy the digest
# docker prints.
set -euo pipefail

out="${1:?usage: $0 OUTPUT [VERSION]}"
version="${2:-dev}"
max_glibc="2.28"
case "$(uname -m)" in
  x86_64) pinned="quay.io/pypa/manylinux_2_28_x86_64@sha256:70ef1f19865cfe172f19bc340a8937d119f29a00822803ae3f1880a6e5ae4de7" ;;
  aarch64) pinned="quay.io/pypa/manylinux_2_28_aarch64@sha256:1f465d74b21124b939ef162897c89b92d97d287e3e82480618edd5a9ae5126a6" ;;
  *) echo "no manylinux_2_28 image for $(uname -m); set MANYLINUX_IMAGE" >&2; exit 1 ;;
esac
image="${MANYLINUX_IMAGE:-$pinned}"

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
