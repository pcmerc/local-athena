#!/usr/bin/env bash
# Builds local-athena.exe for Windows (amd64).
#
#   scripts/build-windows.sh OUTPUT.exe [VERSION]
#
# Run it on Windows in a bash shell (Git Bash or MSYS2) with the MSYS2 UCRT64
# GCC on PATH (pacman -S mingw-w64-ucrt-x86_64-gcc): DuckDB's prebuilt
# Windows library is built with MinGW against the UCRT, so MSVC and the older
# MSVCRT-based MinGW toolchains cannot link it.
#
# Everything is linked statically, and the build fails if the .exe would
# still need MinGW's runtime DLLs (libstdc++, libgcc, libwinpthread), so it
# runs on any Windows 10+ machine as a single file.
set -euo pipefail

out="${1:?usage: $0 OUTPUT.exe [VERSION]}"
version="${2:-dev}"
cd "$(dirname "$0")/.."

CGO_ENABLED=1 go build -trimpath \
  -ldflags "-s -w -X main.version=$version -extldflags=-static" \
  -o "$out" .

dlls="$(objdump -p "$out" | sed -n 's/.*DLL Name: //p' | tr -d '\r' | sort -u)"
bad="$(grep -iE '^(lib|msys-|cyg)' <<<"$dlls" || true)"
if [[ -n "$bad" ]]; then
  echo "error: $out needs DLLs that are not part of Windows: $(echo $bad)" >&2
  exit 1
fi
echo "built $out (imports only: $(echo $dlls))"
