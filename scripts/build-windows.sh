#!/usr/bin/env bash
# Builds local-athena.exe for Windows (amd64).
#
#   scripts/build-windows.sh OUTPUT.exe [VERSION]
#
# Run it on Windows in a bash shell (Git Bash or MSYS2) with a MinGW-w64 GCC
# on PATH that matches DuckDB's prebuilt Windows library: UCRT-based and
# using emulated TLS, like the GCC preinstalled on GitHub's windows-2025
# runners (which duckdb-go's own CI uses). MSVC can't link the library, and
# neither can MSYS2's current GCC (16+), which uses native TLS and fails with
# "undefined reference to __emutls_v._ZSt11__once_call".
#
# Everything is linked statically, and the build fails if the .exe would
# still need MinGW's runtime DLLs (libstdc++, libgcc, libwinpthread), so it
# runs on any Windows 10+ machine as a single file.
set -euo pipefail

out="${1:?usage: $0 OUTPUT.exe [VERSION]}"
version="${2:-dev}"
cd "$(dirname "$0")/.."
echo "using $(command -v gcc): $(gcc --version | head -1)"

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
