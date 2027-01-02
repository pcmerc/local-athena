#!/usr/bin/env bash
# Writes a Homebrew formula (local-athena.rb) and a Scoop manifest
# (local-athena.json) for a release, from its checksums.txt.
#
#   scripts/packages.sh v1.2.3 dist/checksums.txt OUT_DIR [OWNER/REPO]
#
# The release workflow attaches the Scoop manifest to the release and, when
# a token for it is set, pushes the formula to OWNER/homebrew-tap.
set -euo pipefail

if [ $# -lt 3 ] || [ $# -gt 4 ]; then
  echo "usage: $0 TAG CHECKSUMS OUT_DIR [OWNER/REPO]" >&2
  exit 2
fi
tag=$1 sums=$2 out=$3 repo=${4:-${GITHUB_REPOSITORY:-pcmerc/local-athena}}

# Everything below lands in Ruby and JSON: take only what is plainly safe.
if ! [[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "not a release tag: $tag" >&2
  exit 1
fi
if ! [[ $repo =~ ^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$ ]]; then
  echo "not a repository: $repo" >&2
  exit 1
fi
version=${tag#v}
base="https://github.com/$repo/releases/download/$tag"

# sha OS_ARCH EXT: the archive's SHA-256, from checksums.txt.
sha() {
  local file="local-athena_${version}_$1.$2" h
  h=$(awk -v f="$file" '$2 == f || $2 == "*" f { print $1 }' "$sums")
  if ! [[ $h =~ ^[0-9a-f]{64}$ ]]; then
    echo "no SHA-256 for $file in $sums" >&2
    exit 1
  fi
  echo "$h"
}
darwin_arm64=$(sha darwin_arm64 tar.gz)
darwin_amd64=$(sha darwin_amd64 tar.gz)
linux_arm64=$(sha linux_arm64 tar.gz)
linux_amd64=$(sha linux_amd64 tar.gz)
windows_amd64=$(sha windows_amd64 zip)

mkdir -p "$out"
desc="Query AWS load balancer, CloudFront, S3 and other logs with SQL, locally"

cat > "$out/local-athena.rb" <<EOF
# Written by local-athena's release workflow (scripts/packages.sh) for
# $tag: changes made here are overwritten by the next release.
class LocalAthena < Formula
  desc "$desc"
  homepage "https://github.com/$repo"
  version "$version"
  license :cannot_represent # all rights reserved: see LICENSE

  on_macos do
    on_arm do
      url "$base/local-athena_${version}_darwin_arm64.tar.gz"
      sha256 "$darwin_arm64"
    end
    on_intel do
      url "$base/local-athena_${version}_darwin_amd64.tar.gz"
      sha256 "$darwin_amd64"
    end
  end

  on_linux do
    on_arm do
      url "$base/local-athena_${version}_linux_arm64.tar.gz"
      sha256 "$linux_arm64"
    end
    on_intel do
      url "$base/local-athena_${version}_linux_amd64.tar.gz"
      sha256 "$linux_amd64"
    end
  end

  def install
    bin.install "local-athena"
    doc.install "README.md", "LICENSE", "LICENSE-uap-core"
  end

  test do
    assert_equal "local-athena v#{version}", shell_output("#{bin}/local-athena version").strip
  end
end
EOF

cat > "$out/local-athena.json" <<EOF
{
  "version": "$version",
  "description": "$desc",
  "homepage": "https://github.com/$repo",
  "license": {
    "identifier": "Proprietary",
    "url": "https://github.com/$repo/blob/$tag/LICENSE"
  },
  "architecture": {
    "64bit": {
      "url": "$base/local-athena_${version}_windows_amd64.zip",
      "hash": "$windows_amd64",
      "extract_dir": "local-athena_${version}_windows_amd64"
    }
  },
  "bin": "local-athena.exe",
  "checkver": "github",
  "autoupdate": {
    "architecture": {
      "64bit": {
        "url": "https://github.com/$repo/releases/download/v\$version/local-athena_\$version_windows_amd64.zip",
        "extract_dir": "local-athena_\$version_windows_amd64"
      }
    },
    "hash": {
      "url": "\$baseurl/checksums.txt"
    }
  }
}
EOF
echo "Wrote $out/local-athena.rb and $out/local-athena.json for $tag"
