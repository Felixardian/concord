#!/usr/bin/env bash
# Puts the CA bundle a released core embeds at assets/ca-certificates.crt, where it is never
# committed. The one argument, if any, is a folder that keeps the download for the next run.

set -euo pipefail

# Pinned by hash, so a new bundle from https://curl.se/docs/caextract.html is a reviewed bump.
name=cacert-2026-09-25.pem
sha256=a41b5d356aea97a529fe27e0f7316d2f9d946d75927476cf9cf1b90637d00505

cd "$(dirname "$0")/.."
installed=assets/ca-certificates.crt
scratch=$(mktemp -d)
trap 'rm -rf "$scratch" "$installed.new"' EXIT
folder=${1:-$scratch}
bundle=$folder/$name
if [ ! -f "$bundle" ]; then
  mkdir -p "$folder"
  curl -fsSL --retry 3 -o "$bundle" "https://curl.se/ca/$name"
fi
echo "$sha256  $bundle" | sha256sum -c - >/dev/null
cp "$bundle" "$installed.new"
mv "$installed.new" "$installed"
echo "$installed is $name"
