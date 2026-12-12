#!/usr/bin/env bash
# Build the macOS trial package: a universal (arm64 + x86_64) binary + quick start.
#   scripts/dist.sh            -> dist/logveer-<version>-macos-universal.zip
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="/opt/homebrew/opt/rustup/bin:$PATH"
ver=$(cargo pkgid -p logveer-cli | sed 's/.*[#@]//')
for t in aarch64-apple-darwin x86_64-apple-darwin; do
  cargo build --release -q -p logveer-cli --target "$t"
done
out=dist/logveer-$ver-macos-universal
rm -rf "$out" "$out.zip" && mkdir -p "$out"
lipo -create -output "$out/logveer" \
  target/aarch64-apple-darwin/release/logveer target/x86_64-apple-darwin/release/logveer
cp docs/QUICKSTART.md LICENSE NOTICE "$out/"
(cd dist && zip -qr "$(basename "$out").zip" "$(basename "$out")")
lipo -info "$out/logveer"
shasum -a 256 "$out.zip"
