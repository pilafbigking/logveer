#!/usr/bin/env bash
# Build the macOS trial package: a universal (arm64 + x86_64) binary + quick start.
#   scripts/dist.sh            -> dist/logfork-<version>-macos-universal.zip
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="/opt/homebrew/opt/rustup/bin:$PATH"
ver=$(cargo pkgid -p logfork-cli | sed 's/.*[#@]//')
for t in aarch64-apple-darwin x86_64-apple-darwin; do
  cargo build --release -q -p logfork-cli --target "$t"
done
out=dist/logfork-$ver-macos-universal
rm -rf "$out" "$out.zip" && mkdir -p "$out"
lipo -create -output "$out/logfork" \
  target/aarch64-apple-darwin/release/logfork target/x86_64-apple-darwin/release/logfork
cp docs/QUICKSTART.md "$out/"
(cd dist && zip -qr "$(basename "$out").zip" "$(basename "$out")")
lipo -info "$out/logfork"
shasum -a 256 "$out.zip"
