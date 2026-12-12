#!/usr/bin/env bash
# Build the Linux packages: static (musl) binaries for x86_64 and aarch64 + quick start.
#   scripts/dist_linux.sh              -> dist/logveer-<version>-linux-{x86_64,aarch64}.tar.gz
#   scripts/dist_linux.sh x86_64       -> only one architecture
#
# Cross-linking uses cargo-zigbuild (`pip install cargo-zigbuild`, which brings zig),
# so it runs on Linux or macOS without Docker. Set LOGVEER_LINUX_BUILDER=cross to use
# `cross` (needs Docker) or =cargo to use plain cargo (needs a musl linker for the target).
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="/opt/homebrew/opt/rustup/bin:$PATH"
ver=$(cargo pkgid -p logveer-cli | sed 's/.*[#@]//')
[ $# -gt 0 ] || set -- x86_64 aarch64

builder=${LOGVEER_LINUX_BUILDER:-}
if [ -z "$builder" ]; then
  if command -v cargo-zigbuild >/dev/null; then builder=zigbuild
  elif command -v cross >/dev/null; then builder=cross
  else builder=cargo; fi
fi

mkdir -p dist
for arch in "$@"; do
  case "$arch" in
    x86_64 | aarch64) ;;
    *) echo "unknown architecture: $arch (x86_64 or aarch64)" >&2; exit 2 ;;
  esac
  target=$arch-unknown-linux-musl
  case "$builder" in
    zigbuild) rustup target add "$target" >/dev/null 2>&1 || true
              cargo zigbuild --release -q -p logveer-cli --target "$target" ;;
    cross)    cross build --release -q -p logveer-cli --target "$target" ;;
    cargo)    rustup target add "$target" >/dev/null 2>&1 || true
              cargo build --release -q -p logveer-cli --target "$target" ;;
    *) echo "unknown LOGVEER_LINUX_BUILDER: $builder" >&2; exit 2 ;;
  esac
  name=logveer-$ver-linux-$arch
  out=dist/$name
  rm -rf "$out" "$out.tar.gz" && mkdir -p "$out"
  cp "${CARGO_TARGET_DIR:-target}/$target/release/logveer" "$out/"
  cp docs/QUICKSTART.md LICENSE NOTICE "$out/"
  tar -C dist -czf "$out.tar.gz" "$name"
  file "$out/logveer" 2>/dev/null || true
  if command -v sha256sum >/dev/null; then sha256sum "$out.tar.gz"; else shasum -a 256 "$out.tar.gz"; fi
done
