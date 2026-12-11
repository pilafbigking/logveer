#!/bin/sh
# Install the `logveer` command line from a GitHub release (macOS, Linux x86_64 / aarch64).
#
#   curl -fsSL https://raw.githubusercontent.com/pilafbigking/logveer/main/scripts/install.sh | sh
#
# Environment:
#   LOGVEER_VERSION      version to install, e.g. 0.1.0 (default: the latest release)
#   LOGVEER_INSTALL_DIR  where to put the binary (default: ~/.local/bin)
#   LOGVEER_BASE_URL     download from here instead of the GitHub release
#                        (a mirror, or a local folder served over http for testing);
#                        must contain the archive and SHA256SUMS
#
# The archive is checked against the release's SHA256SUMS before anything is installed.
set -eu

repo=pilafbigking/logveer
install_dir=${LOGVEER_INSTALL_DIR:-$HOME/.local/bin}

say() { printf 'logveer-install: %s\n' "$*" >&2; }
die() { say "error: $*"; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "needs '$1'"; }

need curl
need tar
need uname
need mktemp

case "$(uname -s)" in
  Darwin) platform=macos-universal; ext=zip; need unzip ;;
  Linux)
    case "$(uname -m)" in
      x86_64 | amd64) platform=linux-x86_64 ;;
      aarch64 | arm64) platform=linux-aarch64 ;;
      *) die "no prebuilt binary for Linux $(uname -m); build from source: cargo install --path crates/logveer-cli" ;;
    esac
    ext=tar.gz ;;
  *) die "unsupported system $(uname -s); on Windows download logveer-<version>-windows-x64.zip from the release page" ;;
esac

if command -v sha256sum >/dev/null 2>&1; then sha256() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
else die "needs sha256sum or shasum to verify the download"; fi

version=${LOGVEER_VERSION:-}
version=${version#v}
if [ -z "$version" ]; then
  if [ -n "${LOGVEER_BASE_URL:-}" ]; then die "set LOGVEER_VERSION when using LOGVEER_BASE_URL"; fi
  # /releases/latest redirects to /releases/tag/v<version>
  latest=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$repo/releases/latest") \
    || die "could not reach GitHub to find the latest release"
  version=${latest##*/}
  version=${version#v}
  case "$version" in
    [0-9]*) ;;
    *) die "could not find the latest release (got '$latest'); set LOGVEER_VERSION" ;;
  esac
fi

base=${LOGVEER_BASE_URL:-https://github.com/$repo/releases/download/v$version}
base=${base%/}
name=logveer-$version-$platform
archive=$name.$ext

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

say "downloading $archive"
curl -fsSL -o "$tmp/$archive" "$base/$archive" || die "download failed: $base/$archive"
curl -fsSL -o "$tmp/SHA256SUMS" "$base/SHA256SUMS" || die "download failed: $base/SHA256SUMS"

expected=$(awk -v f="$archive" '$2 == f || $2 == "*" f { print $1 }' "$tmp/SHA256SUMS")
[ -n "$expected" ] || die "$archive is not listed in SHA256SUMS"
actual=$(sha256 "$tmp/$archive")
[ "$expected" = "$actual" ] || die "checksum mismatch for $archive (expected $expected, got $actual)"
say "checksum ok ($actual)"

case "$ext" in
  zip) unzip -q "$tmp/$archive" -d "$tmp" ;;
  tar.gz) tar -xzf "$tmp/$archive" -C "$tmp" ;;
esac
[ -f "$tmp/$name/logveer" ] || die "archive does not contain $name/logveer"

mkdir -p "$install_dir"
# Write next to the target and rename, so a running logveer (e.g. an MCP server) is not clobbered.
cp "$tmp/$name/logveer" "$install_dir/.logveer.new"
chmod 755 "$install_dir/.logveer.new"
mv -f "$install_dir/.logveer.new" "$install_dir/logveer"
say "installed $("$install_dir/logveer" version 2>/dev/null || echo logveer) to $install_dir/logveer"

case ":$PATH:" in
  *":$install_dir:"*) ;;
  *) say "note: $install_dir is not on your PATH; add it, e.g.  export PATH=\"$install_dir:\$PATH\"" ;;
esac
say "hook it into Claude Code:  claude mcp add logveer -- $install_dir/logveer mcp"
