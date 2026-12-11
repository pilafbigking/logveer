#!/usr/bin/env bash
# Fill packaging/homebrew/logveer.rb.in with a release's version and checksums.
#   scripts/render_formula.sh 0.1.0 SHA256SUMS > logveer.rb
set -euo pipefail
cd "$(dirname "$0")/.."
[ $# -eq 2 ] || { echo "usage: $0 <version> <SHA256SUMS>" >&2; exit 2; }
ver=${1#v}
sum() {
  local s
  s=$(awk -v f="logveer-$ver-$1" '$2 == f || $2 == "*" f { print $1 }' "$2")
  [ -n "$s" ] || { echo "logveer-$ver-$1 not in $2" >&2; exit 1; }
  echo "$s"
}
# Assign first: a failure inside $(...) used as a sed argument would not stop the script.
mac=$(sum macos-universal.zip "$2")
x64=$(sum linux-x86_64.tar.gz "$2")
arm=$(sum linux-aarch64.tar.gz "$2")
sed -e "s/@VERSION@/$ver/g" \
    -e "s/@SHA_MACOS@/$mac/g" \
    -e "s/@SHA_LINUX_X86_64@/$x64/" \
    -e "s/@SHA_LINUX_AARCH64@/$arm/" \
    packaging/homebrew/logveer.rb.in
