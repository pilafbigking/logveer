#!/usr/bin/env bash
# Sign and notarize the macOS binary of a release, then rebuild what contains it:
#   LOGVEER_SIGN_ID="Developer ID Application: <name> (<team>)" \
#   LOGVEER_NOTARY_PROFILE=<notarytool keychain profile> \
#   scripts/sign_macos.sh <assets dir>
#
# <assets dir> holds the release workflow's assets (gh release download). Replaces
# logveer-<ver>-macos-universal.zip with a signed, notarized copy (same layout), rebuilds
# logveer-mcp-<ver>.mcpb with it (scripts/build_mcpb.sh) and rewrites SHA256SUMS.
# A bare binary cannot be stapled; Gatekeeper checks the notarization online.
set -euo pipefail
: "${LOGVEER_SIGN_ID:?set LOGVEER_SIGN_ID to a Developer ID Application identity}"
: "${LOGVEER_NOTARY_PROFILE:?set LOGVEER_NOTARY_PROFILE to a notarytool keychain profile}"
assets=$(cd "$1" && pwd)
root=$(cd "$(dirname "$0")/.." && pwd)
zip=$(ls "$assets"/logveer-*-macos-universal.zip)
name=$(basename "$zip" .zip)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

ditto -x -k "$zip" "$work"
bin=$work/$name/logveer
codesign --force --options runtime --timestamp --sign "$LOGVEER_SIGN_ID" "$bin"
codesign --verify --strict --verbose=2 "$bin"

ditto -c -k --keepParent "$bin" "$work/notarize.zip"
xcrun notarytool submit "$work/notarize.zip" --keychain-profile "$LOGVEER_NOTARY_PROFILE" --wait \
  | tee "$work/notary.txt"
grep -q "status: Accepted" "$work/notary.txt" || { echo "notarization not accepted" >&2; exit 1; }

rm -f "$zip"
(cd "$work" && ditto -c -k --keepParent "$name" "$zip")
"$root/scripts/build_mcpb.sh" "$assets" "$assets" >/dev/null
(cd "$assets" && shasum -a 256 logveer-* > SHA256SUMS && cat SHA256SUMS)
