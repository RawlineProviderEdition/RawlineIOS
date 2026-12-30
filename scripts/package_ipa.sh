#!/usr/bin/env bash
# Packages a built device .app as an unsigned IPA directly at its final artifact path.
# Usage: package_ipa.sh <path/to/Rawline.app> [output.ipa]
set -euo pipefail
APP=$(cd "${1:?usage: package_ipa.sh <path/to/Rawline.app> [output.ipa]}" && pwd)
OUT=${2:-Rawline-unsigned.ipa}
mkdir -p "$(dirname "$OUT")"
OUT="$(cd "$(dirname "$OUT")" && pwd)/$(basename "$OUT")"
signed=$(find "$APP" \( -name '_CodeSignature' -o -name 'embedded.mobileprovision' \) -print)
if [ -n "$signed" ]; then
  echo "package_ipa: refusing to package signed input:" >&2
  printf '%s\n' "$signed" >&2
  exit 1
fi
STAGE=$(mktemp -d "${RUNNER_TEMP:-/tmp}/rawline-ipa.XXXXXX")
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/Payload"
cp -R "$APP" "$STAGE/Payload/"
rm -f "$OUT"
(cd "$STAGE" && zip -qry "$OUT" Payload)
test -s "$OUT"
du -h "$OUT"
du -sh "$STAGE/Payload/Rawline.app/PlugIns/RawlineTunnel.appex"
