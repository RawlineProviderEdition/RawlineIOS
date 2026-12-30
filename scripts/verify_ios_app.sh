#!/usr/bin/env bash
# Verifies the signed/unsigned device .app bundle structure, privacy manifests and embedded framework alignment.
# Usage: verify_ios_app.sh <path/to/Rawline.app>
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
APP=${1:?usage: verify_ios_app.sh <path/to/Rawline.app>}
test -d "$APP"
test -f "$APP/Rawline"
test -f "$APP/PlugIns/RawlineTunnel.appex/RawlineTunnel"
test -f "$APP/PlugIns/RawlineWidget.appex/RawlineWidget"
for d in . PlugIns/RawlineTunnel.appex PlugIns/RawlineWidget.appex; do
  test -f "$APP/$d/PrivacyInfo.xcprivacy"
done
FRAMEWORKS="RlCsqtt RlCsqttCompat RlCsqttr RlCsqtt26 RlSlipstream AivpnCore"
for f in $FRAMEWORKS; do
  test -f "$APP/Frameworks/$f.framework/$f"
  python3 "$ROOT/scripts/check_macho_align.py" "$APP/Frameworks/$f.framework/$f"
done
if ! command -v lipo >/dev/null 2>&1 || ! command -v xcrun >/dev/null 2>&1; then
  echo "verify_ios_app: lipo and xcrun (vtool) are required" >&2
  exit 1
fi
verify_binary() {
  local path=$1 archs build platform
  archs=$(lipo -archs "$path")
  if [ "$archs" != "arm64" ]; then
    echo "verify_ios_app: expected arm64-only slice for $path, got '$archs'" >&2
    exit 1
  fi
  if ! build=$(xcrun vtool -show-build "$path" 2>&1); then
    echo "verify_ios_app: cannot inspect build platform for $path: $build" >&2
    exit 1
  fi
  platform=$(printf '%s\n' "$build" | awk '$1 == "platform" { print $2; exit }')
  if [ "$platform" != "IOS" ]; then
    echo "verify_ios_app: expected IOS platform for $path, got '${platform:-none}'" >&2
    exit 1
  fi
}
# Device-only build: arm64 alone is not enough (arm64 simulator), so check the Mach-O platform too.
verify_binary "$APP/Rawline"
verify_binary "$APP/PlugIns/RawlineTunnel.appex/RawlineTunnel"
verify_binary "$APP/PlugIns/RawlineWidget.appex/RawlineWidget"
for f in $FRAMEWORKS; do
  verify_binary "$APP/Frameworks/$f.framework/$f"
done
echo "verified device app: $APP"
