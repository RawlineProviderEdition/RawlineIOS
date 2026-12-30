#!/usr/bin/env bash
# Writes the exact cache-key manifests for the device-only frameworks and build caches.
# The same manifests feed CircleCI cache keys and scripts/build_local_ios.sh, so local and CI reuse agree.
# Usage: framework_keys.sh <output-dir>
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=${1:?usage: framework_keys.sh <output-dir>}
cd "$ROOT"
mkdir -p "$OUT"

ENV_FP=$(
  {
    if command -v xcodebuild >/dev/null 2>&1; then
      xcodebuild -version 2>/dev/null || true
      xcrun --sdk iphoneos --show-sdk-version 2>/dev/null || true
    fi
    sw_vers 2>/dev/null || true
    uname -m
  } | shasum -a 256 | awk '{print $1}'
)

hash_manifest() {
  local file
  while IFS= read -r file; do
    [ -n "$file" ] || continue
    shasum -a 256 "$file"
  done
}

# RawlineCore: only files prepare_core_ios.sh/build_core_ios.sh actually consume.
{
  find go/rlios -maxdepth 1 -type f \( \( -name '*.go' ! -name '*_test.go' \) -o -name 'rulesets.txt' \)
  find go/rlios/deployassets go/rlios/subcrypto -type f 2>/dev/null
  find go/patches -type f ! -name 'rust_ios.py' ! -path '*__pycache__*' ! -name '*.pyc'
  find third_party/rawlinemobile third_party/rawline-desktop -type f ! -path '*__pycache__*' ! -name '*.pyc'
  printf '%s\n' scripts/build_core_ios.sh scripts/prepare_core_ios.sh scripts/validate_xcframework.py \
    scripts/check_macho_align.py core.properties
} | LC_ALL=C sort | hash_manifest > "$OUT/core-inputs.sha256"
echo "env $ENV_FP" >> "$OUT/core-inputs.sha256"

# AivpnCore: pinned source is in the script, and ensure_rust.sh/check_macho_align.py affect its product.
{
  echo "env $ENV_FP"
  shasum -a 256 scripts/build_aivpn_ios.sh scripts/check_macho_align.py scripts/ensure_rust.sh \
    scripts/validate_xcframework.py
} > "$OUT/aivpn-inputs.sha256"

# Every Rust transport shares the same preparation/patch pipeline and pinned toolchain.
{
  echo "env $ENV_FP"
  shasum -a 256 scripts/build_rust_ios.sh scripts/check_macho_align.py scripts/ensure_rust.sh \
    scripts/validate_xcframework.py go/patches/rust_ios.py core.properties rust.properties
} > "$OUT/rust-inputs.sha256"

# Download/build caches are keyed by toolchain identity, not by application source changes.
{
  echo "env $ENV_FP"
  grep -E '^(GO_VERSION|GOMOBILE_VERSION)=' core.properties
} > "$OUT/go-env.sha256"
{
  echo "env $ENV_FP"
  sed -n 's/^TOOLCHAIN=//p' scripts/build_rust_ios.sh scripts/build_aivpn_ios.sh
} > "$OUT/cargo-env.sha256"
cat > "$OUT/assets-env.sha256" <<'EOF'
dashboard b914f8933c8ed311c4fb6a0618921ebc43bc1155 e996d4e184dd27206f1e09164598ff74f69062d455c15bc417115e74b0aa3ba1
EOF
