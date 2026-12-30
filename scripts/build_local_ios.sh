#!/usr/bin/env bash
# Local device build using persistent caches, validated framework reuse, parallel asset/test preparation,
# and incremental Xcode DerivedData. Keeps every required check and produces Rawline-unsigned.ipa.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
if [ "$(uname -s)" != Darwin ]; then
  echo "build_local_ios.sh: requires macOS with Xcode" >&2
  exit 1
fi

if [ -z "${RAWLINE_BUILD_CACHE:-}" ]; then
  RAWLINE_BUILD_CACHE="$HOME/Library/Caches/rawline-build"
fi
case "$RAWLINE_BUILD_CACHE" in /*) ;; *) RAWLINE_BUILD_CACHE="$ROOT/$RAWLINE_BUILD_CACHE" ;; esac
export RAWLINE_BUILD_CACHE
if [ -z "${RAWLINE_ASSET_CACHE:-}" ]; then
  RAWLINE_ASSET_CACHE="$HOME/Library/Caches/rawline-assets"
fi
case "$RAWLINE_ASSET_CACHE" in /*) ;; *) RAWLINE_ASSET_CACHE="$ROOT/$RAWLINE_ASSET_CACHE" ;; esac
export RAWLINE_ASSET_CACHE
export GOCACHE="${GOCACHE:-$RAWLINE_BUILD_CACHE/go-build}"
export GOMODCACHE="${GOMODCACHE:-$HOME/go/pkg/mod}"
export PATH="$HOME/go/bin:$HOME/.cargo/bin:$PATH"
mkdir -p "$RAWLINE_BUILD_CACHE" "$RAWLINE_ASSET_CACHE" "$HOME/go/pkg/mod" "$ROOT/Frameworks"
KEYS="$RAWLINE_BUILD_CACHE/keys"
MARKERS="$ROOT/Frameworks/.rawline-keys"
mkdir -p "$KEYS" "$MARKERS"
bash scripts/framework_keys.sh "$KEYS"
key_of() { shasum -a 256 "$KEYS/$1" | awk '{print $1}'; }
CORE_KEY=$(key_of core-inputs.sha256)
AIVPN_KEY=$(key_of aivpn-inputs.sha256)
RUST_KEY=$(key_of rust-inputs.sha256)

reuse_fw() { # <framework-name> <marker-key> [validator args...]
  local name=$1 key=$2
  shift 2
  [ -d "Frameworks/$name.xcframework" ] || return 1
  [ "$(cat "$MARKERS/$name.key" 2>/dev/null || true)" = "$key" ] || return 1
  python3 scripts/validate_xcframework.py "Frameworks/$name.xcframework" "$@" >/dev/null
}

ensure_rustup() {
  if [ -x "$HOME/.cargo/bin/rustup" ] || command -v rustup >/dev/null 2>&1; then
    export PATH="$HOME/.cargo/bin:$PATH"
    return 0
  fi
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain none
  export PATH="$HOME/.cargo/bin:$PATH"
}
ensure_rust_ready() {
  ensure_rustup
  bash scripts/ensure_rust.sh 1.97.1 aarch64-apple-ios
}

if reuse_fw RawlineCore "$CORE_KEY" --header-symbol RliosNewTunnel --header-symbol MobileNewInstance; then
  echo "cache hit: RawlineCore"
else
  rm -rf Frameworks/RawlineCore.xcframework
  eval "$(grep -v '^#' core.properties)"
  if ! command -v gomobile >/dev/null 2>&1 || ! command -v gobind >/dev/null 2>&1; then
    go install "github.com/sagernet/gomobile/cmd/gomobile@${GOMOBILE_VERSION}"
    go install "github.com/sagernet/gomobile/cmd/gobind@${GOMOBILE_VERSION}"
  fi
  CORE_DIR=$(mktemp -d "${TMPDIR:-/tmp}/rawline-core.XXXXXX")
  git init -q "$CORE_DIR"
  git -C "$CORE_DIR" remote add origin https://github.com/ttrroyy/Rawline
  git -C "$CORE_DIR" fetch -q --depth 1 origin "$RAWLINE_CORE_REF"
  git -C "$CORE_DIR" checkout -q --detach FETCH_HEAD
  bash scripts/run_timed.sh core bash scripts/build_core_ios.sh "$CORE_DIR" "$ROOT/Frameworks"
  chmod -R u+w "${CORE_DIR:?}"
  rm -rf "$CORE_DIR"
  python3 scripts/validate_xcframework.py Frameworks/RawlineCore.xcframework \
    --header-symbol RliosNewTunnel --header-symbol MobileNewInstance
  echo "$CORE_KEY" > "$MARKERS/RawlineCore.key"
fi

if reuse_fw AivpnCore "$AIVPN_KEY" --nm-symbol _aivpn_run_tunnel; then
  echo "cache hit: AivpnCore"
else
  rm -rf Frameworks/AivpnCore.xcframework
  ensure_rust_ready
  bash scripts/run_timed.sh aivpn bash scripts/build_aivpn_ios.sh "$ROOT/Frameworks"
  python3 scripts/validate_xcframework.py Frameworks/AivpnCore.xcframework --nm-symbol _aivpn_run_tunnel
  echo "$AIVPN_KEY" > "$MARKERS/AivpnCore.key"
fi

build_rust_if_needed() { # <lib> <framework> <symbol>
  local lib=$1 fw=$2 symbol=$3
  if reuse_fw "$fw" "$RUST_KEY" --nm-symbol "$symbol"; then
    echo "cache hit: $fw"
    return 0
  fi
  rm -rf "Frameworks/$fw.xcframework"
  ensure_rust_ready
  if [ "$lib" = slipstream ] && ! command -v cmake >/dev/null 2>&1; then
    export HOMEBREW_NO_AUTO_UPDATE=1
    brew install cmake
  fi
  bash scripts/run_timed.sh "rust-$lib" bash scripts/build_rust_ios.sh "$lib" "$ROOT/Frameworks"
  python3 scripts/validate_xcframework.py "Frameworks/$fw.xcframework" --nm-symbol "$symbol"
  echo "$RUST_KEY" > "$MARKERS/$fw.key"
}
build_rust_if_needed csqtt RlCsqtt _rlios_csqtt_main
build_rust_if_needed csqtt-compat RlCsqttCompat _rlios_csqtt_compat_main
build_rust_if_needed csqttr RlCsqttr _rlios_csqttr_main
build_rust_if_needed csqtt26 RlCsqtt26 _rlios_csqtt26_main
build_rust_if_needed slipstream RlSlipstream _rlios_slipstream_main

bash scripts/run_timed.sh fetch-assets bash scripts/fetch_build_assets.sh &
assets_pid=$!
bash scripts/run_timed.sh swift-checks python3 scripts/run_swift_checks.py &
checks_pid=$!
rc=0
if ! wait "$assets_pid"; then rc=1; fi
if ! wait "$checks_pid"; then rc=1; fi
if [ "$rc" -ne 0 ]; then exit 1; fi

export HOMEBREW_NO_AUTO_UPDATE=1
if ! command -v xcodegen >/dev/null 2>&1; then
  brew install xcodegen
fi
xcodegen generate

LOG="${TMPDIR:-/tmp}/rawline-xcodebuild.log"
start=$SECONDS
set +e
xcodebuild -project Rawline.xcodeproj -scheme Rawline -configuration Release \
  -sdk iphoneos -destination 'generic/platform=iOS' -derivedDataPath build \
  -parallelizeTargets -jobs "$(sysctl -n hw.logicalcpu)" \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY="" \
  CURRENT_PROJECT_VERSION="${CURRENT_PROJECT_VERSION:-1}" \
  RAWLINE_BUILD_COMMIT_HASH="$(git rev-parse --short=7 HEAD)" \
  COMPILATION_CACHE_ENABLE_CACHING=YES \
  build > "$LOG" 2>&1
rc=$?
set -e
echo "TIMING xcodebuild-device duration=$((SECONDS - start))s status=$rc"
if [ "$rc" -ne 0 ]; then
  grep -E -A2 'error:|ld: |Undefined symbols|referenced from' "$LOG" | head -150 || true
  tail -50 "$LOG" || true
  exit "$rc"
fi
grep -E 'warning: .*\.swift' "$LOG" | sort -u | head -40 || true
bash scripts/verify_ios_app.sh build/Build/Products/Release-iphoneos/Rawline.app
bash scripts/package_ipa.sh build/Build/Products/Release-iphoneos/Rawline.app Rawline-unsigned.ipa
