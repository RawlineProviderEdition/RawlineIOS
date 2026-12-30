#!/usr/bin/env bash
# Fetches the pinned sing-box dashboard and the built-in rule lists.
# Dashboard downloads are content-verified and cached by exact commit+digest; rule lists keep existing
# freshness semantics and are downloaded in parallel (atomic replace, unchanged files keep their mtime).
# RAWLINE_STRICT_RULESETS=1 makes missing rule lists fail (used for tagged GitHub releases).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
DASHBOARD_URL="https://codeload.github.com/SagerNet/sing-box-dashboard/tar.gz/b914f8933c8ed311c4fb6a0618921ebc43bc1155"
DASHBOARD_SHA="e996d4e184dd27206f1e09164598ff74f69062d455c15bc417115e74b0aa3ba1"
if [ "$(uname -s)" = Darwin ]; then
  default_cache="$HOME/Library/Caches/rawline-assets"
else
  default_cache="${XDG_CACHE_HOME:-$HOME/.cache}/rawline-assets"
fi
CACHE_DIR="${RAWLINE_ASSET_CACHE:-$default_cache}"
mkdir -p "$CACHE_DIR"

fetch_dashboard() {
  local tar_file="$CACHE_DIR/sb-dashboard-b914f893.tar.gz" tmp_dir stage
  if [ ! -f "$tar_file" ] || ! echo "$DASHBOARD_SHA  $tar_file" | shasum -a 256 -c - >/dev/null 2>&1; then
    mkdir -p "$CACHE_DIR"
    local tmp_tar
    tmp_tar=$(mktemp "${RUNNER_TEMP:-/tmp}/dashboard.XXXXXX")
    if ! curl -fsSL --retry 3 "$DASHBOARD_URL" -o "$tmp_tar"; then
      rm -f "$tmp_tar"
      echo "dashboard: download failed" >&2
      return 1
    fi
    if ! echo "$DASHBOARD_SHA  $tmp_tar" | shasum -a 256 -c - >/dev/null 2>&1; then
      rm -f "$tmp_tar"
      echo "dashboard: checksum mismatch" >&2
      return 1
    fi
    mv "$tmp_tar" "$tar_file"
  fi
  tmp_dir=$(mktemp -d "${RUNNER_TEMP:-/tmp}/dashboard-extract.XXXXXX")
  mkdir -p "$tmp_dir/sb-dashboard"
  tar -xzf "$tar_file" --strip-components=1 -C "$tmp_dir/sb-dashboard"
  find "$tmp_dir/sb-dashboard" -type f -name '.*' -delete
  if [ ! -s "$tmp_dir/sb-dashboard/index.html" ]; then
    rm -rf "$tmp_dir"
    echo "dashboard: extracted tree has no index.html" >&2
    return 1
  fi
  if [ -d "$ROOT/Resources/sb-dashboard" ] && diff -qr "$ROOT/Resources/sb-dashboard" "$tmp_dir/sb-dashboard" >/dev/null 2>&1; then
    rm -rf "$tmp_dir"
    echo "dashboard unchanged"
  else
    rm -rf "$ROOT/Resources/sb-dashboard"
    mv "$tmp_dir/sb-dashboard" "$ROOT/Resources/sb-dashboard"
    rm -rf "$tmp_dir"
  fi
  test -s "$ROOT/Resources/sb-dashboard/index.html"
  du -sh "$ROOT/Resources/sb-dashboard"
}

fetch_rules() {
  if bash "$ROOT/scripts/fetch_rulesets.sh"; then
    return 0
  fi
  if [ "${RAWLINE_STRICT_RULESETS:-0}" = 1 ]; then
    echo "some required rule lists are missing" >&2
    return 1
  fi
  echo "Warning: some rule lists are missing from the build" >&2
  return 0
}

dash_log=$(mktemp "${RUNNER_TEMP:-/tmp}/dashboard.log.XXXXXX")
rules_log=$(mktemp "${RUNNER_TEMP:-/tmp}/rulesets.log.XXXXXX")
trap 'rm -f "$dash_log" "$rules_log"' EXIT

fetch_dashboard >"$dash_log" 2>&1 &
dash_pid=$!
fetch_rules >"$rules_log" 2>&1 &
rules_pid=$!
rc=0
if ! wait "$dash_pid"; then rc=1; fi
if ! wait "$rules_pid"; then rc=1; fi
cat "$dash_log"
cat "$rules_log"
exit "$rc"
