#!/usr/bin/env bash
# Ensures one exact Rust toolchain and target set is installed. Shared by local builds and the single CI VM
# so repeated framework builds reuse the same installation instead of asking rustup over the network again.
set -euo pipefail
TOOLCHAIN=${1:?usage: ensure_rust.sh <toolchain> [target...]}
shift
if ! command -v rustup >/dev/null 2>&1; then
  echo "ensure_rust.sh: rustup is not on PATH" >&2
  exit 1
fi
installed_toolchain() {
  rustup toolchain list | awk -v t="$TOOLCHAIN" '$1 == t || index($1, t "-") == 1 { print $1; exit }'
}
TOOLCHAIN_NAME=$(installed_toolchain)
if [ -z "$TOOLCHAIN_NAME" ]; then
  for try in 1 2 3; do
    if rustup toolchain install "$TOOLCHAIN" --profile minimal; then break; fi
    if [ "$try" -lt 3 ]; then sleep 20; else exit 1; fi
  done
  TOOLCHAIN_NAME=$(installed_toolchain)
fi
if [ -z "$TOOLCHAIN_NAME" ]; then
  echo "ensure_rust.sh: toolchain $TOOLCHAIN is missing after install" >&2
  exit 1
fi
for target in "$@"; do
  if ! rustup target list --installed --toolchain "$TOOLCHAIN_NAME" | grep -qx "$target"; then
    for try in 1 2 3; do
      if rustup target add --toolchain "$TOOLCHAIN_NAME" "$target"; then break; fi
      if [ "$try" -lt 3 ]; then sleep 20; else exit 1; fi
    done
  fi
  rustup target list --installed --toolchain "$TOOLCHAIN_NAME" | grep -qx "$target" || {
    echo "ensure_rust.sh: target $target for $TOOLCHAIN_NAME is missing after install" >&2
    exit 1
  }
done
