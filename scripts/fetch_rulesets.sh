#!/bin/bash
# Fetches the rule lists the app carries (Resources/rule-sets): routing by country works from the first start, with
# nothing downloaded. The core still fetches newer ones itself. Addresses as go/rlios/rulesets.txt has them.
# Usage: fetch_rulesets.sh [target dir]
# Parallel downloads are bounded by RULESET_JOBS (default 4). Validated files are replaced atomically and
# unchanged files keep their mtime so local incremental builds do not rebuild needlessly.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
target=${1:-$here/Resources/rule-sets}
jobs=${RULESET_JOBS:-4}
names="geoip-cn geosite-cn geosite-geolocation-cn geosite-category-anticensorship geosite-gfw geosite-greatfire
geoip-ir geosite-ir geoip-ru geosite-ru geosite-category-ru geosite-ru-available-only-inside geoip-ru-blocked geosite-ru-blocked"
mkdir -p "$target"
fetch() {
  local name=$1 url part
  part="$target/$name.srs.part.$$"
  url=$(awk -v n="$name" '$1 == n { print $2; exit }' "$here/go/rlios/rulesets.txt")
  if [ -z "$url" ]; then
    if ! grep -qx "$name" "$here/go/rlios/rulesets.txt"; then
      echo "$name is not a list of ours" >&2
      return 1
    fi
    url="https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/${name%%-*}/${name#*-}.srs"
  fi
  if ! curl -fsSL --retry 3 --max-time 60 -o "$part" "$url"; then
    rm -f "$part"
    echo "$name: download failed ($url)" >&2
    return 1
  fi
  if [ "$(head -c 3 "$part")" != SRS ]; then
    rm -f "$part"
    echo "$name: not a rule list ($url)" >&2
    return 1
  fi
  if [ -f "$target/$name.srs" ] && cmp -s "$part" "$target/$name.srs"; then
    rm -f "$part"
  else
    mv "$part" "$target/$name.srs"
  fi
}
pids=()
failed=0
for name in $names; do
  fetch "$name" &
  pids+=("$!")
  if [ "${#pids[@]}" -ge "$jobs" ]; then
    if ! wait "${pids[0]}"; then failed=1; fi
    pids=("${pids[@]:1}")
  fi
done
if [ "${#pids[@]}" -gt 0 ]; then
  for pid in "${pids[@]}"; do
    if ! wait "$pid"; then failed=1; fi
  done
fi
du -sh "$target"
exit $failed
