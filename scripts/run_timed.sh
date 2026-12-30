#!/usr/bin/env bash
# Runs a command and prints a machine-readable duration line without changing its exit status.
# Usage: run_timed.sh <phase-name> <command> [args...]
set -uo pipefail
name=${1:?usage: run_timed.sh <phase-name> <command> [args...]}
shift
start=$SECONDS
set +e
"$@"
rc=$?
set -e
printf 'TIMING %s duration=%ss status=%s\n' "$name" "$((SECONDS - start))" "$rc"
exit "$rc"
