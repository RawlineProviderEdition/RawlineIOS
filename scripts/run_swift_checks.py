#!/usr/bin/env python3
"""Compiles and runs all standalone Swift checks in parallel (default 3 workers), preserving exact commands."""
import concurrent.futures
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECKS = [
    ("max-renewal", ["Shared/MaxRenewal.swift", "tests/max-renewal/main.swift"]),
    ("provider-policy", ["Shared/AppGroup.swift", "Shared/Models.swift", "Shared/ProviderPolicy.swift",
                         "App/ManagedBackupPolicy.swift", "tests/provider-policy/main.swift"]),
    ("rule-copy", ["App/RuleCopyName.swift", "tests/rule-copy/main.swift"]),
    ("choice-keys", ["App/ChoiceKeys.swift", "tests/choice-keys/main.swift"]),
    ("simple-rules", ["App/RouteModels.swift", "App/SimpleRules.swift", "tests/simple-rules/main.swift"]),
    ("server-order", ["-O", "Shared/Models.swift", "Shared/AppGroup.swift", "Shared/ProviderPolicy.swift",
                      "App/ServerOrder.swift", "tests/server-order/main.swift"]),
]


def run_check(name: str, args: list[str], work: Path) -> tuple[str, int, str]:
    binary = work / name
    cmd = ["swiftc", *args, "-o", str(binary)]
    compile_result = subprocess.run(cmd, cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    output = compile_result.stdout
    if compile_result.returncode != 0:
        return name, compile_result.returncode, output
    run_result = subprocess.run([str(binary)], cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    output += run_result.stdout
    return name, run_result.returncode, output


def main() -> int:
    base = os.environ.get("RUNNER_TEMP") or None
    work = Path(tempfile.mkdtemp(prefix="rawline-swift-checks-", dir=base))
    jobs = max(1, int(os.environ.get("SWIFT_CHECKS_JOBS", "3")))
    results = []
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
            futures = [pool.submit(run_check, name, args, work) for name, args in CHECKS]
            for future in futures:
                results.append(future.result())
    finally:
        shutil.rmtree(work, ignore_errors=True)
    failed = False
    for name, rc, output in results:
        if output:
            print(output, end="" if output.endswith("\n") else "\n")
        if rc != 0:
            failed = True
            print(f"FAIL: {name} (exit {rc})", file=sys.stderr)
        else:
            print(f"PASS: {name}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
