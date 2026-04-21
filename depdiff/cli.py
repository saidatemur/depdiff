#!/usr/bin/env python3
"""
DepDiff CLI – Dependency Change Security Analyzer
Usage:
    depdiff <old_file> <new_file> [options]

Supported file types:
    requirements.txt, poetry.lock, package-lock.json
"""
from __future__ import annotations

import argparse
import sys
import time
import tracemalloc
from pathlib import Path

from depdiff.parsers import detect_and_parse
from depdiff.differ import diff, ChangeType
from depdiff.vuln_checker import check_vulnerabilities
from depdiff.scorer import score_entries
from depdiff.reporter import print_terminal_report, write_json_report, exit_code


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="depdiff",
        description="DepDiff – Detect security risks in dependency changes",
    )
    parser.add_argument("old", metavar="OLD_FILE", help="Old dependency file (baseline)")
    parser.add_argument("new", metavar="NEW_FILE", help="New dependency file (to compare)")
    parser.add_argument(
        "--no-vuln",
        action="store_true",
        help="Skip vulnerability lookup (OSV.dev). Useful for offline/CI speed.",
    )
    parser.add_argument(
        "--json",
        metavar="OUTPUT.json",
        help="Write JSON report to file",
    )
    parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "any"],
        default="high",
        help="Exit with non-zero code when risk is at least this level (default: high)",
    )
    parser.add_argument(
        "--perf",
        action="store_true",
        help="Print performance stats (time, memory)",
    )

    args = parser.parse_args(argv)

    if args.perf:
        tracemalloc.start()
    t0 = time.perf_counter()

    old_path = Path(args.old)
    new_path = Path(args.new)

    for p in (old_path, new_path):
        if not p.exists():
            print(f"[ERROR] File not found: {p}", file=sys.stderr)
            sys.exit(1)

    # 1. Parse
    print(f"[INFO] Parsing {old_path.name} ...")
    old_deps = detect_and_parse(old_path)
    print(f"[INFO] Parsing {new_path.name} ...")
    new_deps = detect_and_parse(new_path)
    print(f"[INFO] Old: {len(old_deps)} packages  |  New: {len(new_deps)} packages")

    # 2. Diff
    diff_entries = diff(old_deps, new_deps, known_packages=list(old_deps.keys()))
    changed = [e for e in diff_entries if e.change_type != ChangeType.UNCHANGED]
    print(f"[INFO] {len(changed)} package(s) changed")

    # 3. Vulnerability check
    vuln_map = {}
    if not args.no_vuln and changed:
        print(f"[INFO] Querying OSV.dev for {len(changed)} package(s)...")
        check_targets = [e.new_dep or e.old_dep for e in changed if (e.new_dep or e.old_dep)]
        vuln_map = check_vulnerabilities(check_targets)

    # 4. Score
    scored = score_entries(diff_entries, vuln_map)

    # 5. Report
    print_terminal_report(scored, old_path, new_path)

    if args.json:
        write_json_report(scored, old_path, new_path, Path(args.json))

    # 6. Performance stats
    if args.perf:
        elapsed = time.perf_counter() - t0
        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        print(f"[PERF] Time    : {elapsed:.3f}s")
        print(f"[PERF] Memory  : current={current/1024:.1f} KB  peak={peak/1024:.1f} KB")

    # 7. Exit code for CI gating
    code = exit_code(scored)
    fail_map = {"critical": 2, "high": 1, "medium": 0, "any": 0}
    # Adjust threshold based on --fail-on
    if args.fail_on == "medium" and any(e.risk_level in ("MEDIUM", "HIGH", "CRITICAL") for e in scored):
        sys.exit(max(code, 1))
    elif args.fail_on == "any" and scored:
        sys.exit(max(code, 1))
    elif args.fail_on == "critical" and code == 2:
        sys.exit(2)
    else:
        sys.exit(code)


if __name__ == "__main__":
    main()
