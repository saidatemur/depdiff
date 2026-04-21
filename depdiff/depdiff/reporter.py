"""
reporter.py – Generates terminal (ANSI) and JSON reports from scored entries.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from .scorer import ScoredEntry

RESET = "\033[0m"
BOLD = "\033[1m"
RED = "\033[91m"
YELLOW = "\033[93m"
GREEN = "\033[92m"
CYAN = "\033[96m"
MAGENTA = "\033[95m"
DIM = "\033[2m"

LEVEL_COLOR = {
    "LOW": GREEN,
    "MEDIUM": YELLOW,
    "HIGH": MAGENTA,
    "CRITICAL": RED,
}


def _supports_color() -> bool:
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def _color(text: str, code: str) -> str:
    if _supports_color():
        return f"{code}{text}{RESET}"
    return text


def print_terminal_report(
    entries: List[ScoredEntry],
    old_path: Path,
    new_path: Path,
    skip_unchanged: bool = True,
) -> None:
    print()
    print(_color("=" * 65, BOLD))
    print(_color("  DepDiff – Supply Chain Security Report", BOLD + CYAN))
    print(_color("=" * 65, BOLD))
    print(f"  Old snapshot : {old_path}")
    print(f"  New snapshot : {new_path}")
    print(f"  Generated at : {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
    print(_color("-" * 65, DIM))

    if not entries:
        print(_color("  ✓ No security-relevant changes detected.", GREEN))
        print()
        return

    critical = [e for e in entries if e.risk_level == "CRITICAL"]
    high = [e for e in entries if e.risk_level == "HIGH"]
    medium = [e for e in entries if e.risk_level == "MEDIUM"]
    low = [e for e in entries if e.risk_level == "LOW"]

    print(f"  Packages changed : {len(entries)}")
    print(
        f"  Risk breakdown   : "
        f"{_color(f'{len(critical)} CRITICAL', RED)}  "
        f"{_color(f'{len(high)} HIGH', MAGENTA)}  "
        f"{_color(f'{len(medium)} MEDIUM', YELLOW)}  "
        f"{_color(f'{len(low)} LOW', GREEN)}"
    )
    print(_color("-" * 65, DIM))

    for entry in entries:
        color = LEVEL_COLOR.get(entry.risk_level, RESET)
        label = _color(f"[{entry.risk_level:8s}]", color + BOLD)
        print(f"\n{label} {_color(entry.diff.name, BOLD)}  ({entry.diff.ecosystem})")
        print(f"         {entry.diff.summary()}")
        print(f"         Score: {entry.final_score}/100")

        for reason in entry.diff.risk_reasons + entry.summary_lines:
            print(f"         {_color('•', YELLOW)} {reason}")

        if entry.diff.typosquat_candidates:
            print(
                f"         {_color('⚠ Typosquat alert:', RED)} similar to: "
                + ", ".join(entry.diff.typosquat_candidates)
            )

    print()
    print(_color("=" * 65, BOLD))

    if critical:
        print(_color("  ⛔  ACTION REQUIRED: CRITICAL issues found!", RED + BOLD))
    elif high:
        print(_color("  ⚠   High-risk changes detected — review carefully.", YELLOW + BOLD))
    else:
        print(_color("  ✓   Review complete.", GREEN))
    print()


def write_json_report(
    entries: List[ScoredEntry],
    old_path: Path,
    new_path: Path,
    output_path: Path,
) -> None:
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "old_snapshot": str(old_path),
        "new_snapshot": str(new_path),
        "summary": {
            "total_changed": len(entries),
            "critical": sum(1 for e in entries if e.risk_level == "CRITICAL"),
            "high": sum(1 for e in entries if e.risk_level == "HIGH"),
            "medium": sum(1 for e in entries if e.risk_level == "MEDIUM"),
            "low": sum(1 for e in entries if e.risk_level == "LOW"),
        },
        "findings": [e.to_dict() for e in entries],
    }
    output_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[INFO] JSON report saved → {output_path}")


def exit_code(entries: List[ScoredEntry]) -> int:
    """Return non-zero exit code if CRITICAL or HIGH findings exist (for CI gating)."""
    if any(e.risk_level == "CRITICAL" for e in entries):
        return 2
    if any(e.risk_level == "HIGH" for e in entries):
        return 1
    return 0
