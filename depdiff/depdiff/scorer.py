"""
scorer.py – Combines diff entries with vulnerability data to produce a final risk report.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .differ import DiffEntry, ChangeType
from .vuln_checker import VulnResult


RISK_LEVELS = {
    (0, 20): "LOW",
    (21, 49): "MEDIUM",
    (50, 79): "HIGH",
    (80, 999): "CRITICAL",
}


def _risk_label(score: int) -> str:
    for (lo, hi), label in RISK_LEVELS.items():
        if lo <= score <= hi:
            return label
    return "CRITICAL"


@dataclass
class ScoredEntry:
    diff: DiffEntry
    vuln_result: Optional[VulnResult] = None
    final_score: int = 0
    risk_level: str = "LOW"
    summary_lines: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "package": self.diff.name,
            "ecosystem": self.diff.ecosystem,
            "change": self.diff.change_type.value,
            "risk_level": self.risk_level,
            "risk_score": self.final_score,
            "reasons": self.diff.risk_reasons + self.summary_lines,
            "typosquat_candidates": self.diff.typosquat_candidates,
            "vulnerabilities": [
                {
                    "id": v.vuln_id,
                    "summary": v.summary,
                    "severity": v.severity,
                    "fixed_in": v.fixed_in,
                    "aliases": v.aliases,
                }
                for v in (self.vuln_result.vulnerabilities if self.vuln_result else [])
            ],
            "old_version": self.diff.old_dep.version if self.diff.old_dep else None,
            "new_version": self.diff.new_dep.version if self.diff.new_dep else None,
        }


def score_entries(
    diff_entries: List[DiffEntry],
    vuln_map: Dict[str, VulnResult],
) -> List[ScoredEntry]:
    """
    Enrich diff entries with vulnerability data and compute final risk score.
    """
    scored: List[ScoredEntry] = []

    for entry in diff_entries:
        if entry.change_type == ChangeType.UNCHANGED:
            continue

        vuln = vuln_map.get(entry.name)
        extra_score = 0
        extra_lines: List[str] = []

        if vuln and vuln.is_vulnerable:
            count = len(vuln.vulnerabilities)
            extra_lines.append(f"{count} known CVE(s) found in this version")
            extra_score += min(count * 15, 60)  # cap at +60

            for v in vuln.vulnerabilities[:3]:  # show top 3
                line = f"  → {v.vuln_id}: {v.summary[:80]}"
                if v.fixed_in:
                    line += f" (fixed in {v.fixed_in})"
                extra_lines.append(line)

        final = min(entry.risk_score + extra_score, 100)

        scored.append(
            ScoredEntry(
                diff=entry,
                vuln_result=vuln,
                final_score=final,
                risk_level=_risk_label(final),
                summary_lines=extra_lines,
            )
        )

    return sorted(scored, key=lambda e: e.final_score, reverse=True)
