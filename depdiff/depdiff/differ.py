"""
differ.py – Compares two snapshots of dependency dicts and produces structured diff results.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional

from .parsers import Dependency


class ChangeType(str, Enum):
    ADDED = "added"
    REMOVED = "removed"
    UPGRADED = "upgraded"
    DOWNGRADED = "downgraded"
    HASH_CHANGED = "hash_changed"
    URL_CHANGED = "url_changed"
    UNCHANGED = "unchanged"


RISK_WEIGHTS: Dict[ChangeType, int] = {
    ChangeType.ADDED: 40,
    ChangeType.REMOVED: 10,
    ChangeType.UPGRADED: 20,
    ChangeType.DOWNGRADED: 50,       # downgrades are suspicious (may reintroduce known CVEs)
    ChangeType.HASH_CHANGED: 90,     # same version, different hash = CRITICAL
    ChangeType.URL_CHANGED: 70,
    ChangeType.UNCHANGED: 0,
}


@dataclass
class DiffEntry:
    name: str
    ecosystem: str
    change_type: ChangeType
    old_dep: Optional[Dependency] = None
    new_dep: Optional[Dependency] = None
    risk_score: int = 0
    risk_reasons: List[str] = field(default_factory=list)
    typosquat_candidates: List[str] = field(default_factory=list)

    def summary(self) -> str:
        match self.change_type:
            case ChangeType.ADDED:
                return f"+ {self.name} @ {self.new_dep.version if self.new_dep else '?'}"
            case ChangeType.REMOVED:
                return f"- {self.name} @ {self.old_dep.version if self.old_dep else '?'}"
            case ChangeType.UPGRADED:
                return f"↑ {self.name}: {self.old_dep.version} → {self.new_dep.version}"
            case ChangeType.DOWNGRADED:
                return f"↓ {self.name}: {self.old_dep.version} → {self.new_dep.version} ⚠"
            case ChangeType.HASH_CHANGED:
                return f"🔴 {self.name} @ {self.new_dep.version} — HASH CHANGED (CRITICAL)"
            case ChangeType.URL_CHANGED:
                return f"⚠ {self.name} — resolved URL changed"
            case _:
                return f"  {self.name} (unchanged)"


def _parse_semver(version: str):
    """Return (major, minor, patch) tuple or None."""
    m = re.match(r"(\d+)\.(\d+)\.?(\d*)", version.lstrip("=^~v"))
    if m:
        return tuple(int(x) if x else 0 for x in m.groups())
    return None


def _determine_version_change(old_v: str, new_v: str) -> ChangeType:
    old_t = _parse_semver(old_v)
    new_t = _parse_semver(new_v)
    if old_t and new_t:
        if new_t > old_t:
            return ChangeType.UPGRADED
        elif new_t < old_t:
            return ChangeType.DOWNGRADED
    return ChangeType.UPGRADED  # version changed but can't parse semver → treat as upgrade


def _typosquat_candidates(name: str, all_names: List[str], threshold: int = 2) -> List[str]:
    """Return known package names that are within Levenshtein distance of `name`."""
    def lev(a: str, b: str) -> int:
        if len(a) < len(b):
            a, b = b, a
        prev = list(range(len(b) + 1))
        for i, ca in enumerate(a):
            curr = [i + 1]
            for j, cb in enumerate(b):
                curr.append(min(prev[j] + (ca != cb), curr[j] + 1, prev[j + 1] + 1))
            prev = curr
        return prev[-1]

    return [n for n in all_names if n != name and lev(name, n) <= threshold]


def diff(
    old_deps: Dict[str, Dependency],
    new_deps: Dict[str, Dependency],
    known_packages: Optional[List[str]] = None,
) -> List[DiffEntry]:
    """
    Compare old_deps vs new_deps and return list of DiffEntry objects sorted by risk_score descending.
    """
    entries: List[DiffEntry] = []
    all_keys = set(old_deps) | set(new_deps)
    known_packages = known_packages or []

    for key in all_keys:
        old = old_deps.get(key)
        new = new_deps.get(key)

        if old and not new:
            entry = DiffEntry(
                name=key,
                ecosystem=old.ecosystem,
                change_type=ChangeType.REMOVED,
                old_dep=old,
                risk_score=RISK_WEIGHTS[ChangeType.REMOVED],
                risk_reasons=["Package removed — verify intentional removal"],
            )

        elif new and not old:
            reasons = ["New dependency introduced"]
            score = RISK_WEIGHTS[ChangeType.ADDED]
            typo_hits = _typosquat_candidates(key, known_packages) if known_packages else []
            if typo_hits:
                reasons.append(f"Possible typosquatting — similar names: {', '.join(typo_hits)}")
                score += 30
            if new.integrity is None:
                reasons.append("No integrity hash present")
                score += 10
            entry = DiffEntry(
                name=key,
                ecosystem=new.ecosystem,
                change_type=ChangeType.ADDED,
                new_dep=new,
                risk_score=score,
                risk_reasons=reasons,
                typosquat_candidates=typo_hits,
            )

        else:  # both present
            reasons: List[str] = []
            score = 0
            change = ChangeType.UNCHANGED

            # Check hash change (same version, different hash = tampering)
            if (
                old.version == new.version
                and old.integrity
                and new.integrity
                and old.integrity != new.integrity
            ):
                change = ChangeType.HASH_CHANGED
                score = RISK_WEIGHTS[ChangeType.HASH_CHANGED]
                reasons.append(
                    f"Integrity hash mismatch for same version {old.version} — possible tampering!"
                )

            # Check URL change
            elif old.resolved and new.resolved and old.resolved != new.resolved:
                change = ChangeType.URL_CHANGED
                score = RISK_WEIGHTS[ChangeType.URL_CHANGED]
                reasons.append(f"Download URL changed: {old.resolved} → {new.resolved}")

            # Check version change
            elif old.version != new.version:
                change = _determine_version_change(old.version, new.version)
                score = RISK_WEIGHTS[change]
                if change == ChangeType.DOWNGRADED:
                    reasons.append(
                        f"Version downgraded {old.version} → {new.version} — "
                        "may re-introduce known vulnerabilities"
                    )
                else:
                    reasons.append(f"Version updated {old.version} → {new.version}")
                    if new.integrity is None:
                        reasons.append("No integrity hash in new version")
                        score += 5

            entry = DiffEntry(
                name=key,
                ecosystem=(new or old).ecosystem,
                change_type=change,
                old_dep=old,
                new_dep=new,
                risk_score=score,
                risk_reasons=reasons,
            )

        entries.append(entry)

    return sorted(entries, key=lambda e: e.risk_score, reverse=True)
