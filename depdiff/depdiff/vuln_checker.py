"""
vuln_checker.py – Query osv.dev for known vulnerabilities of changed packages.
Uses the OSV batch query API (https://osv.dev/docs/).
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .parsers import Dependency

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
TIMEOUT = 10  # seconds


@dataclass
class Vulnerability:
    vuln_id: str
    summary: str
    severity: Optional[str] = None
    fixed_in: Optional[str] = None
    aliases: List[str] = field(default_factory=list)


@dataclass
class VulnResult:
    package_name: str
    version: str
    ecosystem: str
    vulnerabilities: List[Vulnerability] = field(default_factory=list)

    @property
    def is_vulnerable(self) -> bool:
        return len(self.vulnerabilities) > 0


def _ecosystem_label(ecosystem: str) -> str:
    return {"python": "PyPI", "node": "npm"}.get(ecosystem, "PyPI")


def _build_query(dep: Dependency) -> dict:
    return {
        "version": dep.version,
        "package": {
            "name": dep.name,
            "ecosystem": _ecosystem_label(dep.ecosystem),
        },
    }


def _parse_vuln(v: dict) -> Vulnerability:
    severity = None
    # Try CVSS severity
    for s in v.get("severity", []):
        if s.get("type") in ("CVSS_V3", "CVSS_V2"):
            severity = s.get("score")
            break
    # Try database_specific
    if not severity:
        severity = v.get("database_specific", {}).get("severity")

    fixed_in = None
    for affected in v.get("affected", []):
        for rng in affected.get("ranges", []):
            for evt in rng.get("events", []):
                if "fixed" in evt:
                    fixed_in = evt["fixed"]
                    break

    return Vulnerability(
        vuln_id=v.get("id", "UNKNOWN"),
        summary=v.get("summary", "No summary available")[:200],
        severity=severity,
        fixed_in=fixed_in,
        aliases=v.get("aliases", []),
    )


def check_vulnerabilities(
    deps: List[Dependency],
    delay: float = 0.3,
) -> Dict[str, VulnResult]:
    """
    Query OSV.dev for vulnerabilities of each dependency.
    Returns dict keyed by normalized package name.
    """
    if not deps:
        return {}

    results: Dict[str, VulnResult] = {}

    # OSV batch API allows up to 1000 queries per request
    BATCH_SIZE = 100
    for i in range(0, len(deps), BATCH_SIZE):
        batch = deps[i : i + BATCH_SIZE]
        payload = json.dumps({"queries": [_build_query(d) for d in batch]}).encode()

        try:
            req = urllib.request.Request(
                OSV_BATCH_URL,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                data = json.loads(resp.read())
        except (urllib.error.URLError, json.JSONDecodeError, TimeoutError) as exc:
            # On network failure, record empty results rather than crashing
            for dep in batch:
                results[dep.normalized_name()] = VulnResult(
                    package_name=dep.name,
                    version=dep.version,
                    ecosystem=dep.ecosystem,
                )
            print(f"[WARN] OSV API error: {exc}")
            continue

        for dep, response in zip(batch, data.get("results", [])):
            vulns = [_parse_vuln(v) for v in response.get("vulns", [])]
            results[dep.normalized_name()] = VulnResult(
                package_name=dep.name,
                version=dep.version,
                ecosystem=dep.ecosystem,
                vulnerabilities=vulns,
            )

        if i + BATCH_SIZE < len(deps):
            time.sleep(delay)  # be polite to the API

    return results
