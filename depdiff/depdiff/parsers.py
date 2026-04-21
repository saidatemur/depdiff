"""
parsers.py – Parses Python (requirements.txt, poetry.lock) and Node (package-lock.json) dependency files.
"""
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional


@dataclass
class Dependency:
    name: str
    version: str
    locked_version: Optional[str] = None
    integrity: Optional[str] = None          # sha256 / sha512 hash from lock file
    resolved: Optional[str] = None           # download URL
    extras: List[str] = field(default_factory=list)
    ecosystem: str = "unknown"               # python | node

    def normalized_name(self) -> str:
        """Normalize package name (PEP 503 / npm lowercase)."""
        return re.sub(r"[-_.]+", "-", self.name).lower()


class RequirementsTxtParser:
    """Parse requirements.txt files."""

    COMMENT_RE = re.compile(r"\s*#.*$")
    HASH_RE = re.compile(r"--hash=(?P<algo>\w+):(?P<digest>[a-f0-9]+)", re.I)
    DEP_RE = re.compile(
        r"^(?P<name>[A-Za-z0-9_\-\.]+)"
        r"(?:\[(?P<extras>[^\]]+)\])?"
        r"\s*(?P<spec>[=!<>~^]+\s*[\w\.\*]+(?:\s*,\s*[=!<>~]+\s*[\w\.\*]+)*)?"
    )

    def parse(self, path: Path) -> Dict[str, Dependency]:
        deps: Dict[str, Dependency] = {}
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = self.COMMENT_RE.sub("", raw_line).strip()
            if not line or line.startswith("-") or line.startswith("http"):
                continue

            # Extract hashes (--hash=sha256:abc123)
            hashes = [f"{m.group('algo')}:{m.group('digest')}" for m in self.HASH_RE.finditer(line)]
            clean = self.HASH_RE.sub("", line).strip().rstrip("\\").strip()

            m = self.DEP_RE.match(clean)
            if not m:
                continue
            name = m.group("name")
            version = (m.group("spec") or "").strip().lstrip("=").strip() or "unspecified"
            extras = [e.strip() for e in (m.group("extras") or "").split(",") if e.strip()]

            dep = Dependency(
                name=name,
                version=version,
                integrity=hashes[0] if hashes else None,
                extras=extras,
                ecosystem="python",
            )
            deps[dep.normalized_name()] = dep
        return deps


class PoetryLockParser:
    """Parse poetry.lock files (TOML-like, hand-parsed to avoid dependency on tomllib availability)."""

    def parse(self, path: Path) -> Dict[str, Dependency]:
        deps: Dict[str, Dependency] = {}
        content = path.read_text(encoding="utf-8")

        # Each package block starts with [[package]]
        blocks = re.split(r"\[\[package\]\]", content)[1:]
        for block in blocks:
            name_m = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
            version_m = re.search(r'^version\s*=\s*"([^"]+)"', block, re.M)
            if not name_m or not version_m:
                continue
            name = name_m.group(1)
            version = version_m.group(1)

            # Try to get hash from [metadata.files] section (poetry.lock v2)
            hash_m = re.search(r'hash\s*=\s*"([^"]+)"', block)
            integrity = hash_m.group(1) if hash_m else None

            dep = Dependency(
                name=name,
                version=version,
                locked_version=version,
                integrity=integrity,
                ecosystem="python",
            )
            deps[dep.normalized_name()] = dep
        return deps


class PackageLockParser:
    """Parse package-lock.json (npm v2/v3 format)."""

    def parse(self, path: Path) -> Dict[str, Dependency]:
        deps: Dict[str, Dependency] = {}
        data = json.loads(path.read_text(encoding="utf-8"))

        # npm v2/v3: packages field
        packages = data.get("packages", {})
        for pkg_path, info in packages.items():
            if not pkg_path:  # root package
                continue
            # pkg_path is like "node_modules/lodash" or "node_modules/a/node_modules/b"
            name = pkg_path.rsplit("node_modules/", 1)[-1]
            version = info.get("version", "unspecified")
            integrity = info.get("integrity")  # sha512-...
            resolved = info.get("resolved")

            dep = Dependency(
                name=name,
                version=version,
                locked_version=version,
                integrity=integrity,
                resolved=resolved,
                ecosystem="node",
            )
            deps[dep.normalized_name()] = dep

        # Fallback: npm v1 dependencies field
        if not deps:
            for name, info in data.get("dependencies", {}).items():
                version = info.get("version", "unspecified")
                integrity = info.get("integrity")
                resolved = info.get("resolved")
                dep = Dependency(
                    name=name,
                    version=version,
                    locked_version=version,
                    integrity=integrity,
                    resolved=resolved,
                    ecosystem="node",
                )
                deps[dep.normalized_name()] = dep

        return deps


def detect_and_parse(path: Path) -> Dict[str, Dependency]:
    """Auto-detect file type and return parsed dependencies."""
    name = path.name.lower()
    if "requirements" in name and name.endswith(".txt"):
        return RequirementsTxtParser().parse(path)
    elif name == "poetry.lock":
        return PoetryLockParser().parse(path)
    elif "package-lock" in name and name.endswith(".json"):
        return PackageLockParser().parse(path)
    else:
        raise ValueError(f"Unsupported file: {path.name}. Supported: requirements*.txt, poetry.lock, package-lock*.json")
