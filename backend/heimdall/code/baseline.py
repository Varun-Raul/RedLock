"""Fingerprints, suppressions (.heimdall-ignore.yml) and baseline comparison for code scans.

Fingerprint = sha256(file | weakness family | normalised content of the flagged line | occurrence).
It survives lines moving and does not depend on which tool won the de-duplication. Dependency
findings use the package name instead of line content.

Ignore file (YAML):

    version: 1
    ignore:
      - fingerprint: 3f2a9c0d1e7b4a55          # exact finding, or ...
        reason: "Accepted: internal admin tool, not internet-facing"
        expires: 2027-03-31
        owner: alice
      - path: "tests/**"                       # ... a glob, optionally narrowed by cwe and/or rule
        cwe: CWE-798
        reason: "Fake keys used only by unit tests"
        expires: 2027-01-31

Every entry needs `reason` and `expires`. Expired or incomplete entries are not applied; they
are reported. Suppressed findings stay in every report, in their own section.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

import yaml

from ..contracts import CodeFinding
from .standards import WEAKNESS_FAMILIES, same_weakness

IGNORE_FILE = ".heimdall-ignore.yml"
SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


# ------------------------------------------------------------------ fingerprints


def weakness_key(cwe: str) -> str:
    for fam in WEAKNESS_FAMILIES:
        if cwe in fam:
            return min(fam)
    return cwe


def _normalise_code(line: str) -> str:
    return re.sub(r"\s+", " ", line).strip()


def assign_fingerprints(findings: list[CodeFinding], root: Path) -> list[CodeFinding]:
    cache: dict[str, list[str]] = {}
    seen: Counter = Counter()
    out = []
    for f in sorted(findings, key=lambda f: (f.file_path, f.line_range.start, f.cwe_id)):
        if f.source == "osv-scanner":
            package = f.title.split(":", 1)[-1].strip().split(" ")[0]
            basis = f"dep|{f.file_path}|{package.lower()}"
        else:
            if f.file_path not in cache:
                try:
                    cache[f.file_path] = (root / f.file_path).read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError:
                    cache[f.file_path] = []
            lines = cache[f.file_path]
            code = _normalise_code(lines[f.line_range.start - 1]) if 0 < f.line_range.start <= len(lines) else ""
            basis = f"code|{f.file_path}|{weakness_key(f.cwe_id)}|{code}"
        seen[basis] += 1  # identical code twice in one file stays distinguishable
        digest = hashlib.sha256(f"{basis}|{seen[basis]}".encode()).hexdigest()[:16]
        out.append(f.model_copy(update={"fingerprint": digest}))
    order = {f.finding_id: i for i, f in enumerate(findings)}
    return sorted(out, key=lambda f: order[f.finding_id])


# ------------------------------------------------------------------ suppressions


@dataclass
class IgnoreRule:
    reason: str
    expires: date
    fingerprint: str | None = None
    path: str | None = None
    cwe: str | None = None
    rule: str | None = None
    owner: str | None = None

    def matches(self, f: CodeFinding) -> bool:
        if self.fingerprint:
            return f.fingerprint == self.fingerprint
        if self.path and not fnmatch.fnmatch(f.file_path, self.path):
            return False
        # Family match: CWE-798 also covers bandit's CWE-259 for the same hard-coded credential.
        if self.cwe and not same_weakness(f.cwe_id, self.cwe):
            return False
        if self.rule and f.rule_id != self.rule:
            return False
        return bool(self.path)

    def describe(self) -> dict:
        return {"reason": self.reason, "expires": self.expires.isoformat(), "owner": self.owner,
                "matched_by": f"fingerprint {self.fingerprint}" if self.fingerprint else
                f"path {self.path}" + (f" + {self.cwe}" if self.cwe else "") + (f" + {self.rule}" if self.rule else "")}


@dataclass
class SuppressionReport:
    source: str | None = None
    applied: int = 0
    expired: list[dict] = field(default_factory=list)
    invalid: list[str] = field(default_factory=list)
    unused: list[dict] = field(default_factory=list)
    note: str = ""


def load_ignore(path: Path, today: date | None = None) -> tuple[list[IgnoreRule], SuppressionReport]:
    today = today or date.today()
    report = SuppressionReport(source=str(path))
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        report.invalid.append(f"cannot read ignore file: {exc}")
        return [], report
    rules = []
    for i, entry in enumerate(data.get("ignore", []) or [], 1):
        if not isinstance(entry, dict):
            report.invalid.append(f"entry {i}: not a mapping")
            continue
        reason, expires = str(entry.get("reason") or "").strip(), entry.get("expires")
        if not reason:
            report.invalid.append(f"entry {i}: missing reason")
            continue
        try:
            expires = expires if isinstance(expires, date) else date.fromisoformat(str(expires))
        except ValueError:
            report.invalid.append(f"entry {i}: missing or invalid expires (YYYY-MM-DD)")
            continue
        if not entry.get("fingerprint") and not entry.get("path"):
            report.invalid.append(f"entry {i}: needs a fingerprint or a path")
            continue
        rule = IgnoreRule(reason=reason, expires=expires, fingerprint=entry.get("fingerprint"),
                          path=entry.get("path"), cwe=entry.get("cwe"), rule=entry.get("rule"),
                          owner=entry.get("owner"))
        if expires < today:
            report.expired.append(rule.describe())
            continue
        rules.append(rule)
    return rules, report


def apply_suppressions(findings: list[CodeFinding], rules: list[IgnoreRule],
                       report: SuppressionReport) -> list[CodeFinding]:
    used: set[int] = set()
    out = []
    for f in findings:
        hit = next((i for i, r in enumerate(rules) if r.matches(f)), None)
        if hit is None:
            out.append(f)
            continue
        used.add(hit)
        report.applied += 1
        out.append(f.model_copy(update={"suppression": rules[hit].describe()}))
    report.unused = [r.describe() for i, r in enumerate(rules) if i not in used]
    return out


def resolve_ignore_file(root: Path, is_remote: bool, explicit: Path | None,
                        trust_repo_ignore: bool) -> tuple[Path | None, str]:
    """An explicit file always wins. A repo's own file is used for local folders, but for cloned URLs only
    with trust_repo_ignore: otherwise an untrusted repo could silence its own findings."""
    if explicit is not None:
        return explicit, ""
    candidate = root / IGNORE_FILE
    if not candidate.is_file():
        return None, ""
    if is_remote and not trust_repo_ignore:
        return None, f"{IGNORE_FILE} in the cloned repository was NOT applied (untrusted; use --trust-repo-ignore)"
    return candidate, ""


# ------------------------------------------------------------------ baseline


@dataclass
class BaselineReport:
    source: str
    new: int = 0
    unchanged: int = 0
    fixed: list[dict] = field(default_factory=list)


def compare_baseline(findings: list[CodeFinding], baseline_json: Path) -> tuple[list[CodeFinding], BaselineReport]:
    data = json.loads(baseline_json.read_text(encoding="utf-8"))
    previous = {f["fingerprint"]: f for f in data.get("findings", []) if f.get("fingerprint")}
    if data.get("findings") and not previous:
        raise ValueError(f"{baseline_json} has no fingerprints (made by an older Heimdall); re-run the baseline scan")
    report = BaselineReport(source=str(baseline_json))
    current = set()
    out = []
    for f in findings:
        current.add(f.fingerprint)
        state = "unchanged" if f.fingerprint in previous else "new"
        report.new += state == "new"
        report.unchanged += state == "unchanged"
        out.append(f.model_copy(update={"baseline_state": state}))
    report.fixed = [{"fingerprint": fp, "title": p.get("title"), "file_path": p.get("file_path"),
                     "line": p.get("line_range", {}).get("start"), "severity": p.get("severity"),
                     "cwe_id": p.get("cwe_id")} for fp, p in previous.items() if fp not in current]
    return out, report


def gate_failures(findings: list[CodeFinding], threshold: str) -> list[CodeFinding]:
    """New, unsuppressed, non-false-positive findings at or above the threshold (for CI)."""
    floor = SEVERITY_RANK[threshold.upper()]
    return [f for f in findings if f.baseline_state != "unchanged" and not f.suppressed
            and f.triage_verdict.value != "FALSE_POSITIVE" and SEVERITY_RANK[f.severity.value] >= floor]
