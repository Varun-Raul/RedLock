"""Code scan orchestration: target -> local scanners -> normalise -> dedupe -> standards -> (triage) -> result.

Usage: `python -m heimdall scan <path-or-git-url> [--triage none|ollama|openai]`.
"""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import Callable

from ..contracts import CodeFinding, LineRange, utcnow
from ..llm import GuardedLLM, StructuredModel
from ..privacy import AuditLog, PrivacyGate, redact
from .scanners import (
    INSTALLED_DIRS, RawHit, Target, ToolRun, inventory, open_target, run_ai_rules, run_bandit, run_builtin_secrets, run_gitleaks,
    run_osv, run_semgrep,
)
from .baseline import (
    SuppressionReport, apply_suppressions, assign_fingerprints, compare_baseline, load_ignore, resolve_ignore_file,
)
from .standards import cvss_score, default_vector, owasp_for, same_weakness, severity_for
from .triage import triage_findings

FIX_HINTS = {
    "CWE-89": "Use parameterised queries (placeholders) instead of building SQL strings.",
    "CWE-78": "Avoid shell=True; pass an argument list and validate inputs against an allowlist.",
    "CWE-95": "Never eval/exec untrusted or model-generated text; parse into a constrained format instead.",
    "CWE-94": "Do not compile or execute dynamic code; use a safe interpreter or a fixed set of operations.",
    "CWE-502": "Do not deserialize untrusted data with pickle/yaml.load; use json or yaml.safe_load.",
    "CWE-798": "Move the secret to a secret manager or environment variable and rotate the exposed value.",
    "CWE-327": "Use a modern algorithm (e.g. SHA-256+ for integrity, bcrypt/argon2 for passwords).",
    "CWE-328": "Use SHA-256 or stronger; for passwords use a dedicated password hash.",
    "CWE-22": "Resolve paths and verify they stay inside an allowed base directory.",
    "CWE-295": "Keep TLS certificate verification enabled.",
    "CWE-250": "Put an authorization/policy check outside the model in front of the tool; scope its permissions.",
    "CWE-1427": "Keep untrusted text out of the system prompt; enforce rules outside the model.",
}


@dataclass
class ScanResult:
    target: str
    commit: str | None
    started_at: datetime
    finished_at: datetime
    inventory: dict
    tools: list[ToolRun]
    findings: list[CodeFinding]
    privacy: dict = field(default_factory=dict)
    suppressions: dict = field(default_factory=dict)
    baseline: dict | None = None


def _finding_id(h: RawHit) -> str:
    return "H-" + hashlib.sha1(f"{h.file_path}:{h.line}:{h.cwe}:{h.rule_id}".encode()).hexdigest()[:10]


# On a merge, the more specific source wins (it carries the better CWE and explanation).
SOURCE_PRIORITY = {"heimdall_ai_rules": 5, "semgrep": 4, "osv-scanner": 4, "gitleaks": 3, "bandit": 2,
                   "heimdall_secrets": 1, "llm_red": 0}


def dedupe(hits: list[RawHit]) -> list[tuple[RawHit, list[str]]]:
    """Same file + same weakness family within 3 lines -> one finding; keep the most specific source."""
    kept: list[tuple[RawHit, list[str]]] = []
    for h in sorted(hits, key=lambda h: (-SOURCE_PRIORITY.get(h.source, 0), -h.confidence)):
        if h.source == "osv-scanner":  # one finding per package already; adjacent lines are different packages
            kept.append((h, []))
            continue
        for k, also in kept:
            if k.source == "osv-scanner":
                continue
            if k.file_path == h.file_path and same_weakness(k.cwe, h.cwe) and abs(k.line - h.line) <= 3:
                also.append(f"{h.source}:{h.rule_id}")
                break
        else:
            kept.append((h, []))
    return sorted(kept, key=lambda x: (x[0].file_path, x[0].line))


LOW_VECTOR = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"  # 3.7 LOW
MEDIUM_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"  # 6.5 MEDIUM


def initial_vector(h: RawHit) -> str:
    """The scanner's own rating is a ceiling: only HIGH-rated (or unrated) hits get the worst-case CWE default."""
    worst = default_vector(h.cwe)
    rating = (h.tool_severity or "").upper()
    if rating == "LOW":
        return LOW_VECTOR
    if rating == "MEDIUM" and cvss_score(worst) > cvss_score(MEDIUM_VECTOR):
        return MEDIUM_VECTOR
    return worst


def normalise(h: RawHit, also: list[str]) -> CodeFinding:
    if h.advisory_score is not None:  # published advisory score (dependencies): use it, there is no vector
        vector, score, basis = None, h.advisory_score, "advisory"
    else:
        vector = initial_vector(h)
        score, basis = cvss_score(vector), "default_for_cwe"
    end = min(max(h.end_line, h.line), h.line + 39)
    explanation = h.detail + (f"\nAlso reported by: {', '.join(sorted(set(also)))}." if also else "")
    return CodeFinding(
        finding_id=_finding_id(h), source=h.source, rule_id=h.rule_id, file_path=h.file_path,
        line_range=LineRange(start=h.line, end=end), cwe_id=h.cwe, owasp_top10=owasp_for(h.cwe),
        owasp_llm=[h.owasp_llm] if h.owasp_llm else [], cvss_vector=vector, cvss_score=score, cvss_basis=basis,
        severity=severity_for(score), confidence=h.confidence, title=h.title, explanation=explanation,
        fix_hint=h.fix or FIX_HINTS.get(h.cwe, "Review the flagged code and apply the fix for this CWE."),
    )


RUNNERS = {"bandit": run_bandit, "semgrep": run_semgrep, "gitleaks": run_gitleaks, "osv-scanner": run_osv,
           "heimdall_secrets": run_builtin_secrets, "heimdall_ai_rules": run_ai_rules}


def scan(target_spec: str, *, triage_model: StructuredModel | None = None, triage_limit: int = 25,
         run_id: str = "scan", tools: list[str] | None = None,
         second_opinion: Callable[[str], bool] | None = None, ignore_file: Path | None = None,
         trust_repo_ignore: bool = False, baseline: Path | None = None, today: date | None = None,
         anonymous: bool = False, on_progress: Callable[[str, str, int, int], None] | None = None) -> ScanResult:
    """`tools` restricts which scanners run (default: all), e.g. ["bandit"] for a baseline.
    `second_opinion` is a local DLP check run on every excerpt before triage (fails closed).
    `ignore_file` / the repo's own .heimdall-ignore.yml suppress accepted findings (listed, never hidden);
    `baseline` is a previous report.json to mark findings new/unchanged and list fixed ones.
    `anonymous` clones without the user's git sign-in. `on_progress(phase, message, done, total)` is called before
    each scanner and before triage; an exception from it stops the scan."""
    started = utcnow()
    unknown = set(tools or []) - set(RUNNERS)
    if unknown:
        raise ValueError(f"unknown tools {sorted(unknown)}; choose from {sorted(RUNNERS)}")
    target: Target = open_target(target_spec, anonymous)
    try:
        inv = inventory(target.root)
        tool_runs, hits = [], []
        chosen = [name for name in RUNNERS if tools is None or name in tools]
        report = on_progress or (lambda *_: None)
        for done, name in enumerate(chosen):
            report("SCAN", f"Running {name}", done, len(chosen))
            runner = RUNNERS[name]
            try:
                tool, found = runner(target.root)
            except Exception as exc:  # one broken scanner must not abort the scan or look like a clean result
                tool, found = ToolRun(name, "failed", note=f"crashed: {type(exc).__name__}: {str(exc)[:160]}"), []
            found = [h for h in found if not INSTALLED_DIRS & set(h.file_path.split("/")[:-1])]
            if tool.status == "ran":
                tool.hits = len(found)
            tool_runs.append(tool)
            hits += found
        # Scanner messages can quote the matched value (bandit B105 does): mask before anything is stored.
        secrets = {h.secret_value for h in hits if h.secret_value}
        for h in hits:
            h.title = redact(h.title, secrets).text
            h.detail = redact(h.detail, secrets).text
        findings = assign_fingerprints([normalise(h, also) for h, also in dedupe(hits)], target.root)

        is_remote = target.display.startswith(("https://", "git@"))
        path, note = resolve_ignore_file(target.root, is_remote, ignore_file, trust_repo_ignore)
        sup = SuppressionReport(note=note)
        if path is not None:
            rules, sup = load_ignore(path, today)
            sup.note = note
            findings = apply_suppressions(findings, rules, sup)

        privacy: dict = {"model_calls": 0, "triage": "off"}
        if triage_model is not None:
            report("AI_REVIEW", "Reviewing findings", len(chosen), len(chosen))
            gate = PrivacyGate(target.root, known_secrets=secrets, second_opinion=second_opinion)
            audit = AuditLog()
            llm = GuardedLLM(triage_model, gate, audit, run_id=run_id, max_calls=triage_limit)
            findings = triage_findings(findings, llm, limit=triage_limit)
            leaks = audit.leaked(sorted(secrets))
            privacy = {
                "triage": triage_model.name, "model_calls": len(audit.entries()),
                "local_dlp_check": getattr(second_opinion, "model", None) if second_opinion else "off",
                "lines_disclosed": sum(gate.disclosure_stats().values()),
                "files_touched": len(gate.disclosure_stats()),
                "blocked": [b.model_dump(mode="json") for b in gate.blocked],
                "known_secrets_in_payloads": len(leaks), "audit_chain_valid": audit.verify(),
                "audit_head": audit.head(),
                "payloads": [{"seq": e.seq, "node": e.node_name, "ref": e.ref_id, "sha256": e.payload_sha256}
                             for e in audit.entries()],
            }
        base_report = None
        if baseline is not None:
            findings, br = compare_baseline(findings, baseline)
            base_report = asdict(br)
        return ScanResult(target.display, target.commit, started, utcnow(), inv, tool_runs, findings, privacy,
                          suppressions=asdict(sup), baseline=base_report)
    finally:
        target.close()
