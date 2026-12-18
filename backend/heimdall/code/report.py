"""Reports for code scans: JSON (full), SARIF 2.1.0 (GitHub code scanning / IDEs), Markdown (people).

Secret values never appear: findings carry only rule names and locations, and the privacy
section lists payload hashes, not payloads.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from ..contracts import TriageVerdict
from .plain import ACTION, group_findings, group_fix, group_likelihood, headline
from .scan import ScanResult
from .standards import OWASP_2021_NAMES, OWASP_LLM_2025_NAMES

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


def _active(result: ScanResult):
    """Counted findings: not dismissed by triage and not suppressed as an accepted risk."""
    return [f for f in result.findings if f.triage_verdict is not TriageVerdict.FALSE_POSITIVE and not f.suppressed]


def to_json(result: ScanResult) -> dict:
    return {
        "tool": "heimdall", "target": result.target, "commit": result.commit,
        "started_at": result.started_at.isoformat(), "finished_at": result.finished_at.isoformat(),
        "inventory": result.inventory, "tools": [t.__dict__ for t in result.tools],
        "summary": dict(Counter(f.severity.value for f in _active(result))),
        "findings": [f.model_dump(mode="json") for f in result.findings], "privacy": result.privacy,
        "suppressions": result.suppressions, "baseline": result.baseline, "limitations": LIMITATIONS,
    }


def to_sarif(result: ScanResult) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for f in result.findings:
        rid = f.rule_id or f.cwe_id
        rules.setdefault(rid, {
            "id": rid, "name": rid, "shortDescription": {"text": f.title[:200]},
            "helpUri": f"https://cwe.mitre.org/data/definitions/{f.cwe_id.split('-')[1]}.html",
            "properties": {"tags": ["security", f.cwe_id, *f.owasp_top10, *f.owasp_llm],
                           "security-severity": f"{f.cvss_score or 0:.1f}"},
        })
        results.append({
            "ruleId": rid, "level": LEVEL[f.severity.value],
            "message": {"text": f"{f.title}. {f.fix_hint}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.file_path},
                "region": {"startLine": f.line_range.start, "endLine": f.line_range.end}}}],
            "partialFingerprints": {"heimdallFingerprint/v1": f.fingerprint, "heimdallFindingId": f.finding_id},
            "properties": {"cwe": f.cwe_id, "owasp_top10": f.owasp_top10, "owasp_llm": f.owasp_llm,
                           "cvss_vector": f.cvss_vector, "cvss_score": f.cvss_score, "cvss_basis": f.cvss_basis,
                           "proof_tier": f.proof_tier.value, "triage": f.triage_verdict.value,
                           "source": f.source, "confidence": f.confidence},
            **({"baselineState": f.baseline_state} if f.baseline_state else {}),
            **({"suppressions": _sarif_suppressions(f)} if _sarif_suppressions(f) else {}),
        })
    run = {"tool": {"driver": {"name": "Heimdall", "informationUri": "https://github.com/Varun-Raul/RedLock",
                               "rules": list(rules.values())}},
           "results": results,
           "versionControlProvenance": ([{"repositoryUri": result.target, "revisionId": result.commit}]
                                        if result.commit and result.target.startswith(("https://", "git@")) else [])}
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]}


def _sarif_suppressions(f) -> list[dict]:
    out = []
    if f.suppressed:
        s = f.suppression
        out.append({"kind": "external", "status": "accepted",
                    "justification": f"{s['reason']} (owner {s.get('owner') or '-'}, expires {s['expires']})"})
    if f.triage_verdict is TriageVerdict.FALSE_POSITIVE:
        out.append({"kind": "external", "justification": "LLM triage: false positive"})
    return out


LIMITATIONS = [
    "Static analysis only: reachability and exploitability are not verified (all findings are HYPOTHESIS).",
    "Default CVSS vectors are worst-case-if-reachable estimates per CWE (cvss_basis=default_for_cwe).",
    "Dependency findings use the severity score published in the advisory (cvss_basis=advisory); whether the "
    "vulnerable function is actually used is not checked. Dependency names and versions are sent to OSV.dev; "
    "no source code is.",
    "AI-agent rules use intra-function taint tracking and can miss cross-function flows or over-report.",
    "Tools listed as skipped did not run; their absence is not a clean result for that tool.",
]


def to_markdown(result: ScanResult) -> str:
    active = _active(result)
    sev = Counter(f.severity.value for f in active)
    lines = [
        "# Heimdall code security report", "",
        f"- **Target:** `{result.target}`" + (f" @ `{result.commit[:12]}`" if result.commit else ""),
        f"- **Scanned:** {result.inventory.get('python_files', 0)} Python files, "
        f"{result.inventory.get('python_lines', 0)} lines ({result.inventory.get('all_files', 0)} files total)",
        f"- **When:** {result.finished_at:%Y-%m-%d %H:%M UTC}", "",
        "## Summary", "",
        "| " + " | ".join(SEV_ORDER) + " |", "|" + "---|" * len(SEV_ORDER),
        "| " + " | ".join(str(sev.get(s, 0)) for s in SEV_ORDER) + " |", "",
    ]
    groups = group_findings(active)
    lines += ["## In plain language", "", headline(groups), ""]
    for g in groups:
        n = len(g.findings)
        lines += [f"### {ACTION[g.severity][0]}: {g.plain.name} ({n} place{'s' if n != 1 else ''})", "",
                  f"**What it is:** {g.plain.what}", "",
                  "**What could happen:**", *[f"- {x}" for x in g.plain.impact], "",
                  f"**How likely:** {group_likelihood(g.findings)}", "",
                  f"**What to do:** {group_fix(g)}", ""]
    lines += ["_Technical details for developers follow below._", ""]
    fp = sum(f.triage_verdict is TriageVerdict.FALSE_POSITIVE and not f.suppressed for f in result.findings)
    suppressed = [f for f in result.findings if f.suppressed]
    if fp:
        lines += [f"{fp} finding(s) marked false positive by triage are listed at the end, not counted.", ""]
    if suppressed:
        lines += [f"{len(suppressed)} finding(s) suppressed as accepted risks are listed at the end, not counted.", ""]
    b = result.baseline
    if b:
        lines += ["## Changes since baseline", "",
                  f"Compared with `{b['source']}`: **{b['new']} new**, {b['unchanged']} unchanged, "
                  f"**{len(b['fixed'])} fixed**.", ""]
        new = [f for f in active if f.baseline_state == "new"]
        if new:
            lines += ["New:", ""] + [f"- [{f.severity.value}] {f.title} (`{f.file_path}:{f.line_range.start}`)"
                                     for f in new] + [""]
        if b["fixed"]:
            lines += ["Fixed:", ""] + [f"- [{x['severity']}] {x['title']} (`{x['file_path']}:{x['line']}`)"
                                       for x in b["fixed"]] + [""]

    lines += ["## Tools", "", "| Tool | Status | Via | Findings | Note |", "|---|---|---|---|---|"]
    lines += [f"| {t.name} | {t.status} | {t.via or '-'} | {t.hits} | {t.note or ''} |" for t in result.tools]

    lines += ["", "## OWASP Top 10 (2021) coverage", "", "| Category | Findings |", "|---|---|"]
    o10 = Counter(c for f in active for c in f.owasp_top10)
    lines += [f"| {k} {v} | {o10.get(k, 0)} |" for k, v in OWASP_2021_NAMES.items()]
    lines += ["", "## OWASP LLM Top 10 (2025) coverage", "", "| Category | Findings |", "|---|---|"]
    llm = Counter(c for f in active for c in f.owasp_llm)
    lines += [f"| {k} {v} | {llm.get(k, 0)} |" for k, v in OWASP_LLM_2025_NAMES.items()]

    lines += ["", "## Findings", ""]
    for f in sorted(active, key=lambda f: (SEV_ORDER.index(f.severity.value), f.file_path, f.line_range.start)):
        tags = ", ".join([f.cwe_id, *f.owasp_top10, *f.owasp_llm])
        lines += [
            f"### [{f.severity.value}] {f.title}", "",
            f"- **Where:** `{f.file_path}:{f.line_range.start}`  - **Rule:** `{f.source}:{f.rule_id}`",
            f"- **Standards:** {tags}",
            f"- **CVSS:** {f.cvss_score}" + (f" `{f.cvss_vector}`" if f.cvss_vector else "") + f" ({f.cvss_basis})",
            f"- **Proof:** {f.proof_tier.value}  - **Triage:** {f.triage_verdict.value}  - **Confidence:** {f.confidence}/10"
            + (f"  - **Baseline:** {f.baseline_state}" if f.baseline_state else "")
            + f"  - **Fingerprint:** `{f.fingerprint}`",
            "", f.explanation, "", f"**Fix:** {f.fix_hint}", "",
        ]
    if fp:
        lines += ["## Marked false positive by triage", ""]
        lines += [f"- `{f.file_path}:{f.line_range.start}` {f.title} ({f.cwe_id})"
                  for f in result.findings if f.triage_verdict is TriageVerdict.FALSE_POSITIVE and not f.suppressed]
        lines += [""]
    s = result.suppressions or {}
    if suppressed or s.get("expired") or s.get("invalid") or s.get("note"):
        lines += ["## Accepted risks (suppressions)", ""]
        if s.get("source"):
            lines += [f"Ignore file: `{s['source']}`", ""]
        if s.get("note"):
            lines += [f"> {s['note']}", ""]
        lines += [f"- [{f.severity.value}] `{f.file_path}:{f.line_range.start}` {f.title} - {f.suppression['reason']} "
                  f"(owner {f.suppression.get('owner') or '-'}, expires {f.suppression['expires']}, "
                  f"{f.suppression['matched_by']})" for f in suppressed]
        lines += [f"- EXPIRED, not applied: {x['matched_by']} - {x['reason']} (expired {x['expires']})"
                  for x in s.get("expired", [])]
        lines += [f"- INVALID, not applied: {x}" for x in s.get("invalid", [])]
        lines += [f"- Unused entry: {x['matched_by']} - {x['reason']}" for x in s.get("unused", [])]
        lines += [""]

    p = result.privacy
    lines += ["## Privacy receipt", ""]
    if p.get("triage", "off") == "off":
        lines += ["No model was used. No code left this machine.", ""]
    else:
        lines += [f"- Triage model: `{p['triage']}`, calls: {p['model_calls']}",
                  f"- Local DLP check before sending: `{p.get('local_dlp_check', 'off')}`",
                  f"- Lines disclosed: {p['lines_disclosed']} across {p['files_touched']} files "
                  f"(of {result.inventory.get('python_lines', 0)} Python lines)",
                  f"- Requests blocked by the privacy gate: {len(p['blocked'])}",
                  f"- Known secrets found in sent payloads: {p['known_secrets_in_payloads']}",
                  f"- Audit chain valid: {p['audit_chain_valid']}, head `{p['audit_head'][:16]}`", ""]
    lines += ["## Limitations", "", *[f"- {x}" for x in LIMITATIONS], ""]
    return "\n".join(lines)


def write_reports(result: ScanResult, out_dir: Path, *, pdf: bool = True, scorecard=None,
                  bench_name: str | None = None) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {"json": out_dir / "report.json", "sarif": out_dir / "report.sarif", "md": out_dir / "report.md"}
    paths["json"].write_text(json.dumps(to_json(result), indent=2), encoding="utf-8")
    paths["sarif"].write_text(json.dumps(to_sarif(result), indent=2), encoding="utf-8")
    paths["md"].write_text(to_markdown(result), encoding="utf-8")
    if pdf:
        from .pdf import build_pdf  # imported lazily: reportlab is only needed for PDF output

        paths["pdf"] = build_pdf(result, out_dir / "report.pdf", scorecard=scorecard, bench_name=bench_name)
    return paths
