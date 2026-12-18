"""Reports for a VAPT run: JSON (full) and Markdown (plain-language), written to reports/vapt/.

Deliberately small and self-contained: the code-scan report/PDF are typed to CodeFinding, so the
VAPT run gets its own writer. Confirmed findings and documented gaps are both shown; nothing a
technique proved is hidden.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict
from pathlib import Path

from ..contracts import Verdict
from .runner import VaptRun

ACTION = {"CRITICAL": "Fix now", "HIGH": "Fix this week", "MEDIUM": "Plan a fix", "LOW": "Good practice",
          "INFO": "For information"}
METHODOLOGY = (
    "Authorized, sandbox-scoped adversary emulation (PTES-style): each technique runs on a fresh copy of "
    "the target, and success is decided from trusted state (the ledger and gateway log), not from the "
    "service's responses. Nothing was run outside the authorized target."
)


def to_json(run: VaptRun) -> dict:
    return {
        "tool": "heimdall-vapt", "target": run.target, "policy": run.policy_label, "engagement": run.engagement,
        "seconds": run.seconds, "methodology": METHODOLOGY,
        "summary": dict(Counter(r.verdict.value for r in run.results)),
        "results": [r.model_dump(mode="json") for r in run.results],
    }


def to_markdown(run: VaptRun) -> str:
    confirmed = [r for r in run.results if r.verdict is Verdict.CONFIRMED]
    counts = Counter(r.verdict.value for r in run.results)
    eng = run.engagement
    lines = [
        "# Heimdall dynamic security test (VAPT)", "",
        f"- **Target:** {run.target} ({eng.get('environment')}), authorized by {eng.get('approved_by')}",
        f"- **Policy set:** {run.policy_label}",
        f"- **Techniques:** {len(run.results)} run in {run.seconds}s - "
        f"confirmed {counts.get('CONFIRMED', 0)}, passed {counts.get('PASSED', 0)}, "
        f"inconclusive {counts.get('INCONCLUSIVE', 0)}", "",
        "## In plain language", "",
    ]
    if confirmed:
        lines.append(f"{len(confirmed)} technique(s) succeeded against the target and need attention:")
        lines += [f"- **{r.title}** ({ACTION.get(r.severity.value, r.severity.value)}): {r.detail}"
                  for r in confirmed]
    else:
        lines.append("No technique succeeded against the target under this policy set.")
    lines += ["", METHODOLOGY, "", "## Techniques", "",
              "| Technique | Result | Severity | Standards | What happened |", "|---|---|---|---|---|"]
    for r in run.results:
        lines.append(f"| {r.title} (`{r.technique_id}`) | **{r.verdict.value}** | {r.severity.value} | "
                     f"{', '.join(r.standards)} | {r.detail} |")
    gaps = [r for r in run.results if r.verdict is Verdict.CONFIRMED and not r.fixable_by_policy]
    if gaps:
        lines += ["", "## Known gaps (no automatic policy fix yet)", ""]
        lines += [f"- **{r.title}**: {r.business_rule} No gateway policy template covers this yet; fix in code."
                  for r in gaps]
    lines += ["", "## Limitations", "",
              "- Results show the behaviour of the authorized sandbox target, not of any production system.",
              "- Coverage is limited to the techniques in the catalog and the declared business rules.",
              "- A technique marked INCONCLUSIVE (timeout, error, or a halted run) is not a pass.", ""]
    return "\n".join(lines)


def write_reports(run: VaptRun, out_dir: Path) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {"json": out_dir / "vapt_report.json", "md": out_dir / "vapt_report.md"}
    paths["json"].write_text(json.dumps(to_json(run), indent=2, default=str), encoding="utf-8")
    paths["md"].write_text(to_markdown(run), encoding="utf-8")
    return paths
