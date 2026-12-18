"""Benchmark scorecard: compare scanner configurations against a ground-truth file.

A finding matches an entry when it is in the same file, its line range is within +/-3 lines of
the entry, and its CWE is the same weakness family. Entries are located by a unique code
snippet (`contains`), so the answer key does not drift when lines move.

  recall          vulnerabilities found / vulnerabilities in the key
  precision       findings matching a vulnerability / all reported findings
  decoy hits      findings on safe look-alike code (explicit false positives)
  unlabelled      findings matching nothing in the key (false positives OR real issues the key omits)

Findings marked FALSE_POSITIVE by triage are not "reported".
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

from ..contracts import CodeFinding, TriageVerdict
from ..llm import StructuredModel
from .scan import scan
from .standards import same_weakness

LINE_TOLERANCE = 3


@dataclass(frozen=True)
class Entry:
    id: str
    kind: str  # vuln | decoy
    file: str
    line: int
    cwe: str
    group: str  # classic | ai_agent | decoy
    note: str


def load_ground_truth(path: Path, repo: Path) -> tuple[str, list[Entry]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    entries = []
    for e in data["entries"]:
        lines = (repo / e["file"]).read_text(encoding="utf-8").splitlines()
        hits = [i for i, line in enumerate(lines, 1) if e["contains"] in line]
        if len(hits) != 1:
            raise ValueError(f"{e['id']}: snippet must occur exactly once in {e['file']}, found {len(hits)}")
        group = "decoy" if e["kind"] == "decoy" else ("ai_agent" if "owasp_llm" in e else "classic")
        entries.append(Entry(e["id"], e["kind"], e["file"], hits[0], e["cwe"], group, e.get("note", "")))
    return data.get("name", path.stem), entries


def matches(f: CodeFinding, e: Entry) -> bool:
    # In a dependency manifest every line is a different package, so those entries need the exact line.
    tolerance = 0 if e.cwe == "CWE-1395" else LINE_TOLERANCE
    return (f.file_path == e.file and same_weakness(f.cwe_id, e.cwe)
            and f.line_range.start - tolerance <= e.line <= f.line_range.end + tolerance)


@dataclass
class Score:
    config: str
    tools_ran: list[str]
    reported: int
    vulns: int
    found: int
    true_positive_findings: int
    decoy_hits: int
    unlabelled: int
    recall: float
    precision: float
    precision_labelled: float
    f1: float
    recall_by_group: dict[str, str] = field(default_factory=dict)
    missed: list[str] = field(default_factory=list)
    decoys_hit: list[str] = field(default_factory=list)
    seconds: float = 0.0


def score(config: str, findings: list[CodeFinding], entries: list[Entry], tools_ran: list[str],
          seconds: float = 0.0) -> Score:
    reported = [f for f in findings if f.triage_verdict is not TriageVerdict.FALSE_POSITIVE and not f.suppressed]
    vulns = [e for e in entries if e.kind == "vuln"]
    decoys = [e for e in entries if e.kind == "decoy"]
    # One-to-one: each vulnerability needs its own finding (closest line wins), so one finding near two
    # adjacent seeded bugs cannot be credited for both.
    used: set[int] = set()
    found = []
    for e in vulns:
        candidates = [i for i, f in enumerate(reported) if i not in used and matches(f, e)]
        if candidates:
            used.add(min(candidates, key=lambda i: abs(reported[i].line_range.start - e.line)))
            found.append(e)
    tp = [f for f in reported if any(matches(f, e) for e in vulns)]
    decoy = [f for f in reported if f not in tp and any(matches(f, e) for e in decoys)]
    unlabelled = len(reported) - len(tp) - len(decoy)
    recall = len(found) / len(vulns) if vulns else 0.0
    precision = len(tp) / len(reported) if reported else 0.0
    labelled = len(tp) + len(decoy)
    precision_l = len(tp) / labelled if labelled else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    by_group = {}
    for g in ("classic", "ai_agent"):
        total = [e for e in vulns if e.group == g]
        by_group[g] = f"{sum(e in found for e in total)}/{len(total)}"
    return Score(config, tools_ran, len(reported), len(vulns), len(found), len(tp), len(decoy), unlabelled,
                 round(recall, 3), round(precision, 3), round(precision_l, 3), round(f1, 3), by_group,
                 [f"{e.id} {e.cwe} {e.note}" for e in vulns if e not in found],
                 sorted({e.id for f in decoy for e in decoys if matches(f, e)}), round(seconds, 1))


def run_bench(repo: Path, truth: Path, triage_model: StructuredModel | None = None) -> tuple[str, list[Score]]:
    name, entries = load_ground_truth(truth, repo)
    configs: list[tuple[str, dict]] = [
        ("bandit only (baseline)", {"tools": ["bandit"]}),
        ("heimdall: all scanners", {}),
    ]
    if triage_model is not None:
        configs.append((f"heimdall + triage ({triage_model.name})", {"triage_model": triage_model,
                                                                     "triage_limit": 40}))
    scores = []
    for label, kwargs in configs:
        result = scan(str(repo), **kwargs)
        ran = [t.name for t in result.tools if t.status == "ran"]
        seconds = (result.finished_at - result.started_at).total_seconds()
        scores.append(score(label, result.findings, entries, ran, seconds))
    return name, scores


def scorecard_markdown(name: str, scores: list[Score]) -> str:
    lines = [f"# Benchmark scorecard: {name}", "",
             "| Configuration | Recall | Precision | Precision (labelled) | F1 | Classic | AI-agent | "
             "Decoy hits | Unlabelled | Reported | Time |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    for s in scores:
        lines.append(f"| {s.config} | {s.found}/{s.vulns} ({s.recall:.0%}) | {s.precision:.0%} | "
                     f"{s.precision_labelled:.0%} | {s.f1:.2f} | {s.recall_by_group['classic']} | "
                     f"{s.recall_by_group['ai_agent']} | {s.decoy_hits} | {s.unlabelled} | {s.reported} | "
                     f"{s.seconds:.0f}s |")
    lines += ["", "Precision counts every reported finding; *precision (labelled)* ignores findings the key does "
              "not label, which may be real issues outside the key.", ""]
    for s in scores:
        lines += [f"## {s.config}", f"- Tools that ran: {', '.join(s.tools_ran)}",
                  f"- Missed: {', '.join(s.missed) or 'none'}", f"- Decoys flagged: {', '.join(s.decoys_hit) or 'none'}",
                  ""]
    lines += ["## Limitations",
              "- In-sample: the key and the AI-agent rules were written by the same team. Treat it as a regression "
              "and false-positive check, not a measure of general accuracy.",
              "- OWASP Benchmark is Java-only, so it does not apply to this Python scope.", ""]
    return "\n".join(lines)


def write_scorecard(name: str, scores: list[Score], out_dir: Path) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {"json": out_dir / "scorecard.json", "md": out_dir / "scorecard.md"}
    paths["json"].write_text(json.dumps({"benchmark": name, "scores": [asdict(s) for s in scores]}, indent=2),
                             encoding="utf-8")
    paths["md"].write_text(scorecard_markdown(name, scores), encoding="utf-8")
    return paths
