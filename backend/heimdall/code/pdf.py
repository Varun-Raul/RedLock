"""PDF report in a conventional penetration-test layout (ReportLab, no system dependencies).

Sections: cover, executive summary, scope and methodology, findings summary, detailed findings
(CRITICAL to MEDIUM; LOW/INFO in the summary table), OWASP Top 10 and OWASP LLM Top 10 coverage,
privacy receipt, benchmark scorecard (optional), appendix (NIST SSDF mapping, CVSS scale,
limitations). Secret values never appear; the content comes from the same redacted findings as
the JSON and SARIF reports.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
)

from ..contracts import CodeFinding, TriageVerdict
from .plain import ACTION, Group, group_findings, group_fix, group_likelihood, headline
from .report import LIMITATIONS
from .scan import ScanResult
from .standards import OWASP_2021_NAMES, OWASP_LLM_2025_NAMES

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEV_COLOR = {"CRITICAL": colors.HexColor("#7f1d1d"), "HIGH": colors.HexColor("#c2410c"),
             "MEDIUM": colors.HexColor("#b45309"), "LOW": colors.HexColor("#1d4ed8"), "INFO": colors.HexColor("#6b7280")}
INK, MUTED, RULE = colors.HexColor("#111827"), colors.HexColor("#4b5563"), colors.HexColor("#d1d5db")
SSDF = [
    ("PW.7", "Review and/or analyze human-readable code", "Static analysis with Bandit, Semgrep, Gitleaks and AI-agent rules"),
    ("PW.4", "Reuse existing, well-secured software", "Dependency advisories checked with OSV-Scanner (OSV.dev)"),
    ("PW.8", "Test executable code", "Not performed by the code scan; the Red/Blue action track tests running assistants"),
    ("RV.1", "Identify and confirm vulnerabilities on an ongoing basis", "Repeatable scans, SARIF output for CI, triage verdicts"),
    ("RV.2", "Assess, prioritize and remediate vulnerabilities", "CVSS v3.1 scores, OWASP mapping, fix guidance per finding"),
    ("PO.5", "Implement and maintain secure environments", "Privacy gate, audit chain, read-only scanning, no code execution"),
]


def _t(text: object) -> str:
    """Escape for ReportLab markup and keep to Latin-1 (built-in fonts)."""
    return escape(str(text)).encode("latin-1", "replace").decode("latin-1")


def _styles():
    s = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("title", parent=s["Title"], fontSize=26, leading=32, textColor=INK, alignment=TA_CENTER),
        "subtitle": ParagraphStyle("subtitle", parent=s["Normal"], fontSize=12, leading=16, textColor=MUTED,
                                   alignment=TA_CENTER),
        "h1": ParagraphStyle("h1", parent=s["Heading1"], fontSize=16, leading=20, textColor=INK, spaceBefore=6,
                             spaceAfter=8),
        "h2": ParagraphStyle("h2", parent=s["Heading2"], fontSize=12, leading=15, textColor=INK, spaceBefore=8,
                             spaceAfter=4),
        "body": ParagraphStyle("body", parent=s["BodyText"], fontSize=9.5, leading=13, textColor=INK),
        "small": ParagraphStyle("small", parent=s["BodyText"], fontSize=8, leading=10.5, textColor=MUTED),
        "cell": ParagraphStyle("cell", parent=s["BodyText"], fontSize=8, leading=10, textColor=INK),
        "mono": ParagraphStyle("mono", parent=s["BodyText"], fontName="Courier", fontSize=7.5, leading=9.5,
                               textColor=INK),
    }


def _table(rows: list[list], widths: list[float], header: bool = True, zebra: bool = True) -> Table:
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [("GRID", (0, 0), (-1, -1), 0.4, RULE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
             ("FONTSIZE", (0, 0), (-1, -1), 8), ("TOPPADDING", (0, 0), (-1, -1), 3),
             ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f3f4f6")),
                  ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold")]
    if zebra:
        style += [("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#fafafa")])]
    t.setStyle(TableStyle(style))
    return t


def _badge(sev: str, st) -> Paragraph:
    return Paragraph(f'<font color="{SEV_COLOR[sev].hexval()}"><b>{sev}</b></font>', st["cell"])


def _overall_risk(sev: Counter) -> str:
    for level in SEV_ORDER:
        if sev.get(level):
            return level
    return "NONE"


def build_pdf(result: ScanResult, path: Path, *, scorecard=None, bench_name: str | None = None) -> Path:
    st = _styles()
    active = [f for f in result.findings if f.triage_verdict is not TriageVerdict.FALSE_POSITIVE and not f.suppressed]
    suppressed = [f for f in result.findings if f.suppressed]
    ordered = sorted(active, key=lambda f: (SEV_ORDER.index(f.severity.value), -(f.cvss_score or 0), f.file_path,
                                            f.line_range.start))
    ids = {f.finding_id: f"F-{i:03d}" for i, f in enumerate(ordered, 1)}
    sev = Counter(f.severity.value for f in active)
    width = A4[0] - 36 * mm
    story: list = []

    # ---- cover
    story += [Spacer(1, 55 * mm), Paragraph("Security Assessment Report", st["title"]), Spacer(1, 4 * mm),
              Paragraph("What we found in the code, what it could lead to, and what to do about it", st["subtitle"]),
              Spacer(1, 2 * mm),
              Paragraph("Plain-language summary first; technical details (CWE, OWASP, CVSS) in the appendix",
                        st["small"]), Spacer(1, 14 * mm)]
    cover = [["Target", Paragraph(_t(result.target), st["cell"])],
             ["Revision", _t(result.commit[:12] if result.commit else "not a git checkout")],
             ["Date", result.finished_at.strftime("%Y-%m-%d %H:%M UTC")],
             ["Scope", f"{result.inventory.get('python_files', 0)} Python files, "
                       f"{result.inventory.get('python_lines', 0)} lines"],
             ["Overall risk", Paragraph(
                 f"<font color='{SEV_COLOR[_overall_risk(sev)].hexval()}'><b>{_overall_risk(sev)}</b></font> - "
                 f"{ACTION[_overall_risk(sev)][0]}", st["cell"]) if active else "NONE - no issues found"],
             ["Prepared by", "Heimdall (automated)"], ["Classification", "Confidential"]]
    story += [_table([[Paragraph(f"<b>{a}</b>", st["cell"]), b] for a, b in cover], [40 * mm, width - 40 * mm],
                     header=False, zebra=False), PageBreak()]

    # ---- plain-language part (for everyone)
    groups = group_findings(active)
    story += _plain_summary(result, groups, st, width)
    story += _plain_findings(groups, st, width)

    # ---- technical appendix (for developers)
    story += [Paragraph("Technical appendix (for developers)", st["title"]), Spacer(1, 3 * mm),
              Paragraph("The sections below give the precise standards mapping, scores and locations behind the "
                        "plain-language summary.", st["subtitle"]), Spacer(1, 6 * mm)]
    story += [Paragraph("A1. Technical summary", st["h1"])]
    top = [f for f in ordered if f.severity.value in ("CRITICAL", "HIGH")][:5]
    story.append(Paragraph(
        f"Heimdall analysed {_t(result.target)} and reported <b>{len(active)}</b> findings. The overall risk is "
        f"<b>{_overall_risk(sev)}</b>. All findings come from static analysis and are hypotheses until reachability "
        f"is confirmed; triage verdicts and CVSS bases are stated per finding.", st["body"]))
    story += [Spacer(1, 3 * mm), _table([SEV_ORDER, [str(sev.get(s, 0)) for s in SEV_ORDER]], [width / 5] * 5)]
    if result.baseline:
        b = result.baseline
        story.append(Paragraph(f"Compared with the previous scan: <b>{b['new']} new</b>, {b['unchanged']} unchanged, "
                               f"<b>{len(b['fixed'])} fixed</b>.", st["body"]))
    if suppressed:
        story.append(Paragraph(f"{len(suppressed)} finding(s) are accepted risks with a recorded reason and expiry "
                               f"(appendix A4b); they are not counted above.", st["body"]))
    if top:
        story += [Paragraph("Highest-priority issues", st["h2"])]
        story += [Paragraph(f"&bull; <b>{ids[f.finding_id]}</b> {_t(f.title)} "
                            f"(<font face='Courier'>{_t(f.file_path)}:{f.line_range.start}</font>, {f.cwe_id}, "
                            f"CVSS {f.cvss_score})", st["body"]) for f in top]
    story += [Paragraph("Recommended next steps", st["h2"]),
              Paragraph("Fix CRITICAL and HIGH findings first, starting with injection and code-execution issues; "
                        "rotate any exposed credential; add the SARIF file to CI so regressions are caught; re-scan "
                        "after fixes.", st["body"]), PageBreak()]

    # ---- scope and methodology
    story += [Paragraph("A2. Scope and methodology", st["h1"]),
              Paragraph("The target was read, never executed. Each tool below ran locally or in a read-only Docker "
                        "container. A tool that did not run is listed as skipped or failed; its absence is not a "
                        "clean result.", st["body"]), Spacer(1, 2 * mm)]
    rows = [["Tool", "Status", "Via", "Findings", "Note"]]
    rows += [[t.name, t.status, t.via or "-", str(t.hits), Paragraph(_t(t.note), st["cell"])] for t in result.tools]
    story.append(_table(rows, [34 * mm, 18 * mm, 18 * mm, 18 * mm, width - 88 * mm]))
    story += [Paragraph("Standards", st["h2"]), _table([
        ["Standard", "Use in this report"],
        ["CWE", "Weakness classification of every finding"],
        ["OWASP Top 10 (2021)", "Web application risk category (mapped from CWE)"],
        ["OWASP Top 10 for LLM Applications (2025)", "AI-agent risks: prompt injection, output handling, agency"],
        ["CVSS v3.1", "Base score computed from a vector by the cvss library, never written by a model"],
        ["SARIF 2.1.0", "Machine-readable results for GitHub code scanning and IDEs (report.sarif)"],
        ["NIST SSDF (SP 800-218)", "Practice mapping in the appendix"],
    ], [60 * mm, width - 60 * mm]), PageBreak()]

    # ---- findings summary
    story += [Paragraph("A3. Findings table", st["h1"])]
    rows = [["ID", "Severity", "CVSS", "CWE", "OWASP", "Location", "Title"]]
    for f in ordered:
        rows.append([ids[f.finding_id], _badge(f.severity.value, st), f"{f.cvss_score}", f.cwe_id,
                     Paragraph(_t(", ".join(f.owasp_top10 + f.owasp_llm) or "-"), st["cell"]),
                     Paragraph(f"<font face='Courier'>{_t(f.file_path)}:{f.line_range.start}</font>", st["cell"]),
                     Paragraph(_t(f.title), st["cell"])])
    story += [_table(rows, [14 * mm, 18 * mm, 11 * mm, 17 * mm, 22 * mm, 45 * mm, width - 127 * mm]), PageBreak()]

    # ---- detailed findings
    story.append(Paragraph("A4. Detailed findings", st["h1"]))
    detailed = [f for f in ordered if f.severity.value in ("CRITICAL", "HIGH", "MEDIUM")]
    if not detailed:
        story.append(Paragraph("No CRITICAL, HIGH or MEDIUM findings.", st["body"]))
    for f in detailed:
        story.append(KeepTogether(_finding_block(f, ids[f.finding_id], st, width)))
    b = result.baseline
    if b and b["fixed"]:
        story += [Paragraph("A4a. Fixed since the previous scan", st["h2"]),
                  _table([["Severity", "CWE", "Location", "Title"]] +
                         [[x["severity"] or "-", x["cwe_id"] or "-",
                           Paragraph(f"<font face='Courier'>{_t(x['file_path'])}:{x['line']}</font>", st["cell"]),
                           Paragraph(_t(x["title"]), st["cell"])] for x in b["fixed"]],
                         [20 * mm, 20 * mm, 50 * mm, width - 90 * mm])]
    s = result.suppressions or {}
    if suppressed or s.get("expired") or s.get("invalid") or s.get("note"):
        story.append(Paragraph("A4b. Accepted risks (suppressions)", st["h2"]))
        if s.get("note"):
            story.append(Paragraph(f"<b>Note:</b> {_t(s['note'])}", st["body"]))
        rows = [["Severity", "Location", "Title", "Reason", "Owner / expires"]]
        rows += [[_badge(f.severity.value, st),
                  Paragraph(f"<font face='Courier'>{_t(f.file_path)}:{f.line_range.start}</font>", st["cell"]),
                  Paragraph(_t(f.title), st["cell"]), Paragraph(_t(f.suppression["reason"]), st["cell"]),
                  Paragraph(f"{_t(f.suppression.get('owner') or '-')} / {f.suppression['expires']}", st["cell"])]
                 for f in suppressed]
        if len(rows) > 1:
            story.append(_table(rows, [18 * mm, 40 * mm, width - 128 * mm, 45 * mm, 25 * mm]))
        for x in s.get("expired", []):
            story.append(Paragraph(f"&bull; Expired, not applied: {_t(x['matched_by'])} - {_t(x['reason'])} "
                                   f"(expired {x['expires']})", st["small"]))
        for x in s.get("invalid", []):
            story.append(Paragraph(f"&bull; Invalid entry, not applied: {_t(x)}", st["small"]))
    story.append(PageBreak())

    # ---- coverage
    story.append(Paragraph("A5. Standards coverage", st["h1"]))
    o10 = Counter(c for f in active for c in f.owasp_top10)
    llm = Counter(c for f in active for c in f.owasp_llm)
    story += [Paragraph("OWASP Top 10 (2021)", st["h2"]),
              _table([["Category", "Name", "Findings"]] + [[k, v, str(o10.get(k, 0))] for k, v in OWASP_2021_NAMES.items()],
                     [22 * mm, width - 44 * mm, 22 * mm]),
              Paragraph("OWASP Top 10 for LLM Applications (2025)", st["h2"]),
              _table([["Category", "Name", "Findings"]] + [[k, v, str(llm.get(k, 0))] for k, v in OWASP_LLM_2025_NAMES.items()],
                     [22 * mm, width - 44 * mm, 22 * mm]),
              Paragraph("Static rules cover LLM01, LLM02 (secrets), LLM05 and LLM06. Other LLM categories need runtime "
                        "testing (see the Red/Blue action track) and show 0 here by construction.", st["small"]),
              PageBreak()]

    # ---- privacy receipt
    story.append(Paragraph("A6. Privacy receipt", st["h1"]))
    p = result.privacy
    if p.get("triage", "off") == "off":
        story.append(Paragraph("No model was used. No code left this machine.", st["body"]))
    else:
        total = result.inventory.get("python_lines", 0) or 1
        story.append(_table([
            ["Measure", "Value"], ["Triage model", _t(p["triage"])], ["Model calls", str(p["model_calls"])],
            ["Local DLP check before sending", _t(p.get("local_dlp_check", "off"))],
            ["Lines disclosed", f"{p['lines_disclosed']} of {total} ({p['lines_disclosed'] / total:.1%}) "
                                f"across {p['files_touched']} files"],
            ["Requests blocked by the privacy gate", str(len(p["blocked"]))],
            ["Known secrets found in sent payloads", str(p["known_secrets_in_payloads"])],
            ["Audit chain", f"valid={p['audit_chain_valid']}  head {p['audit_head'][:24]}"],
        ], [70 * mm, width - 70 * mm]))
        story.append(Paragraph("Every payload passed the privacy gate: denylisted files, a 40-line cap, at most half "
                               "of any file, secrets masked by value and pattern, and each payload hashed into an "
                               "append-only chain before sending.", st["small"]))

    # ---- benchmark
    if scorecard:
        story += [Paragraph(f"A7. Benchmark scorecard ({_t(bench_name or '')})", st["h1"])]
        rows = [["Configuration", "Recall", "Precision", "F1", "Classic", "AI-agent", "Decoys"]]
        rows += [[Paragraph(_t(s.config), st["cell"]), f"{s.found}/{s.vulns}", f"{s.precision:.0%}", f"{s.f1:.2f}",
                  s.recall_by_group["classic"], s.recall_by_group["ai_agent"], str(s.decoy_hits)] for s in scorecard]
        story += [_table(rows, [60 * mm, 18 * mm, 20 * mm, 14 * mm, 18 * mm, 18 * mm, width - 148 * mm]),
                  Paragraph("In-sample benchmark written by the same team: a regression and false-positive check, not a "
                            "measure of general accuracy. OWASP Benchmark is Java-only and does not apply.", st["small"])]
    story.append(PageBreak())

    # ---- appendix
    story += [Paragraph("A8. NIST SSDF (SP 800-218) mapping", st["h1"]),
              _table([["Practice", "Description", "How this assessment supports it"]] +
                     [[a, Paragraph(b, st["cell"]), Paragraph(c, st["cell"])] for a, b, c in SSDF],
                     [16 * mm, 62 * mm, width - 78 * mm]),
              Paragraph("A9. CVSS v3.1 severity scale", st["h1"]),
              _table([["Rating", "Score"], ["CRITICAL", "9.0 - 10.0"], ["HIGH", "7.0 - 8.9"], ["MEDIUM", "4.0 - 6.9"],
                      ["LOW", "0.1 - 3.9"], ["NONE", "0.0"]], [40 * mm, 40 * mm]),
              Paragraph("<i>default_for_cwe</i>: worst-case-if-reachable vector for the weakness class, capped by the "
                        "scanner's own rating. <i>triaged</i>: context-specific vector from triage, never above the "
                        "worst case. <i>advisory</i>: score published in the dependency advisory (OSV).", st["small"]),
              Paragraph("A10. Limitations", st["h1"])]
    story += [Paragraph(f"&bull; {_t(x)}", st["body"]) for x in LIMITATIONS]

    def frame(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(18 * mm, 10 * mm, "Heimdall security assessment - Confidential")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(str(path), pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=18 * mm,
                            bottomMargin=18 * mm, title="Heimdall security assessment", author="Heimdall")
    doc.build(story, onFirstPage=frame, onLaterPages=frame)
    return path


def _plain_summary(result: ScanResult, groups: list[Group], st, width: float) -> list:
    out = [Paragraph("1. Summary in plain language", st["h1"]), Paragraph(_t(headline(groups)), st["body"]),
           Spacer(1, 3 * mm)]
    counts = {level: sum(len(g.findings) for g in groups if g.severity == level) for level in ACTION}
    kinds = {level: sum(1 for g in groups if g.severity == level) for level in ACTION}
    rows = [["Priority", "What it means", "Issue types", "Places in code"]]
    for level, (label, meaning) in ACTION.items():
        if level == "INFO":
            continue
        rows.append([Paragraph(f"<font color='{SEV_COLOR[level].hexval()}'><b>{label}</b></font>", st["cell"]),
                     Paragraph(meaning, st["cell"]), str(kinds[level]), str(counts[level])])
    out += [_table(rows, [30 * mm, width - 80 * mm, 25 * mm, 25 * mm]), Spacer(1, 4 * mm)]

    top = groups[:4]
    if top:
        out.append(Paragraph("What could happen if these are not fixed", st["h2"]))
        for g in top:
            impacts = "; ".join(g.plain.impact[:2])
            out.append(Paragraph(f"&bull; <b>{_t(g.plain.name)}</b> ({ACTION[g.severity][0].lower()}): "
                                 f"{_t(impacts)}.", st["body"]))
        out += [Paragraph("What to do first", st["h2"])]
        for i, g in enumerate(top, 1):
            out.append(Paragraph(f"{i}. {_t(group_fix(g))}", st["body"]))
    out.append(Spacer(1, 3 * mm))
    out.append(Paragraph(
        "<b>How to read this report:</b> automated tools point at places where a problem <i>may</i> exist. "
        "'How likely' on each item says whether it was confirmed or still needs a developer to check. Nothing was "
        "attacked or changed during this assessment; the code was only read.", st["small"]))
    if result.baseline:
        b = result.baseline
        out.append(Paragraph(f"Since the previous scan: {b['new']} new, {len(b['fixed'])} fixed.", st["small"]))
    return out + [PageBreak()]


def _plain_findings(groups: list[Group], st, width: float) -> list:
    out = [Paragraph("2. What we found, explained", st["h1"]),
           Paragraph("Similar findings are grouped so each kind of problem is explained once. The places in the "
                     "code are listed under each group.", st["small"]), Spacer(1, 3 * mm)]
    for g in groups:
        sev = g.severity
        n = len(g.findings)
        likely = group_likelihood(g.findings)
        head = Table([[Paragraph(f"<font color='{SEV_COLOR[sev].hexval()}'><b>{ACTION[sev][0]}</b></font>",
                                 st["cell"]),
                       Paragraph(f"<b>{_t(g.plain.name)}</b> &nbsp; ({n} place{'s' if n != 1 else ''})", st["cell"])]],
                     colWidths=[28 * mm, width - 28 * mm])
        head.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, 0), 1.2, SEV_COLOR[sev]),
                                  ("VALIGN", (0, 0), (-1, -1), "MIDDLE")]))
        impacts = "<br/>".join(f"&bull; {_t(x)}" for x in g.plain.impact)
        rows = [["What it is", Paragraph(_t(g.plain.what), st["cell"])],
                ["What could happen", Paragraph(impacts, st["cell"])]]
        if g.plain.example and g.plain.example != "-":
            rows.append(["Example", Paragraph(f"<i>{_t(g.plain.example)}</i>", st["cell"])])
        rows += [["How likely", Paragraph(_t(likely), st["cell"])],
                 ["What to do", Paragraph(_t(group_fix(g)), st["cell"])],
                 ["Where", Paragraph(_where(g), st["cell"])]]
        body = _table([[Paragraph(f"<b>{a}</b>", st["cell"]), b] for a, b in rows], [32 * mm, width - 32 * mm],
                      header=False, zebra=False)
        out.append(KeepTogether([head, body, Spacer(1, 5 * mm)]))
    return out + [PageBreak()]




def _where(g: Group) -> str:
    if g.findings and g.findings[0].source == "osv-scanner":  # one line per package, with the upgrade
        return "<br/>".join(f"&bull; {_t(f.title.split(': ', 1)[-1])} - {_t(f.fix_hint)}" for f in g.findings[:10])
    by_file: dict[str, list[int]] = {}
    for f in sorted(g.findings, key=lambda f: (f.file_path, f.line_range.start)):
        by_file.setdefault(f.file_path, []).append(f.line_range.start)
    parts = [f"<font face='Courier'>{_t(path)}</font> (line{'s' if len(lines) > 1 else ''} "
             f"{', '.join(map(str, lines[:8]))}{' ...' if len(lines) > 8 else ''})"
             for path, lines in list(by_file.items())[:12]]
    more = f"<br/>... and {len(by_file) - 12} more files" if len(by_file) > 12 else ""
    return "<br/>".join(parts) + more


def _finding_block(f: CodeFinding, fid: str, st, width: float) -> list:
    head = Table([[Paragraph(f"<b>{fid}</b>", st["cell"]), Paragraph(f"<b>{_t(f.title)}</b>", st["cell"]),
                   _badge(f.severity.value, st)]], colWidths=[16 * mm, width - 40 * mm, 24 * mm])
    head.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, 0), 1.2, SEV_COLOR[f.severity.value]),
                              ("VALIGN", (0, 0), (-1, -1), "MIDDLE")]))
    meta = [
        ["Location", Paragraph(f"<font face='Courier'>{_t(f.file_path)}:{f.line_range.start}-{f.line_range.end}</font>",
                               st["cell"])],
        ["Standards", Paragraph(_t(", ".join([f.cwe_id, *f.owasp_top10, *f.owasp_llm])), st["cell"])],
        ["CVSS", Paragraph(f"<b>{f.cvss_score}</b> <font face='Courier' size='7'>{_t(f.cvss_vector or '')}</font> "
                           f"({f.cvss_basis})", st["cell"])],
        ["Evidence", Paragraph(f"Proof: {f.proof_tier.value} &nbsp; Triage: {f.triage_verdict.value} &nbsp; "
                               f"Confidence: {f.confidence}/10 &nbsp; Rule: {_t(f.source)}:{_t(f.rule_id)}", st["cell"])],
        ["Description", Paragraph(_t(f.explanation).replace("\n", "<br/>"), st["cell"])],
        ["Remediation", Paragraph(_t(f.fix_hint), st["cell"])],
    ]
    return [head, _table([[Paragraph(f"<b>{a}</b>", st["cell"]), b] for a, b in meta], [26 * mm, width - 26 * mm],
                         header=False, zebra=False), Spacer(1, 5 * mm)]
