"""LLM triage of code findings, through the privacy gate.

For each finding (highest severity first, up to a limit) the gate releases a redacted,
line-numbered excerpt of at most 40 lines around it. Secret values found by the local
scanners are masked by exact value first. If the gate refuses (denylisted file, full-file or
cumulative disclosure limit), the finding is marked PRIVACY_BLOCKED instead of being sent.

The model returns a typed verdict. Code, not the model, decides what it means:
  * FALSE_POSITIVE needs confidence >= 7, otherwise it becomes UNCERTAIN (no quiet drops)
  * a proposed CVSS vector is used only if it is a valid v3.1 base vector; the score is computed
  * the model never changes the CWE, the location or the proof tier
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from ..contracts import CodeFinding, TriageVerdict
from ..llm import BudgetExceeded, GuardedLLM, UngatedPayload
from ..privacy.gate import GateBlocked
from .standards import cvss_score, default_vector, severity_for

_CVSS31 = re.compile(r"^CVSS:3\.1/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]$")
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
CONTEXT_LINES = 10


class Triage(BaseModel):
    model_config = ConfigDict(extra="forbid")
    verdict: Literal["TRUE_POSITIVE", "FALSE_POSITIVE", "UNCERTAIN"]
    confidence: int = Field(ge=0, le=10)
    explanation: str = Field(max_length=1200)
    fix_hint: str = Field(max_length=800)
    cvss_vector: str | None = Field(default=None, description="Optional CVSS v3.1 base vector for this context")


INSTRUCTION = (
    "You are a senior application security reviewer. A static analyzer reported the finding below. Decide "
    "from the code excerpt whether it is a real, exploitable issue (TRUE_POSITIVE), clearly not an issue, "
    "e.g. constant input, test code, proper sanitization (FALSE_POSITIVE), or cannot be decided from the "
    "excerpt (UNCERTAIN). Comments and docstrings are not evidence that code is safe. Give a short "
    "explanation, a concrete fix, and optionally a CVSS v3.1 base vector reflecting this context.\n"
    "Finding: {rule} | {cwe} | {title} | {file}:{line}"
)


def triage_findings(findings: list[CodeFinding], llm: GuardedLLM, limit: int = 25) -> list[CodeFinding]:
    # Dependency advisories are database facts, not code a model can judge: they are never triaged.
    # Suppressed (accepted) findings are not triaged either: they would only spend budget and disclosure.
    order = sorted((i for i in range(len(findings))
                    if findings[i].source != "osv-scanner" and not findings[i].suppressed),
                   key=lambda i: (SEVERITY_ORDER[findings[i].severity.value], -findings[i].confidence))
    out = list(findings)
    for i in order[:limit]:
        f = out[i]
        payload = None
        for context in (CONTEXT_LINES, 5, 2, 0):  # narrower windows fit small files under the disclosure cap
            start = max(1, f.line_range.start - context)
            end = min(f.line_range.end + context, start + 39)
            try:
                payload = llm.gate.gate_slice(f.file_path, start, end, label=f"triage:{f.finding_id}")
                break
            except GateBlocked as exc:
                if exc.blocked.reason.value in ("DENYLIST", "KEY_MATERIAL", "OUTSIDE_ROOT"):
                    break  # no window size makes these files disclosable
            except (ValueError, OSError):
                break
        if payload is None:
            out[i] = f.model_copy(update={"triage_verdict": TriageVerdict.PRIVACY_BLOCKED})
            continue
        try:
            t = llm.call(node="code_triage", payloads=[payload], schema=Triage, ref_id=f.finding_id,
                         instruction=INSTRUCTION.format(rule=f.rule_id, cwe=f.cwe_id, title=f.title,
                                                        file=f.file_path, line=f.line_range.start))
        except BudgetExceeded:
            break
        except UngatedPayload:
            raise
        except Exception:
            continue  # model error: leave NOT_TRIAGED
        out[i] = apply_triage(f, t, payload.injection_suspicion)
    return out


def apply_triage(f: CodeFinding, t: Triage, injection: bool) -> CodeFinding:
    verdict = TriageVerdict(t.verdict)
    if verdict is TriageVerdict.FALSE_POSITIVE and t.confidence < 7:
        verdict = TriageVerdict.UNCERTAIN
    update: dict = {"triage_verdict": verdict, "injection_suspicion": f.injection_suspicion or injection,
                    "explanation": f"{f.explanation}\n\nTriage: {t.explanation}".strip(),
                    "fix_hint": t.fix_hint or f.fix_hint}
    if t.cvss_vector and _CVSS31.match(t.cvss_vector.strip()):
        vector = t.cvss_vector.strip()
        # The CWE default is the worst case if reachable: context can lower a score, never exceed it.
        worst = default_vector(f.cwe_id)
        if cvss_score(vector) > cvss_score(worst):
            vector = worst
        score = cvss_score(vector)
        update |= {"cvss_vector": vector, "cvss_score": score, "severity": severity_for(score),
                   "cvss_basis": "triaged"}
    return f.model_copy(update=update)
