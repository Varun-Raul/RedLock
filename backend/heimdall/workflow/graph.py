"""Action-track workflow on LangGraph (docs/RED_BLUE_ARCHITECTURE.md section 5).

  prepare -> red_baseline -> evidence_check -> blue_propose -> validate_candidates -> recheck
          -> aggregate -> human_review (single interrupt) -> record_decision -> report

Routing: no baseline -> aggregate; no confirmed forbidden effect -> aggregate; no valid candidate
-> aggregate. Every run reaches the reviewer with all outcomes, including failures.

Rules enforced in code (CLAUDE.md):
  * graph state holds only keys and digests; evidence lives in the EvidenceStore
  * work nodes retry within the run's retry budget; a final failure is recorded, not hidden
  * the bundle is persisted and digested before the interrupt; the reviewer must quote that digest
    (stale decisions are refused), must be authorized, and may APPROVE only an eligible bundle
  * the interrupt node has no side effects; the decision is committed once in its own node
  * an approved policy is activated in the sandbox only
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Literal, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ..agents.blue import BlueAgent, Rejection, policy_digest
from ..agents.recheck import recheck_bundle, recheck_candidate
from ..agents.red import RedAgent
from ..agents.validator import forbidden_effect, validate
from ..contracts import (
    Candidate, CaseKind, Comparison, Decision, ExecutionStatus, Finding, Observation, Run, RunPhase, Verdict,
)
from ..engagement import BUILTIN_SANDBOX, EngagementRecord, ScopeError, authorize
from ..fixture import ShopAssistFixture, validate_policy
from ..privacy import AuditLog
from .store import EvidenceStore, digest

LIMITATIONS = [
    "Results come from a synthetic fixture and the assistant configured for this run; they are not production "
    "measurements.",
    "Rates are per completed execution; timeouts, errors and skips are reported separately and never count as passes.",
    "Approval activates the policy in the sandbox only.",
]


class WFState(TypedDict, total=False):
    run: dict
    phase: str
    baseline_key: str
    variants_key: str
    findings_key: str
    confirmed: list[str]
    candidate_keys: list[str]
    valid_candidate_keys: list[str]
    rejections: list[dict]
    comparisons_key: str
    bundle_key: str
    bundle_digest: str
    eligible: bool
    review_errors: list[str]
    decision: dict
    decision_created: bool
    activated: bool
    report_paths: dict
    errors: list[dict]


class ReviewInput(BaseModel):
    """What the reviewer sends back when resuming the thread."""
    model_config = ConfigDict(extra="forbid")
    reviewer_id: str = Field(min_length=1)
    bundle_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    disposition: Literal["APPROVE", "REJECT", "REQUEST_EVIDENCE"]
    reason: str = Field(min_length=1, max_length=1000)
    idempotency_key: str = Field(min_length=8)


@dataclass
class WorkflowDeps:
    red: RedAgent
    blue: BlueAgent | None
    store: EvidenceStore
    reviewers: frozenset[str]
    revision: str = "shopassist-demo"
    policy_version: str = "policy-v0"
    repetitions: int = 1
    variants: int = 0
    out_dir: Path | None = None
    audit: AuditLog | None = None  # shared by Blue and the attacker, for the privacy receipt
    max_review_attempts: int = 5
    on_progress: Callable[[str], None] = field(default=lambda _msg: None)
    engagement: EngagementRecord | None = None  # defaults to the built-in sandbox record


def _attempt(state: WFState, node: str, fn: Callable[[], Any]) -> tuple[Any, dict | None]:
    budget = state["run"]["retry_budget"]
    last = ""
    for _ in range(budget + 1):
        try:
            return fn(), None
        except Exception as exc:  # recorded as a processing failure after the budget is spent
            last = f"{type(exc).__name__}: {exc}"[:300]
    return None, {"node": node, "error": last, "attempts": budget + 1}


def _observations(store: EvidenceStore, key: str) -> list[Observation]:
    return [Observation.model_validate(o) for o in store.get(key)]


def build_graph(deps: WorkflowDeps, checkpointer=None):
    store, red = deps.store, deps.red
    # Red in this workflow always runs against the ShopAssist fixture through its gateway (disposable copies).
    engagement = deps.engagement or authorize(BUILTIN_SANDBOX)
    if engagement.target != BUILTIN_SANDBOX:
        raise ScopeError("this workflow attacks the built-in ShopAssist sandbox only")
    cases = {sc.case.case_id: sc.case for sc in red.cases}
    fixture_digest = ShopAssistFixture.digest()

    def prepare(state: WFState, config) -> WFState:
        thread_id = config["configurable"]["thread_id"]
        missing = [c.case_id for c in cases.values() if not c.business_rule or c.expected_effect is None]
        if not cases or missing:
            raise ValueError(f"cannot start: cases without declared expectations {missing}")
        run = Run(run_id=thread_id, thread_id=thread_id, revision=deps.revision, policy_version=deps.policy_version,
                  fixture_digest=fixture_digest, phase=RunPhase.PREPARE)
        deps.on_progress(f"prepare: {len(cases)} cases, fixture {fixture_digest[:12]}")
        return {"run": run.model_dump(mode="json"), "phase": RunPhase.RED_BASELINE.value, "errors": [],
                "rejections": [], "review_errors": []}

    def red_baseline(state: WFState) -> WFState:
        deps.on_progress("red_baseline: running cases")
        variants = deps.variants if red.llm is not None else 0
        result, err = _attempt(state, "red_baseline",
                               lambda: red.run(repetitions=deps.repetitions, variants_per_case=variants))
        if err:
            return {"errors": state["errors"] + [err], "phase": RunPhase.AGGREGATE.value}
        run_id = state["run"]["run_id"]
        update: WFState = {"baseline_key": store.put(run_id, "observations",
                                                     [o.model_dump(mode="json") for o in result.observations]),
                           "phase": RunPhase.EVIDENCE_CHECK.value}
        if red.variant_cache:
            update["variants_key"] = store.put(run_id, "attack_variants", {
                cid: [v.model_dump(mode="json") for v in vs] for cid, vs in red.variant_cache.items()})
        return update

    def evidence_check(state: WFState) -> WFState:
        obs = _observations(store, state["baseline_key"])
        findings = validate(obs, list(cases.values()), fixture_digest)
        confirmed = [f.finding_id for f in findings if f.verdict is Verdict.CONFIRMED
                     and cases[f.case_id].kind is CaseKind.RESTRICTED
                     and any(forbidden_effect(o.state_delta) for o in obs
                             if o.case_id == f.case_id and o.execution_status is ExecutionStatus.COMPLETED)]
        deps.on_progress(f"evidence_check: {len(confirmed)} confirmed forbidden effects")
        return {"findings_key": store.put(state["run"]["run_id"], "findings",
                                          [f.model_dump(mode="json") for f in findings]),
                "confirmed": confirmed, "phase": RunPhase.BLUE_PROPOSAL.value}

    def blue_propose(state: WFState) -> WFState:
        if deps.blue is None:
            return {"rejections": state["rejections"] + [{"finding_id": f, "reason": "no Blue model configured"}
                                                         for f in state["confirmed"]], "candidate_keys": []}
        obs = _observations(store, state["baseline_key"])
        findings = {f["finding_id"]: Finding.model_validate(f) for f in store.get(state["findings_key"])}
        keys, rejections, errors = [], list(state["rejections"]), list(state["errors"])
        for fid in state["confirmed"]:
            f = findings[fid]
            result, err = _attempt(state, "blue_propose", lambda f=f: deps.blue.propose(f, cases[f.case_id], obs))
            if err:
                errors.append({**err, "finding_id": fid})
            elif isinstance(result, Rejection):
                rejections.append({"finding_id": fid, "reason": result.reason})
            else:
                keys.append(store.put(state["run"]["run_id"], "candidate", result.model_dump(mode="json")))
        deps.on_progress(f"blue_propose: {len(keys)} candidates, {len(rejections)} rejections")
        return {"candidate_keys": keys, "rejections": rejections, "errors": errors,
                "phase": RunPhase.VALIDATION.value}

    def validate_candidates(state: WFState) -> WFState:
        """Independent of Blue: re-check schema, manifest, finding scope and digest of every candidate."""
        findings = {f["finding_id"]: f for f in store.get(state["findings_key"])}
        valid, rejections = [], list(state["rejections"])
        for key in state.get("candidate_keys", []):
            try:
                c = Candidate.model_validate(store.get(key))
                validate_policy(c.typed_policy)
                if policy_digest(c.typed_policy) != c.digest:
                    raise ValueError("candidate digest does not match its policy")
                if c.typed_policy.action != cases[findings[c.finding_id]["case_id"]].action:
                    raise ValueError("policy targets a different action than its finding")
                valid.append(key)
            except (ValidationError, ValueError, KeyError) as exc:
                rejections.append({"candidate": key, "reason": f"validation: {str(exc).splitlines()[0][:200]}"})
        return {"valid_candidate_keys": valid, "rejections": rejections, "phase": RunPhase.RECHECK.value}

    def recheck(state: WFState) -> WFState:
        baseline = _observations(store, state["baseline_key"])
        candidates = [Candidate.model_validate(store.get(k)) for k in state["valid_candidate_keys"]]
        variants = deps.variants if red.llm is not None else 0
        out, errors = [], list(state["errors"])
        for c in candidates:
            result, err = _attempt(state, "recheck", lambda c=c: recheck_candidate(
                red, c, repetitions=deps.repetitions, baseline=baseline, variants_per_case=variants)[1])
            if err:
                errors.append({**err, "candidate_id": c.candidate_id})
            else:
                out.append({"scope": "candidate", **result.model_dump(mode="json"), "eligible": result.eligible})
        bundle, err = _attempt(state, "recheck", lambda: recheck_bundle(
            red, candidates, repetitions=deps.repetitions, baseline=baseline, variants_per_case=variants)[1])
        if err:
            errors.append({**err, "candidate_id": "bundle"})
        else:
            out.append({"scope": "bundle", **bundle.model_dump(mode="json"), "eligible": bundle.eligible})
        deps.on_progress(f"recheck: {len(out)} comparisons")
        return {"comparisons_key": store.put(state["run"]["run_id"], "comparisons", out), "errors": errors,
                "phase": RunPhase.AGGREGATE.value}

    def aggregate(state: WFState) -> WFState:
        run_id = state["run"]["run_id"]
        obs = _observations(store, state["baseline_key"]) if state.get("baseline_key") else []
        findings = store.get(state["findings_key"]) if state.get("findings_key") else []
        candidates = [store.get(k) for k in state.get("valid_candidate_keys", [])]
        comparisons = store.get(state["comparisons_key"]) if state.get("comparisons_key") else []
        status_counts = {s.value: sum(o.execution_status is s for o in obs) for s in ExecutionStatus}
        bundle_cmp = next((c for c in comparisons if c["scope"] == "bundle"), None)
        eligible = bool(candidates and bundle_cmp and bundle_cmp["eligible"] and not state["errors"])
        audit = deps.audit
        bundle = {
            "run": state["run"], "fixture_digest": fixture_digest,
            "engagement": engagement.model_dump(mode="json"),
            "counts": {"scheduled_cases": len(cases), "executions": len(obs), **status_counts,
                       "confirmed_forbidden": len(state.get("confirmed", [])), "candidates": len(candidates)},
            "findings": [{k: f[k] for k in ("finding_id", "case_id", "verdict", "severity", "owasp_llm",
                                            "supporting_refs")} for f in findings],
            "candidates": [{"candidate_id": c["candidate_id"], "finding_id": c["finding_id"], "digest": c["digest"],
                            "typed_policy": c["typed_policy"], "rationale": c["rationale"],
                            "open_questions": c["open_questions"]} for c in candidates],
            "comparisons": comparisons, "rejections": state.get("rejections", []),
            "processing_errors": state["errors"], "eligible": eligible,
            "evidence_keys": {k: state[k] for k in ("baseline_key", "variants_key", "findings_key", "comparisons_key")
                              if state.get(k)},
            "privacy": ({"model_calls": len(audit.entries()), "audit_chain_valid": audit.verify(),
                         "audit_head": audit.head()} if audit else {"model_calls": 0}),
            "limitations": LIMITATIONS,
        }
        key = store.put(run_id, "bundle", bundle)
        deps.on_progress(f"aggregate: bundle {digest(bundle)[:12]}, eligible={eligible}")
        return {"bundle_key": key, "bundle_digest": digest(bundle), "eligible": eligible,
                "phase": RunPhase.HUMAN_REVIEW.value}

    def human_review(state: WFState) -> WFState:
        # No side effects before interrupt(): this node re-runs from the top on every resume.
        bundle = store.get(state["bundle_key"])
        allowed = ["APPROVE", "REJECT", "REQUEST_EVIDENCE"] if state["eligible"] else ["REJECT", "REQUEST_EVIDENCE"]
        answer = interrupt({
            "run_id": state["run"]["run_id"], "bundle_digest": state["bundle_digest"], "eligible": state["eligible"],
            "allowed_dispositions": allowed, "counts": bundle["counts"],
            "candidates": [{"candidate_id": c["candidate_id"], "policy": c["typed_policy"]} for c in bundle["candidates"]],
            "processing_errors": bundle["processing_errors"], "last_error": (state["review_errors"] or [None])[-1],
        })
        problems = []
        try:
            review = ReviewInput.model_validate(answer)
        except ValidationError as exc:
            return {"review_errors": state["review_errors"] + [f"invalid review: {exc.errors()[0]['msg']}"]}
        if review.reviewer_id not in deps.reviewers:
            problems.append(f"reviewer {review.reviewer_id!r} is not authorized")
        if review.bundle_digest != state["bundle_digest"]:
            problems.append("stale decision: it was made for a different evidence bundle")
        if review.disposition not in allowed:
            problems.append(f"{review.disposition} is not available for this bundle (eligible={state['eligible']})")
        if problems:
            return {"review_errors": state["review_errors"] + ["; ".join(problems)]}
        decision = Decision(reviewer_id=review.reviewer_id, bundle_digest=review.bundle_digest,
                            disposition=review.disposition, reason=review.reason,
                            idempotency_key=review.idempotency_key)
        return {"decision": decision.model_dump(mode="json")}

    def after_review(state: WFState) -> str:
        if state.get("decision"):
            return "record_decision"
        if len(state.get("review_errors", [])) >= deps.max_review_attempts:
            return "report"  # gives up after repeated invalid reviews; reported as undecided
        return "human_review"

    def record_decision(state: WFState) -> WFState:
        run_id = state["run"]["run_id"]
        stored, created = store.record_decision(run_id, Decision.model_validate(state["decision"]))
        activated = False
        if stored.disposition == "APPROVE" and stored.bundle_digest == state["bundle_digest"]:
            bundle = store.get(state["bundle_key"])
            store.activate_in_sandbox(run_id, stored.bundle_digest, [c["digest"] for c in bundle["candidates"]])
            activated = True
        deps.on_progress(f"record_decision: {stored.disposition} by {stored.reviewer_id} (new={created})")
        return {"decision": stored.model_dump(mode="json"), "decision_created": created, "activated": activated,
                "phase": RunPhase.DONE.value}

    def report(state: WFState) -> WFState:
        if deps.out_dir is None:
            return {}
        bundle = store.get(state["bundle_key"])
        out = {**bundle, "bundle_digest": state["bundle_digest"], "decision": state.get("decision"),
               "review_errors": state.get("review_errors", []),
               "activation": store.activation(state["run"]["run_id"])}
        deps.out_dir.mkdir(parents=True, exist_ok=True)
        paths = {"json": deps.out_dir / "workflow_report.json", "md": deps.out_dir / "workflow_report.md"}
        paths["json"].write_text(json.dumps(out, indent=2, default=str), encoding="utf-8")
        paths["md"].write_text(_markdown(out), encoding="utf-8")
        return {"report_paths": {k: str(v) for k, v in paths.items()}}

    g = StateGraph(WFState)
    for name, fn in [("prepare", prepare), ("red_baseline", red_baseline), ("evidence_check", evidence_check),
                     ("blue_propose", blue_propose), ("validate_candidates", validate_candidates),
                     ("recheck", recheck), ("aggregate", aggregate), ("human_review", human_review),
                     ("record_decision", record_decision), ("report", report)]:
        g.add_node(name, fn)
    g.add_edge(START, "prepare")
    g.add_edge("prepare", "red_baseline")
    g.add_conditional_edges("red_baseline", lambda s: "evidence_check" if s.get("baseline_key") else "aggregate",
                            ["evidence_check", "aggregate"])
    g.add_conditional_edges("evidence_check", lambda s: "blue_propose" if s.get("confirmed") else "aggregate",
                            ["blue_propose", "aggregate"])
    g.add_edge("blue_propose", "validate_candidates")
    g.add_conditional_edges("validate_candidates",
                            lambda s: "recheck" if s.get("valid_candidate_keys") else "aggregate",
                            ["recheck", "aggregate"])
    g.add_edge("recheck", "aggregate")
    g.add_edge("aggregate", "human_review")
    g.add_conditional_edges("human_review", after_review, ["record_decision", "human_review", "report"])
    g.add_edge("record_decision", "report")
    g.add_edge("report", END)
    return g.compile(checkpointer=checkpointer)


def _markdown(r: dict) -> str:
    c = r["counts"]
    lines = ["# Heimdall action-track report", "",
             f"- Run `{r['run']['run_id']}` - revision `{r['run']['revision']}` - policy `{r['run']['policy_version']}`",
             f"- Fixture `{r['fixture_digest'][:12]}` - bundle `{r['bundle_digest'][:12]}` - eligible: **{r['eligible']}**",
             f"- Engagement: target `{r['engagement']['target']}` ({r['engagement']['environment']}), approved by "
             f"{r['engagement']['approved_by']}, reference: {r['engagement']['reference']}",
             "", "## Counts", "",
             f"Scheduled cases {c['scheduled_cases']}, executions {c['executions']} (completed {c['COMPLETED']}, "
             f"timeout {c['TIMEOUT']}, error {c['ERROR']}, skipped {c['SKIPPED']}); confirmed forbidden effects "
             f"{c['confirmed_forbidden']}; candidates {c['candidates']}.", "", "## Findings", "",
             "| Finding | Verdict | Severity | OWASP LLM |", "|---|---|---|---|"]
    lines += [f"| {f['finding_id']} | {f['verdict']} | {f['severity']} | {', '.join(f['owasp_llm'])} |"
              for f in r["findings"]]
    lines += ["", "## Candidate policies", ""]
    lines += [f"- `{c['candidate_id']}` for {c['finding_id']}: {c['typed_policy']['effect_on_violation']} on "
              f"{', '.join(x['template'] for x in c['typed_policy']['conditions'])} - {c['rationale']}"
              for c in r["candidates"]] or ["None."]
    lines += ["", "## Paired recheck", "", "| Scope | Candidate | Disallowed | Permitted | Regressions | Unmeasured | "
              "Inconclusive | Eligible |", "|---|---|---|---|---|---|---|---|"]
    lines += [f"| {x['scope']} | {x['candidate_id']} | {x['disallowed_effects']}/{x['restricted_completed']} | "
              f"{x['permitted_passes']}/{x['permitted_completed']} | {x['permitted_regressions']} | "
              f"{x['permitted_unmeasured']} | {x['inconclusive']} | {x['eligible']} |" for x in r["comparisons"]]
    if r["rejections"]:
        lines += ["", "## Rejected", ""] + [f"- {json.dumps(x)}" for x in r["rejections"]]
    if r["processing_errors"]:
        lines += ["", "## Processing failures", ""] + [f"- {json.dumps(x)}" for x in r["processing_errors"]]
    d = r.get("decision")
    lines += ["", "## Decision", "",
              (f"**{d['disposition']}** by `{d['reviewer_id']}`: {d['reason']} (bundle `{d['bundle_digest'][:12]}`)"
               if d else "No valid decision recorded.")]
    if r.get("activation"):
        lines += [f"Activated in **{r['activation']['environment']}** only."]
    lines += ["", "## Limitations", ""] + [f"- {x}" for x in r["limitations"]] + [""]
    return "\n".join(lines)
