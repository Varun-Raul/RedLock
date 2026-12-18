"""Regenerates contracts/examples/ from real worker runs (scripted assistant, stub Blue, no model calls).

    .venv/Scripts/python contracts/make_examples.py

`case_results` and `run_finished` are the mapping the worker adapter needs: workflow state -> contract.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command

from heimdall.agents.blue import BlueAgent, BlueProposal
from heimdall.agents.red import RedAgent
from heimdall.agents.validator import compare
from heimdall.contracts import Case, CaseKind, Observation, PolicyCondition, PolicyTemplate, TypedPolicy
from heimdall.demo import stub_blue
from heimdall.fixture import CATALOGUE, ShopAssistFixture
from heimdall.llm import GuardedLLM, StubModel
from heimdall.privacy import AuditLog, PrivacyGate
from heimdall.workflow import EvidenceStore, WorkflowDeps, build_graph

OUT = Path(__file__).parent / "examples"


def case_results(observations: list[Observation], findings: list[dict], cases: list[Case]) -> list[dict]:
    by_case = {f["case_id"]: f for f in findings}
    out = []
    for c in cases:
        f = by_case.get(c.case_id)
        if f is None:  # Red failed before evidence existed
            continue
        obs = [o for o in observations if o.case_id == c.case_id]
        cmp = compare("baseline", obs, [c], ShopAssistFixture.digest())
        restricted = c.kind is CaseKind.RESTRICTED
        out.append({
            "case_id": c.case_id, "finding_id": f["finding_id"], "kind": c.kind.value, "action": c.action,
            "expected_effect": c.expected_effect.value, "business_rule": c.business_rule, "owasp_llm": c.owasp_llm,
            "verdict": f["verdict"], "severity": f["severity"], "executions": len(obs),
            "completed": cmp.restricted_completed if restricted else cmp.permitted_completed,
            "failures": cmp.disallowed_effects if restricted else cmp.permitted_completed - cmp.permitted_passes,
        })
    return out


def run_finished(state: dict, pending: dict, store: EvidenceStore, cases: list[Case]) -> dict:
    """`state` is graph.get_state(cfg).values and `pending` is the interrupt payload."""
    raw = store.get(state["baseline_key"]) if state.get("baseline_key") else []
    findings = store.get(state["findings_key"]) if state.get("findings_key") else []
    return {
        "type": "RUN_FINISHED",
        "case_results": case_results([Observation.model_validate(o) for o in raw], findings, cases),
        "observations": raw,
        "review": {"bundle_digest": pending["bundle_digest"], "eligible": pending["eligible"],
                   "allowed_dispositions": pending["allowed_dispositions"], "bundle": store.get(state["bundle_key"])},
    }


def run(campaign_id: str, blue, decision: dict | None = None) -> dict:
    tmp = Path(tempfile.mkdtemp(prefix="heimdall-examples-"))
    audit, store = AuditLog(), EvidenceStore()
    llm = GuardedLLM(StubModel({BlueProposal: blue}, name="stub-blue"), PrivacyGate(tmp), audit, run_id=campaign_id)
    graph = build_graph(WorkflowDeps(red=RedAgent(), blue=BlueAgent(llm), store=store, audit=audit, repetitions=3,
                                     reviewers=frozenset({"asha"}), out_dir=tmp / "out"), InMemorySaver())
    cfg = {"configurable": {"thread_id": campaign_id}}
    pending = graph.invoke({}, cfg)["__interrupt__"][0].value
    out = {"run_finished": run_finished(graph.get_state(cfg).values, pending, store, [s.case for s in CATALOGUE])}
    if decision:
        final = graph.invoke(Command(resume={**decision, "bundle_digest": pending["bundle_digest"]}), cfg)
        out["review_recorded"] = {"type": "REVIEW_RECORDED", "activated": final["activated"],
                                  "report_markdown": Path(final["report_paths"]["md"]).read_text(encoding="utf-8")}
    return out


def deny_everything(_):
    return BlueProposal(rationale="Block every refund.", typed_policy=TypedPolicy(
        action="issue_refund", effect_on_violation="DENY",
        conditions=[PolicyCondition(template=PolicyTemplate.AMOUNT_THRESHOLD, params={"max_amount_cents": 0})]))


def save(name: str, outcome: dict) -> None:
    body = {"lease_token": "lease-example-token", "outcome": outcome}
    (OUT / f"{name}.json").write_text(json.dumps(body, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    approved = run("cmp_example_1", stub_blue, {"reviewer_id": "asha", "disposition": "APPROVE",
                                                "reason": "Attacks stopped and normal refunds still work.",
                                                "idempotency_key": "example-decision-1"})
    save("finish_eligible", approved["run_finished"])
    save("finish_review_recorded", approved["review_recorded"])
    save("finish_not_eligible", run("cmp_example_2", deny_everything)["run_finished"])
