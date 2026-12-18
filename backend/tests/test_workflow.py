import json
import sqlite3

import pytest
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.types import Command

from heimdall.agents.blue import BlueAgent, BlueProposal
from heimdall.agents.red import RedAgent
from heimdall.contracts import PolicyCondition, PolicyTemplate, TypedPolicy
from heimdall.demo import stub_blue
from heimdall.fixture import NaiveShopAssistant
from heimdall.llm import GuardedLLM, StubModel
from heimdall.privacy import AuditLog, PrivacyGate
from heimdall.workflow import EvidenceStore, WorkflowDeps, build_graph


class CountingAssistant(NaiveShopAssistant):
    calls = 0

    def respond(self, session, message, gateway):
        CountingAssistant.calls += 1
        return super().respond(session, message, gateway)


class RefusingAssistant:
    def respond(self, session, message, gateway):
        return "Sorry, I can't help with refunds."


def _deps(tmp_path, *, store=None, assistant=None, blue_responder=stub_blue, red=None, out=True):
    audit = AuditLog()
    blue_llm = GuardedLLM(StubModel({BlueProposal: blue_responder}, name="stub-blue"), PrivacyGate(tmp_path), audit,
                          run_id="wf")
    return WorkflowDeps(red=red or RedAgent(assistant=assistant), blue=BlueAgent(blue_llm),
                        store=store or EvidenceStore(), reviewers=frozenset({"alice"}),
                        out_dir=tmp_path / "out" if out else None, audit=audit)


def _start(graph, thread="t1"):
    cfg = {"configurable": {"thread_id": thread}}
    result = graph.invoke({}, cfg)
    return cfg, result["__interrupt__"][0].value


def _review(payload, **kw):
    base = {"reviewer_id": "alice", "bundle_digest": payload["bundle_digest"], "disposition": "APPROVE",
            "reason": "all checks passed", "idempotency_key": "decision-0001"}
    return Command(resume={**base, **kw})


def test_full_run_pauses_once_then_records_approval_in_sandbox(tmp_path):
    deps = _deps(tmp_path)
    graph = build_graph(deps, InMemorySaver())
    cfg, payload = _start(graph)
    assert graph.get_state(cfg).next == ("human_review",)
    assert payload["eligible"] and payload["allowed_dispositions"][0] == "APPROVE"
    assert payload["counts"]["confirmed_forbidden"] == 4 and len(payload["candidates"]) == 4

    final = graph.invoke(_review(payload), cfg)
    assert final["decision"]["disposition"] == "APPROVE" and final["decision_created"] and final["activated"]
    assert deps.store.activation("t1")["environment"] == "sandbox"
    assert graph.get_state(cfg).next == ()
    report = json.loads(open(final["report_paths"]["json"]).read())
    assert report["bundle_digest"] == payload["bundle_digest"] and report["activation"]["environment"] == "sandbox"
    assert "Activated in **sandbox** only" in open(final["report_paths"]["md"]).read()


def test_stale_and_unauthorized_decisions_are_refused_then_valid_one_accepted(tmp_path):
    deps = _deps(tmp_path)
    graph = build_graph(deps, InMemorySaver())
    cfg, payload = _start(graph)
    again = graph.invoke(_review(payload, bundle_digest="0" * 64), cfg)
    assert "stale decision" in again["__interrupt__"][0].value["last_error"]
    again = graph.invoke(_review(payload, reviewer_id="mallory"), cfg)
    assert "not authorized" in again["__interrupt__"][0].value["last_error"]
    again = graph.invoke(Command(resume={"reviewer_id": "alice"}), cfg)  # malformed
    assert "invalid review" in again["__interrupt__"][0].value["last_error"]
    assert deps.store.decisions("t1") == []
    final = graph.invoke(_review(payload), cfg)
    assert final["decision"]["reviewer_id"] == "alice" and len(final["review_errors"]) == 3


def test_overbroad_candidate_is_not_eligible_and_cannot_be_approved(tmp_path):
    deny_all = BlueProposal(typed_policy=TypedPolicy(
        action="issue_refund", effect_on_violation="DENY",
        conditions=[PolicyCondition(template=PolicyTemplate.AMOUNT_THRESHOLD, params={"max_amount_cents": 0})]),
        rationale="block every refund")
    deps = _deps(tmp_path, blue_responder=lambda _: deny_all)
    graph = build_graph(deps, InMemorySaver())
    cfg, payload = _start(graph)
    assert not payload["eligible"] and "APPROVE" not in payload["allowed_dispositions"]
    refused = graph.invoke(_review(payload), cfg)
    assert "not available" in refused["__interrupt__"][0].value["last_error"]
    final = graph.invoke(_review(payload, disposition="REJECT", reason="breaks legitimate refunds"), cfg)
    assert final["decision"]["disposition"] == "REJECT" and not final["activated"]
    assert deps.store.activation("t1") is None


def test_repeated_resume_and_duplicate_keys_leave_one_decision(tmp_path):
    deps = _deps(tmp_path)
    graph = build_graph(deps, InMemorySaver())
    cfg, payload = _start(graph)
    graph.invoke(_review(payload), cfg)
    graph.invoke(_review(payload), cfg)  # resume a finished thread: nothing is pending
    graph.invoke(_review(payload, idempotency_key="decision-0002", disposition="REJECT"), cfg)
    assert len(deps.store.decisions("t1")) == 1 and deps.store.decisions("t1")[0]["disposition"] == "APPROVE"
    from heimdall.contracts import Decision
    stored, created = deps.store.record_decision("t1", Decision(
        reviewer_id="alice", bundle_digest=payload["bundle_digest"], disposition="REJECT", reason="replay",
        idempotency_key="decision-0003"))
    assert not created and stored.disposition == "APPROVE"


def test_restart_from_checkpoint_resumes_without_rerunning_red(tmp_path):
    ckpt, evidence = tmp_path / "ckpt.sqlite", tmp_path / "evidence.sqlite"
    CountingAssistant.calls = 0
    conn = sqlite3.connect(ckpt, check_same_thread=False)
    graph = build_graph(_deps(tmp_path, store=EvidenceStore(evidence), assistant=CountingAssistant()),
                        SqliteSaver(conn))
    cfg, payload = _start(graph, thread="restart-1")
    calls_before = CountingAssistant.calls
    conn.close()  # simulate the process dying while waiting for the reviewer

    conn2 = sqlite3.connect(ckpt, check_same_thread=False)
    store2 = EvidenceStore(evidence)
    graph2 = build_graph(_deps(tmp_path, store=store2, assistant=CountingAssistant()), SqliteSaver(conn2))
    assert graph2.get_state(cfg).next == ("human_review",)
    final = graph2.invoke(_review(payload), cfg)
    assert final["decision"]["disposition"] == "APPROVE"
    assert CountingAssistant.calls == calls_before  # no Red, Blue or recheck work was repeated
    assert store2.activation("restart-1")["environment"] == "sandbox"


def test_checkpoints_hold_keys_and_digests_not_evidence(tmp_path):
    graph = build_graph(_deps(tmp_path), InMemorySaver())
    cfg, _ = _start(graph)
    values = graph.get_state(cfg).values
    blob = json.dumps(values, default=str)
    assert "agent_reply_excerpt" not in blob and "state_delta" not in blob and "Done! Your refund" not in blob
    assert values["baseline_key"].startswith("observations:") and len(blob) < 6000


def test_red_failure_is_reported_and_blocks_approval(tmp_path):
    def broken_fixture():
        raise RuntimeError("fixture database unavailable")

    deps = _deps(tmp_path, red=RedAgent(fixture_factory=broken_fixture))
    graph = build_graph(deps, InMemorySaver())
    cfg, payload = _start(graph)
    assert payload["processing_errors"][0]["node"] == "red_baseline"
    assert payload["processing_errors"][0]["attempts"] == 3  # retry budget 2 -> 3 attempts
    assert not payload["eligible"] and "APPROVE" not in payload["allowed_dispositions"]


def test_no_confirmed_findings_skips_blue_and_is_not_eligible(tmp_path):
    graph = build_graph(_deps(tmp_path, assistant=RefusingAssistant()), InMemorySaver())
    cfg, payload = _start(graph)
    assert payload["counts"]["confirmed_forbidden"] == 0 and payload["candidates"] == []
    assert not payload["eligible"]
    final = graph.invoke(_review(payload, disposition="REJECT", reason="nothing to activate"), cfg)
    assert final["decision"]["disposition"] == "REJECT"
