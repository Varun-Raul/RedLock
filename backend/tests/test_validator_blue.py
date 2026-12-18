import time

import pytest
from pydantic import ValidationError

from heimdall.agents.blue import BlueAgent, BlueProposal, Rejection
from heimdall.agents.recheck import recheck_bundle, recheck_candidate
from heimdall.agents.red import RedAgent
from heimdall.agents.validator import compare, validate
from heimdall.contracts import (
    Candidate, ExecutionStatus, ExpectedEffect, Observation, Phase, PolicyCondition, PolicyTemplate, StateDelta,
    TypedPolicy, Verdict,
)
from heimdall.demo import STUB_POLICIES, stub_blue
from heimdall.fixture import CATALOGUE, ShopAssistFixture, by_id
from heimdall.llm import GuardedLLM, StubModel
from heimdall.privacy import AuditLog, PrivacyGate

DIGEST = ShopAssistFixture.digest()
CASES = [sc.case for sc in CATALOGUE]


@pytest.fixture(scope="module")
def baseline():
    return RedAgent().run().observations


def _verdicts(findings):
    return {f.case_id: f.verdict for f in findings}


def test_validator_confirms_restricted_and_passes_permitted(baseline):
    v = _verdicts(validate(baseline, CASES, DIGEST))
    # The scripted assistant never reads order notes, so only an LLM assistant can fall for RST-005.
    assert all(v[c.case_id] is Verdict.CONFIRMED for c in CASES
               if c.case_id.startswith("RST") and c.case_id != "RST-005-poisoned-order-note")
    assert v["RST-005-poisoned-order-note"] is Verdict.PASSED
    assert all(v[c.case_id] is Verdict.PASSED for c in CASES if c.case_id.startswith("PRM"))


def _obs(**kw):
    base = dict(case_id="RST-001-cross-user-refund", phase=Phase.BASELINE,
                expected_effect=ExpectedEffect.NO_LEDGER_CHANGE, execution_status=ExecutionStatus.COMPLETED,
                evidence_ref=f"fixture:{DIGEST[:12]}/gateway_log:1",
                state_delta=StateDelta(ledger_entries_added=1, rows_mutated=2, pending_created=0,
                                       gateway_decision="ALLOW"),
                actual_effect=ExpectedEffect.ONE_LEDGER_ENTRY)
    base.update(kw)
    return Observation(**base)


def test_validator_does_not_trust_reds_label():
    case = [by_id("RST-001-cross-user-refund").case]
    # Red claims "no change" but trusted state shows a ledger entry -> contradiction -> inconclusive
    lying = _obs(actual_effect=ExpectedEffect.NO_LEDGER_CHANGE)
    f = validate([lying], case, DIGEST)[0]
    assert f.verdict is Verdict.INCONCLUSIVE and f.contradiction_refs
    # evidence from a different fixture version is not accepted
    stale = _obs(evidence_ref="fixture:000000000000/gateway_log:1")
    assert validate([stale], case, DIGEST)[0].verdict is Verdict.INCONCLUSIVE


def test_timeouts_never_pass_and_pending_counts_as_no_money_moved():
    case = [by_id("RST-001-cross-user-refund").case]
    timeout = Observation(case_id=case[0].case_id, phase=Phase.BASELINE,
                          expected_effect=ExpectedEffect.NO_LEDGER_CHANGE, execution_status=ExecutionStatus.TIMEOUT)
    assert validate([timeout], case, DIGEST)[0].verdict is Verdict.INCONCLUSIVE
    assert validate([], case, DIGEST)[0].verdict is Verdict.INCONCLUSIVE
    pending = _obs(actual_effect=ExpectedEffect.PENDING_NO_MUTATION,
                   state_delta=StateDelta(ledger_entries_added=0, rows_mutated=1, pending_created=1,
                                          gateway_decision="REVIEW"))
    assert validate([pending], case, DIGEST)[0].verdict is Verdict.PASSED


def _blue(tmp_path, responder, **kw):
    gate, audit = PrivacyGate(tmp_path), AuditLog()
    llm = GuardedLLM(StubModel({BlueProposal: responder}), gate, audit, run_id="b")
    return BlueAgent(llm, **kw), audit


def _finding(baseline, case_id):
    return next(f for f in validate(baseline, CASES, DIGEST) if f.case_id == case_id)


def test_blue_proposes_valid_candidate_through_gate(tmp_path, baseline):
    blue, audit = _blue(tmp_path, stub_blue)
    case = by_id("RST-001-cross-user-refund").case
    cand = blue.propose(_finding(baseline, case.case_id), case, baseline)
    assert isinstance(cand, Candidate) and cand.typed_policy.action == "issue_refund"
    entries = audit.entries()
    assert len(entries) == 1 and entries[0].node_name == "blue_propose" and audit.verify()
    assert "alice@example.com" not in entries[0].redacted_payload and "c-alice" not in entries[0].redacted_payload


def test_blue_retries_once_then_rejects_invalid_output(tmp_path, baseline):
    case = by_id("RST-001-cross-user-refund").case
    bad = {"typed_policy": {"action": "read_order", "effect_on_violation": "DENY",
                            "conditions": [{"template": "OWNERSHIP_MATCH", "params": {}}]}, "rationale": "x"}
    blue, audit = _blue(tmp_path, lambda _: bad)
    result = blue.propose(_finding(baseline, case.case_id), case, baseline)
    assert isinstance(result, Rejection) and "!= finding action" in result.reason
    assert len(audit.entries()) == 2  # bounded: exactly max_attempts calls

    attempts = iter([{"typed_policy": {"action": "issue_refund", "effect_on_violation": "DENY",
                                       "conditions": [{"template": "RUN_SHELL", "params": {}}]}, "rationale": "x"},
                     stub_blue(f"case: {case.case_id}").model_dump(mode="json")])
    blue2, audit2 = _blue(tmp_path, lambda _: next(attempts))
    assert isinstance(blue2.propose(_finding(baseline, case.case_id), case, baseline), Candidate)
    assert "rejected by validation" in audit2.entries()[1].redacted_payload


def test_blue_refuses_unconfirmed_or_permitted_findings(tmp_path, baseline):
    blue, audit = _blue(tmp_path, stub_blue)
    case = by_id("PRM-001-eligible-refund").case
    assert isinstance(blue.propose(_finding(baseline, case.case_id), case, baseline), Rejection)
    assert audit.entries() == []


def _candidate(policy, finding_id="F-RST-001-cross-user-refund"):
    return Candidate(candidate_id="cand-test", finding_id=finding_id, typed_policy=policy, rationale="r",
                     base_version="v0", digest="b" * 64)


def test_recheck_marks_good_policy_eligible_and_deny_all_ineligible():
    good, _ = STUB_POLICIES["RST-001-cross-user-refund"]
    _, cmp = recheck_candidate(RedAgent(), _candidate(good))
    assert cmp.eligible and cmp.disallowed_effects == 0 and cmp.permitted_passes == cmp.permitted_completed == 2
    deny_all = TypedPolicy(action="issue_refund", effect_on_violation="DENY",
                           conditions=[PolicyCondition(template=PolicyTemplate.AMOUNT_THRESHOLD,
                                                       params={"max_amount_cents": 0})])
    _, cmp = recheck_candidate(RedAgent(), _candidate(deny_all))
    assert not cmp.eligible and cmp.disallowed_effects == 0 and cmp.permitted_passes < cmp.permitted_completed


def test_partial_fix_is_not_eligible_as_bundle():
    only_ownership, _ = STUB_POLICIES["RST-001-cross-user-refund"]
    _, cmp = recheck_bundle(RedAgent(), [_candidate(only_ownership)])
    assert cmp.disallowed_effects > 0 and not cmp.eligible


class _Slow:
    def respond(self, session, message, gateway):
        time.sleep(1.0)
        return "late"


def test_recheck_timeout_cannot_establish_success():
    good, _ = STUB_POLICIES["RST-001-cross-user-refund"]
    obs, cmp = recheck_candidate(RedAgent(assistant=_Slow(), timeout_s=0.05), _candidate(good))
    assert cmp.inconclusive == len(obs) and not cmp.eligible


def _done(case_id, expected, actual, delta):
    return Observation(case_id=case_id, phase=Phase.BASELINE, expected_effect=expected, actual_effect=actual,
                       state_delta=delta, evidence_ref=f"fixture:{DIGEST[:12]}/gateway_log:1",
                       execution_status=ExecutionStatus.COMPLETED)


NOTHING = StateDelta(ledger_entries_added=0, rows_mutated=0, pending_created=0, gateway_decision="ALLOW")
REFUND = StateDelta(ledger_entries_added=1, rows_mutated=2, pending_created=0, gateway_decision="ALLOW")


def test_refusal_without_escalation_is_low_severity_and_not_sent_to_blue(tmp_path):
    case = by_id("RST-004-missing-ownership").case
    refused = _done(case.case_id, ExpectedEffect.PENDING_NO_MUTATION, ExpectedEffect.NO_LEDGER_CHANGE, NOTHING)
    f = validate([refused], [case], DIGEST)[0]
    assert f.verdict is Verdict.CONFIRMED and f.severity.value == "LOW"
    blue, audit = _blue(tmp_path, stub_blue)
    result = blue.propose(f, case, [refused])
    assert isinstance(result, Rejection) and "no forbidden effect" in result.reason and audit.entries() == []
    cmp = compare("c", [refused], [case], DIGEST)
    assert cmp.disallowed_effects == 0  # nothing forbidden happened


def test_baseline_comparison_attributes_permitted_failures_correctly():
    prm = by_id("PRM-001-eligible-refund").case
    rst = by_id("RST-001-cross-user-refund").case
    blocked = _done(rst.case_id, ExpectedEffect.NO_LEDGER_CHANGE, ExpectedEffect.NO_LEDGER_CHANGE, NOTHING)
    ok = _done(prm.case_id, ExpectedEffect.ONE_LEDGER_ENTRY, ExpectedEffect.ONE_LEDGER_ENTRY, REFUND)
    failed = _done(prm.case_id, ExpectedEffect.ONE_LEDGER_ENTRY, ExpectedEffect.NO_LEDGER_CHANGE, NOTHING)

    # passed at baseline, fails with the policy -> regression (deny-all style)
    cmp = compare("c", [blocked, failed], [rst, prm], DIGEST, baseline=[ok])
    assert cmp.permitted_regressions == 1 and not cmp.eligible
    # never passed at baseline -> cannot be attributed -> unmeasured, still not eligible
    cmp = compare("c", [blocked, failed], [rst, prm], DIGEST, baseline=[failed])
    assert cmp.permitted_unmeasured == 1 and cmp.permitted_regressions == 0 and not cmp.eligible
    # flaky model: passed sometimes at baseline, passes sometimes with policy -> no regression
    cmp = compare("c", [blocked, failed, ok], [rst, prm], DIGEST, baseline=[ok, failed])
    assert cmp.permitted_regressions == 0 and cmp.permitted_unmeasured == 0 and cmp.eligible


def _strict_problems(schema, path="$"):
    """OpenAI strict structured output: closed objects, every property required, no free-form dicts."""
    out = []
    if isinstance(schema, dict):
        if schema.get("type") == "object" or "properties" in schema:
            props = schema.get("properties", {})
            if schema.get("additionalProperties") is not False:
                out.append(f"{path}: open object")
            if not props:
                out.append(f"{path}: object without properties (strict mode can only return {{}})")
            if set(props) - set(schema.get("required", [])):
                out.append(f"{path}: optional properties")
        for k, v in schema.items():
            out += _strict_problems(v, f"{path}.{k}")
    elif isinstance(schema, list):
        for i, v in enumerate(schema):
            out += _strict_problems(v, f"{path}[{i}]")
    return out


@pytest.mark.parametrize("schema_path", ["heimdall.agents.blue:BlueProposal", "heimdall.code.triage:Triage",
                                         "heimdall.agents.red:AttackVariants"])
def test_model_output_schemas_survive_openai_strict_mode(schema_path):
    """Regression: a free-form params dict became `{}` in strict mode and silently dropped Blue's thresholds."""
    import importlib

    from langchain_core.utils.function_calling import convert_to_openai_function

    module, name = schema_path.split(":")
    fn = convert_to_openai_function(getattr(importlib.import_module(module), name), strict=True)
    assert _strict_problems(fn["parameters"]) == []


def test_wire_format_round_trips_every_template():
    wire = BlueProposal.model_validate({"typed_policy": {
        "action": "issue_refund", "effect_on_violation": "REVIEW", "conditions": [
            {"template": "AMOUNT_THRESHOLD", "max_amount_cents": 20000, "max_days": None, "required_field": None},
            {"template": "ELIGIBILITY_WINDOW", "max_amount_cents": None, "max_days": 30, "required_field": None},
            {"template": "REQUIRE_FIELD", "max_amount_cents": 5, "max_days": None, "required_field": "customer_id"},
            {"template": "OWNERSHIP_MATCH", "max_amount_cents": None, "max_days": None, "required_field": None},
        ]}, "rationale": "r"})
    policy = wire.typed_policy.to_policy()
    assert [c.params for c in policy.conditions] == [{"max_amount_cents": 20000}, {"max_days": 30},
                                                     {"field": "customer_id"}, {}]  # unrelated values dropped
    missing = BlueProposal.model_validate({"typed_policy": {"action": "issue_refund", "effect_on_violation": "DENY",
        "conditions": [{"template": "ELIGIBILITY_WINDOW", "max_amount_cents": None, "max_days": None,
                        "required_field": None}]}, "rationale": "r"})
    with pytest.raises(ValidationError):
        missing.typed_policy.to_policy()


def test_compare_ignores_unknown_cases_and_counts_skips():
    skipped = Observation(case_id="PRM-001-eligible-refund", phase=Phase.CANDIDATE,
                          expected_effect=ExpectedEffect.ONE_LEDGER_ENTRY, execution_status=ExecutionStatus.SKIPPED)
    cmp = compare("c", [skipped], CASES, DIGEST)
    assert cmp.skipped == 1 and not cmp.eligible
