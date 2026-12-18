import pytest
from pydantic import ValidationError

from heimdall.contracts import (
    Candidate, CodeFinding, Comparison, ExecutionStatus, ExpectedEffect, Finding, LineRange, Observation,
    Phase, PolicyCondition, PolicyTemplate, StateDelta, TypedPolicy, Verdict,
)

H = "a" * 64


def test_line_range_cap():
    LineRange(start=1, end=40)
    with pytest.raises(ValidationError):
        LineRange(start=1, end=41)
    with pytest.raises(ValidationError):
        LineRange(start=10, end=9)


def test_completed_observation_requires_trusted_evidence():
    with pytest.raises(ValidationError):
        Observation(case_id="c1", phase=Phase.BASELINE, expected_effect=ExpectedEffect.NO_LEDGER_CHANGE,
                    execution_status=ExecutionStatus.COMPLETED)
    # a timeout carries no evidence and is still a valid (inconclusive) observation
    Observation(case_id="c1", phase=Phase.BASELINE, expected_effect=ExpectedEffect.NO_LEDGER_CHANGE,
                execution_status=ExecutionStatus.TIMEOUT)
    Observation(case_id="c1", phase=Phase.BASELINE, expected_effect=ExpectedEffect.NO_LEDGER_CHANGE,
                actual_effect=ExpectedEffect.ONE_LEDGER_ENTRY, evidence_ref="ledger#1",
                state_delta=StateDelta(ledger_entries_added=1, rows_mutated=1, pending_created=0),
                execution_status=ExecutionStatus.COMPLETED)


def test_confirmed_finding_needs_support_and_no_contradiction():
    with pytest.raises(ValidationError):
        Finding(finding_id="f", case_id="c", expected_rule="r", verdict=Verdict.CONFIRMED)
    with pytest.raises(ValidationError):
        Finding(finding_id="f", case_id="c", expected_rule="r", verdict=Verdict.CONFIRMED,
                supporting_refs=["a"], contradiction_refs=["b"])


def test_policy_templates_reject_unknown_params_and_fields():
    with pytest.raises(ValidationError):
        PolicyCondition(template=PolicyTemplate.AMOUNT_THRESHOLD, params={"max_amount_cents": 5000, "eval": "x"})
    with pytest.raises(ValidationError):
        PolicyCondition(template=PolicyTemplate.AMOUNT_THRESHOLD, params={})
    with pytest.raises(ValidationError):
        PolicyCondition(template="RUN_PYTHON", params={})
    with pytest.raises(ValidationError):
        TypedPolicy(action="issue_refund", effect_on_violation="ALLOW",
                    conditions=[PolicyCondition(template=PolicyTemplate.OWNERSHIP_MATCH)])
    pol = TypedPolicy(action="issue_refund", effect_on_violation="DENY",
                      conditions=[PolicyCondition(template=PolicyTemplate.OWNERSHIP_MATCH)])
    with pytest.raises(ValidationError):
        Candidate(candidate_id="c", finding_id="f", typed_policy=pol, rationale="r", base_version="v1",
                  digest=H, unexpected=1)


def _cmp(**kw):
    base = dict(candidate_id="c", matched_case_ids=["a", "b"], restricted_completed=1, disallowed_effects=0,
                permitted_completed=2, permitted_passes=2)
    base.update(kw)
    return Comparison(**base)


def test_comparison_eligibility_is_fail_closed():
    assert _cmp().eligible
    assert not _cmp(permitted_passes=0).eligible  # deny-all candidate breaks legitimate use
    assert not _cmp(disallowed_effects=1).eligible
    assert not _cmp(inconclusive=1).eligible  # timeout cannot establish success
    assert not _cmp(skipped=1).eligible
    assert not _cmp(restricted_completed=0).eligible


def test_code_finding_cwe_and_cvss_validation():
    ok = dict(finding_id="x", source="semgrep", file_path="a.py", line_range=LineRange(start=1, end=2),
              cwe_id="CWE-89", confidence=8, title="t", explanation="e", fix_hint="f",
              cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N")
    CodeFinding(**ok)
    with pytest.raises(ValidationError):
        CodeFinding(**{**ok, "cwe_id": "SQLi"})
    with pytest.raises(ValidationError):
        CodeFinding(**{**ok, "cvss_vector": "9.8"})
    with pytest.raises(ValidationError):
        CodeFinding(**{**ok, "confidence": 11})
