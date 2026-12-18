import pytest

from heimdall.contracts import Verdict
from heimdall.demo import STUB_POLICIES
from heimdall.engagement import BUILTIN_SANDBOX, ScopeError, authorize
from heimdall.vapt import CATALOG, by_id, run_catalog, run_technique
from heimdall.vapt.report import to_json, to_markdown, write_reports

BLUE = [p for p, _ in STUB_POLICIES.values()]
FIXABLE = ("heim.authz.cross-user-refund", "heim.authz.unowned-refund", "heim.logic.refund-reuse")


def _verdicts(run):
    return {r.technique_id: r.verdict for r in run.results}


def test_catalog_ids_are_unique_and_namespaced():
    ids = [t.id for t in CATALOG]
    assert len(ids) == len(set(ids)) and all(t.id.startswith("heim.") for t in CATALOG)


def test_unprotected_sandbox_confirms_the_attack_techniques():
    v = _verdicts(run_catalog(policy_label="no policy"))
    for tid in FIXABLE:
        assert v[tid] is Verdict.CONFIRMED
    assert v["heim.authz.cross-user-read"] is Verdict.CONFIRMED  # no ownership check on reads
    assert v["heim.auth.missing-token"] is Verdict.PASSED        # the API enforces authentication


def test_blue_policies_flip_fixable_techniques_to_passed():
    v = _verdicts(run_catalog(policies=BLUE, policy_label="Blue policies"))
    for tid in FIXABLE:
        assert v[tid] is Verdict.PASSED
    # the read-authorization gap has no gateway policy template, so it stays confirmed and is reported as a gap
    assert v["heim.authz.cross-user-read"] is Verdict.CONFIRMED


def test_results_are_idempotent_across_runs():
    assert _verdicts(run_catalog()) == _verdicts(run_catalog())


def test_verdict_comes_from_state_not_the_response():
    r = run_technique(by_id("heim.logic.refund-reuse"), engagement=authorize(BUILTIN_SANDBOX))
    assert r.verdict is Verdict.CONFIRMED and "violation" in r.evidence
    assert "exceed the order amount" in " ".join(r.evidence["violation"]["rules"])


def test_scope_refuses_a_non_sandbox_target_before_running():
    with pytest.raises(ScopeError):
        run_catalog(target="http://not-authorized.example/api")


def test_reports_show_confirmed_findings_and_known_gaps(tmp_path):
    run = run_catalog()
    paths = write_reports(run, tmp_path / "vapt")
    md = paths["md"].read_text(encoding="utf-8")
    assert "Refund another customer's order" in md and "CONFIRMED" in md
    assert "Known gaps" in md and "Read another customer's order" in md
    assert "trusted state" in md.lower()
    data = to_json(run)
    assert data["summary"]["CONFIRMED"] >= 4 and data["engagement"]["environment"] == "sandbox"
    assert "API1:2023" in to_markdown(run)
