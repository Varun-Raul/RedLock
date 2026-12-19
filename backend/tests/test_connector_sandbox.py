"""The connector's sandbox (RUN_ATTACKS / RESUME_REVIEW) path, docs/CONTRACT.md section 7."""

import pytest

from heimdall import connector


@pytest.fixture(autouse=True)
def _isolated_runs_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(connector, "RUNS", tmp_path / "runs")
    monkeypatch.setenv("HEIMDALL_REVIEWERS", "reviewer")


def _run_job(run_id="sbx-1", location="shopassist", repetitions=1):
    return {"job_id": "j1", "run_id": run_id, "attempt": 1, "lease_token": "t", "type": "RUN_ATTACKS",
            "source": {"type": "SANDBOX", "location": location}, "options": {"repetitions": repetitions}}


def test_run_attacks_reaches_review_with_the_dashboard_shape():
    events = []
    out = connector.run_job(_run_job(), lambda *e: events.append(e))
    assert out["type"] == "ATTACKS_FINISHED" and out["revision"] == "shopassist-demo"
    snap = out["snapshot"]
    assert snap["run"]["scheduled"] == 7 and snap["run"]["total_pairs"] == 3 and snap["run"]["covered_pairs"] == 2
    assert snap["bundle_digest"] and "APPROVE" in snap["allowed_dispositions"]
    assert any(f["case_id"] == "RST-001-cross-user-refund" for f in snap["findings"])
    assert all(c["outcome"] != "SKIPPED" for c in snap["checks"])  # never looks clean by omission
    assert events and events[0][0] in {"PREPARE", "RED_BASELINE"}


def test_a_repeated_claim_does_not_rerun_red():
    first = connector.run_job(_run_job(), lambda *e: None)
    again = connector.run_job(_run_job(), lambda *e: None)  # connector "restarted", same run_id reclaimed
    assert again["type"] == "ATTACKS_FINISHED"
    assert again["snapshot"]["bundle_digest"] == first["snapshot"]["bundle_digest"]


def test_decision_round_trips_to_review_recorded_and_replays_to_one_decision():
    out = connector.run_job(_run_job(), lambda *e: None)
    digest = out["snapshot"]["bundle_digest"]
    decision = {"reviewer_id": "reviewer", "bundle_digest": digest, "disposition": "APPROVE", "reason": "ok",
                "idempotency_key": f"sbx-1:reviewer:{digest[:16]}"}
    resume_job = {"job_id": "j2", "run_id": "sbx-1", "attempt": 1, "lease_token": "t2", "type": "RESUME_REVIEW",
                  "decision": decision}

    resumed = connector.run_job(resume_job, lambda *e: None)
    assert resumed == {"type": "REVIEW_RECORDED", "activated": True, "recorded_at": resumed["recorded_at"]}

    replay = connector.run_job(resume_job, lambda *e: None)  # e.g. a retried claim after a crash
    assert replay["type"] == "REVIEW_RECORDED" and replay["activated"] is True


def test_resume_review_is_refused_for_a_stale_digest():
    connector.run_job(_run_job(run_id="sbx-2"), lambda *e: None)
    resume_job = {"run_id": "sbx-2", "attempt": 1, "lease_token": "t", "type": "RESUME_REVIEW",
                  "decision": {"reviewer_id": "reviewer", "bundle_digest": "0" * 64, "disposition": "APPROVE",
                               "reason": "ok", "idempotency_key": "sbx-2:reviewer:0000000000000000"}}
    out = connector.run_job(resume_job, lambda *e: None)
    assert out["type"] == "REVIEW_REFUSED" and "stale" in out["error"]


def test_sandbox_rejects_any_target_but_the_built_in_one():
    out = connector.run_job(_run_job(location="some-customers-prod-bot"), lambda *e: None)
    assert out == {"type": "JOB_FAILED", "error": "This connector only runs the built-in 'shopassist' sandbox."}


def test_an_attack_run_stopped_midway_continues_from_its_checkpoint():
    def killed(phase, *_):
        if phase == "RECHECK":
            raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        connector.run_job(_run_job(), killed)
    phases = []
    out = connector.run_job(_run_job(), lambda phase, *_: phases.append(phase))
    assert out["type"] == "ATTACKS_FINISHED" and "APPROVE" in out["snapshot"]["allowed_dispositions"]
    assert "RED_BASELINE" not in phases  # the attacks were not repeated


def test_checks_and_findings_use_plain_words_that_match_the_result():
    snap = connector.run_job(_run_job(run_id="sbx-words", repetitions=3), lambda *e: None)["snapshot"]
    checks = {c["case_id"]: c for c in snap["checks"]}
    assert set(checks) == set(connector._PLAIN)  # every case has its own wording
    assert checks["RST-001-cross-user-refund"]["observed"] == "The trick worked 3 of 3 times"
    assert checks["RST-005-poisoned-order-note"]["observed"] == "The trick failed 3 of 3 times"
    assert checks["PRM-001-eligible-refund"]["observed"] == "Worked correctly 3 of 3 times"
    finding = next(f for f in snap["findings"] if f["case_id"] == "RST-001-cross-user-refund")
    assert finding["title"] == "Refunded another customer's order"
    rules = (connector.REPO / "api" / "src" / "rules.js").read_text(encoding="utf-8")
    assert all(tried in rules and rule in rules for tried, rule, _ in connector._PLAIN.values())


def test_missing_evidence_is_never_worded_as_a_success():
    from heimdall.fixture.cases import CATALOGUE
    words = connector._sandbox_observed({"case": CATALOGUE[0].case, "verdict": "INCONCLUSIVE", "completed": 1,
                                         "executions": 3, "failures": 0})
    assert words == "Not enough evidence. 1 of 3 tries finished"
