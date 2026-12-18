import time
from datetime import date

import pytest

from heimdall.engagement import BUILTIN_SANDBOX, EngagementConfig, authorize
from heimdall.safety import AttackHalted, HaltReason, KillSwitch
from heimdall.vapt.catalog import TargetKind


def test_turn_budget_trips_and_stays_tripped():
    ks = KillSwitch(max_turns=3)
    ks.check(turns=3)  # at the bound is still allowed
    with pytest.raises(AttackHalted) as e:
        ks.check(turns=4)
    assert e.value.reason is HaltReason.MAX_TURNS
    with pytest.raises(AttackHalted):  # fail-closed: once tripped, every later check raises
        ks.check(turns=0)


def test_timeout_trips():
    ks = KillSwitch(max_seconds=0.001)
    time.sleep(0.01)
    with pytest.raises(AttackHalted) as e:
        ks.check()
    assert e.value.reason is HaltReason.TIMEOUT


def test_model_and_tool_call_budgets():
    with pytest.raises(AttackHalted) as e:
        KillSwitch(max_model_calls=2).check(model_calls=3)
    assert e.value.reason is HaltReason.CALL_BUDGET
    with pytest.raises(AttackHalted) as e:
        KillSwitch(max_tool_calls=1).check(tool_calls=2)
    assert e.value.reason is HaltReason.TOOL_BUDGET


def test_repeated_errors_trip():
    ks = KillSwitch(max_consecutive_errors=2)
    ks.record_error()
    ks.record_success()  # a success resets the streak
    ks.record_error()
    with pytest.raises(AttackHalted) as e:
        ks.record_error()
    assert e.value.reason is HaltReason.REPEATED_ERRORS


def test_manual_stop_file(tmp_path):
    stop = tmp_path / "STOP"
    ks = KillSwitch(stop_file=stop)
    ks.check()  # not present yet
    stop.write_text("stop")
    with pytest.raises(AttackHalted) as e:
        ks.check()
    assert e.value.reason is HaltReason.MANUAL_STOP


def test_on_halt_fires_once():
    seen = []
    ks = KillSwitch(on_halt=lambda h: seen.append(h.reason))
    with pytest.raises(AttackHalted):
        ks.trip(HaltReason.MANUAL_STOP, "operator")
    with pytest.raises(AttackHalted):
        ks.check()
    assert seen == [HaltReason.MANUAL_STOP]


def test_guard_target_enforces_scope():
    sandbox = authorize(BUILTIN_SANDBOX)
    KillSwitch().guard_target(sandbox, TargetKind.SANDBOX_API)  # allowed
    with pytest.raises(AttackHalted) as e:
        KillSwitch().guard_target(sandbox, TargetKind.ALLOWLISTED_HTTP)
    assert e.value.reason is HaltReason.SCOPE_VIOLATION
    external = authorize("http://localhost:8000/chat", EngagementConfig(
        allowed_targets=["http://localhost:8000/chat"],
        authorization={"approved_by": "J", "reference": "R", "expires": date(2099, 1, 1)}))
    with pytest.raises(AttackHalted) as e:
        KillSwitch().guard_target(external, TargetKind.SANDBOX_API)
    assert e.value.reason is HaltReason.OUT_OF_SANDBOX


def test_runner_halt_reverts_and_is_inconclusive():
    from heimdall.vapt import by_id, run_technique

    ks = KillSwitch(max_tool_calls=0)  # trips before the first request is sent
    r = run_technique(by_id("heim.authz.cross-user-refund"), engagement=authorize(BUILTIN_SANDBOX), killswitch=ks)
    assert r.halted and r.verdict.value == "INCONCLUSIVE" and r.evidence.get("halt_reason") == "TOOL_BUDGET"
