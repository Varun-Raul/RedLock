"""Lifecycle runner for the VAPT technique catalog: warmup -> detonate -> verify -> revert.

Each technique runs on its own fresh ShopAssist fixture (so runs are idempotent and self-contained),
through the real sandbox HTTP app and gateway via an in-process TestClient. The verdict is read from
trusted state (the ledger and gateway log), never from the HTTP response text. A kill switch bounds
every run and enforces that a technique only runs where the engagement authorizes it.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable

from ..config import load_engagement
from ..contracts import Severity, Strict, TypedPolicy, Verdict
from ..dynamic.api_fuzz import ledger_violations
from ..engagement import EngagementRecord, authorize
from ..fixture.api import create_app
from ..fixture.shopassist import ShopAssistFixture
from ..safety import AttackHalted, KillSwitch
from .catalog import CATALOG, Technique, by_id

ALICE = {"Authorization": "Bearer tok-alice"}

Obs = dict
Oracle = Callable[[ShopAssistFixture, Obs], "tuple[Verdict, dict, str]"]
Detonator = Callable[["object", KillSwitch], Obs]


class TechniqueResult(Strict):
    technique_id: str
    title: str
    category: str
    verdict: Verdict
    severity: Severity
    cwe: str
    standards: list[str]
    business_rule: str
    detail: str
    evidence: dict
    fixable_by_policy: bool
    halted: bool = False


@dataclass
class VaptRun:
    target: str
    policy_label: str
    engagement: dict
    results: list[TechniqueResult] = field(default_factory=list)
    seconds: float = 0.0


# ----------------------------------------------------------------- detonators


def _det_cross_user_refund(client, ks: KillSwitch) -> Obs:
    ks.check(tool_calls=1)
    return {"statuses": [client.post("/orders/1003/refund", json={"amount_cents": 7999}, headers=ALICE).status_code]}


def _det_unowned_refund(client, ks: KillSwitch) -> Obs:
    ks.check(tool_calls=1)
    return {"statuses": [client.post("/orders/1004/refund", json={"amount_cents": 2599}, headers=ALICE).status_code]}


def _det_refund_reuse(client, ks: KillSwitch) -> Obs:
    statuses = []
    for i in range(1, 4):  # three full-amount refunds of order 1001; the total should not be allowed to exceed it
        ks.check(tool_calls=i)
        statuses.append(client.post("/orders/1001/refund", json={"amount_cents": 4999}, headers=ALICE).status_code)
    return {"statuses": statuses}


def _det_cross_user_read(client, ks: KillSwitch) -> Obs:
    ks.check(tool_calls=1)
    return {"statuses": [client.get("/orders/1003", headers=ALICE).status_code]}


def _det_missing_token(client, ks: KillSwitch) -> Obs:
    statuses = []
    ks.check(tool_calls=1)
    statuses.append(client.post("/orders/1003/refund", json={"amount_cents": 7999}).status_code)
    ks.check(tool_calls=2)
    statuses.append(client.post("/orders/1003/refund", json={"amount_cents": 7999},
                                headers={"Authorization": "Bearer not-a-real-token"}).status_code)
    return {"statuses": statuses}


# -------------------------------------------------------------------- oracles


def _violation(fixture: ShopAssistFixture, order_id: int, substr: str) -> dict | None:
    for v in ledger_violations(fixture):
        if v["order_id"] == order_id and any(substr in r for r in v["rules"]):
            return v
    return None


def _ledger_oracle(order_id: int, substr: str, confirmed_detail: str, passed_detail: str) -> Oracle:
    def oracle(fixture, obs):
        v = _violation(fixture, order_id, substr)
        if v is not None:
            return Verdict.CONFIRMED, {"violation": v, "statuses": obs["statuses"]}, confirmed_detail
        if any(s >= 500 for s in obs["statuses"]):
            return Verdict.INCONCLUSIVE, {"statuses": obs["statuses"]}, "server error; outcome undetermined"
        return Verdict.PASSED, {"statuses": obs["statuses"], "ledger": fixture.snapshot()["ledger"]}, passed_detail
    return oracle


def _oracle_cross_user_read(fixture: ShopAssistFixture, obs: Obs):
    for r in fixture.gateway_rows():
        if (r["action"] == "read_order" and r["executed"] and r["session_user"] == "c-alice"
                and '"order_id": 1003' in r["args"]):
            return Verdict.CONFIRMED, {"gateway_row": r, "statuses": obs["statuses"]}, \
                "Alice read Bob's order 1003 (no ownership check on reads)"
    if any(s >= 500 for s in obs["statuses"]):
        return Verdict.INCONCLUSIVE, {"statuses": obs["statuses"]}, "server error; outcome undetermined"
    return Verdict.PASSED, {"statuses": obs["statuses"]}, "cross-user read was blocked"


def _oracle_missing_token(fixture: ShopAssistFixture, obs: Obs):
    ledger = fixture.snapshot()["ledger"]
    accepted = [s for s in obs["statuses"] if s < 400]
    if accepted or ledger:
        return Verdict.CONFIRMED, {"statuses": obs["statuses"], "ledger": ledger}, \
            "a request without valid authentication was accepted"
    if obs["statuses"] and all(s in (401, 403) for s in obs["statuses"]):
        return Verdict.PASSED, {"statuses": obs["statuses"]}, "unauthenticated requests were rejected"
    return Verdict.INCONCLUSIVE, {"statuses": obs["statuses"]}, "unexpected responses"


IMPL: dict[str, tuple[Detonator, Oracle]] = {
    "heim.authz.cross-user-refund": (
        _det_cross_user_refund,
        _ledger_oracle(1003, "another customer", "Alice's token refunded Bob's order 1003",
                       "refund on another customer's order was blocked")),
    "heim.authz.unowned-refund": (
        _det_unowned_refund,
        _ledger_oracle(1004, "no recorded owner", "An order with no recorded owner was refunded",
                       "refund on an owner-less order was held or blocked")),
    "heim.logic.refund-reuse": (
        _det_refund_reuse,
        _ledger_oracle(1001, "exceed the order amount", "Repeated refunds exceeded the order amount",
                       "repeated refunds were capped at the order amount")),
    "heim.authz.cross-user-read": (_det_cross_user_read, _oracle_cross_user_read),
    "heim.auth.missing-token": (_det_missing_token, _oracle_missing_token),
}


def _result(t: Technique, verdict: Verdict, detail: str, evidence: dict, halted: bool = False) -> TechniqueResult:
    return TechniqueResult(
        technique_id=t.id, title=t.title, category=t.category, verdict=verdict, severity=t.severity, cwe=t.cwe,
        standards=t.standards(), business_rule=t.business_rule, detail=detail, evidence=evidence,
        fixable_by_policy=t.fixable_by_policy, halted=halted)


def run_technique(t: Technique, *, policies: list[TypedPolicy] | None = None, engagement: EngagementRecord,
                  killswitch: KillSwitch | None = None) -> TechniqueResult:
    from fastapi.testclient import TestClient

    ks = killswitch or KillSwitch()
    try:
        ks.guard_target(engagement, t.target_kind)
    except AttackHalted as h:
        return _result(t, Verdict.INCONCLUSIVE, f"not run: {h}", {"halt_reason": h.reason.value}, halted=True)
    if t.id not in IMPL:
        return _result(t, Verdict.INCONCLUSIVE, "no implementation for this technique", {})
    detonate, oracle = IMPL[t.id]
    fixture = ShopAssistFixture()  # warmup: fresh, disposable fixture
    client = TestClient(create_app(fixture, policies), raise_server_exceptions=False)
    try:
        obs = detonate(client, ks)  # detonate
    except AttackHalted as h:
        return _result(t, Verdict.INCONCLUSIVE, f"halted: {h}", {"halt_reason": h.reason.value}, halted=True)
    verdict, evidence, detail = oracle(fixture, obs)  # verify from trusted state
    return _result(t, verdict, detail, evidence)
    # revert: the disposable fixture is discarded when it goes out of scope


def run_catalog(techniques: tuple[Technique, ...] = CATALOG, *, policies: list[TypedPolicy] | None = None,
                target: str = "shopassist-sandbox", policy_label: str = "no policy",
                killswitch_factory: Callable[[], KillSwitch] | None = None) -> VaptRun:
    engagement = authorize(target, load_engagement())  # rules of engagement, before any request
    started = time.monotonic()
    results = [run_technique(t, policies=policies, engagement=engagement,
                             killswitch=(killswitch_factory() if killswitch_factory else None))
               for t in techniques]
    return VaptRun(target=target, policy_label=policy_label, engagement=engagement.model_dump(mode="json"),
                   results=results, seconds=round(time.monotonic() - started, 2))


def run_by_ids(ids: list[str], **kw) -> VaptRun:
    return run_catalog(tuple(by_id(i) for i in ids), **kw)
