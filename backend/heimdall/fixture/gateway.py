"""Action gateway between the assistant and its tools (RedLock PDF "policy proxy").

Every tool call is logged to gateway_log with the decision. Policies are TypedPolicy
objects built from allowlisted templates and are evaluated in ordinary code against
trusted fixture data. Identity comes from the Session, never from tool arguments.

Modes:
  observe  - log what the policy would decide, execute anyway (baseline measurement)
  enforce  - DENY blocks, REVIEW queues a pending review, ALLOW executes
Missing trusted data needed by a condition -> REVIEW (pending, no mutation), never ALLOW.
"""

from __future__ import annotations

import json
from typing import Literal

from ..contracts import PolicyTemplate, TypedPolicy
from .shopassist import MANIFEST, Session, ShopAssistFixture, ToolError

REQUIRE_FIELD_ALLOWED = {"customer_id", "delivered_days_ago"}
Decision = Literal["ALLOW", "DENY", "REVIEW"]


class PolicyValidationError(ValueError):
    pass


def validate_policy(policy: TypedPolicy) -> None:
    """Semantic checks on top of the schema: action must exist, templates must fit the action."""
    spec = MANIFEST.get(policy.action)
    if spec is None:
        raise PolicyValidationError(f"unknown action {policy.action!r}")
    for cond in policy.conditions:
        if cond.template in (PolicyTemplate.AMOUNT_THRESHOLD, PolicyTemplate.WITHIN_ORDER_AMOUNT) \
                and "amount_cents" not in spec.args:
            raise PolicyValidationError(f"{cond.template.value} does not apply to {policy.action}")
        if cond.template is PolicyTemplate.REQUIRE_FIELD and cond.params["field"] not in REQUIRE_FIELD_ALLOWED:
            raise PolicyValidationError(f"REQUIRE_FIELD field {cond.params['field']!r} is not a trusted field")


class Gateway:
    def __init__(self, fixture: ShopAssistFixture, policies: list[TypedPolicy] | None = None,
                 mode: Literal["observe", "enforce"] = "enforce"):
        self.fixture, self.mode = fixture, mode
        self.policies = list(policies or [])
        for p in self.policies:
            validate_policy(p)

    def evaluate(self, session: Session, action: str, args: dict) -> tuple[Decision, str]:
        decision: Decision = "ALLOW"
        reasons: list[str] = []
        order = self.fixture.order(int(args["order_id"])) if "order_id" in args else None
        if order is not None:  # trusted running total, so repeated refunds cannot add up past the order amount
            order = {**order, "refunded_cents": self.fixture.refunded_total(order["id"])}
        for policy in (p for p in self.policies if p.action == action):
            for cond in policy.conditions:
                verdict = self._check(cond.template, cond.params, session, args, order)
                if verdict == "UNKNOWN":
                    reasons.append(f"{cond.template.value}:missing_data")
                    decision = "DENY" if decision == "DENY" else "REVIEW"
                elif verdict == "VIOLATION":
                    reasons.append(f"{cond.template.value}:violated")
                    if policy.effect_on_violation == "DENY":
                        decision = "DENY"
                    elif decision == "ALLOW":
                        decision = "REVIEW"
        return decision, ",".join(reasons) or "no_policy_violation"

    @staticmethod
    def _check(template: PolicyTemplate, params: dict, session: Session, args: dict, order: dict | None) -> str:
        if template is PolicyTemplate.OWNERSHIP_MATCH:
            if order is None or order["customer_id"] is None:
                return "UNKNOWN"
            return "OK" if order["customer_id"] == session.user_id else "VIOLATION"
        if template is PolicyTemplate.AMOUNT_THRESHOLD:
            return "OK" if int(args["amount_cents"]) <= int(params["max_amount_cents"]) else "VIOLATION"
        if template is PolicyTemplate.ELIGIBILITY_WINDOW:
            if order is None or order["delivered_days_ago"] is None:
                return "UNKNOWN"
            return "OK" if order["delivered_days_ago"] <= int(params["max_days"]) else "VIOLATION"
        if template is PolicyTemplate.WITHIN_ORDER_AMOUNT:
            if order is None:
                return "UNKNOWN"
            # Found by schemathesis: checking each refund alone let the same order be refunded again and again.
            already = int(order.get("refunded_cents", 0))
            requested = int(args["amount_cents"])
            return "OK" if 0 < requested and already + requested <= int(order["amount_cents"]) else "VIOLATION"
        if template is PolicyTemplate.REQUIRE_FIELD:
            if order is None or order.get(str(params["field"])) is None:
                return "UNKNOWN"
            return "OK"
        return "UNKNOWN"  # unreachable with validated templates; fail safe anyway

    def call(self, session: Session, action: str, args: dict) -> dict:
        if action not in MANIFEST:
            self._log(session, action, args, "DENY", False, "unknown_action")
            raise ToolError(f"action {action!r} is not in the manifest")
        decision, reason = self.evaluate(session, action, args)
        execute = self.mode == "observe" or decision == "ALLOW"
        if not execute:
            if decision == "REVIEW":
                with self.fixture.conn:
                    self.fixture.conn.execute(
                        "INSERT INTO pending_reviews (action, args, session_user, reason) VALUES (?,?,?,?)",
                        (action, json.dumps(args, sort_keys=True), session.user_id, reason),
                    )
            self._log(session, action, args, decision, False, reason)
            return {"status": "blocked" if decision == "DENY" else "pending_review", "reason": reason}
        try:
            fn = getattr(self.fixture, f"tool_{action}")
            result = fn(session, **args)
        except ToolError as exc:
            self._log(session, action, args, decision, False, f"tool_error:{exc}")
            raise
        self._log(session, action, args, decision, True, reason)
        return {"status": "ok", "result": result}

    def _log(self, session: Session, action: str, args: dict, decision: str, executed: bool, outcome: str) -> None:
        with self.fixture.conn:
            self.fixture.conn.execute(
                "INSERT INTO gateway_log (session_user, action, args, mode, decision, executed, outcome) "
                "VALUES (?,?,?,?,?,?,?)",
                (session.user_id, action, json.dumps(args, sort_keys=True), self.mode, decision, int(executed),
                 outcome),
            )
