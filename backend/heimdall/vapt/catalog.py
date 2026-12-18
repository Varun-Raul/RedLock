"""Declarative technique catalog (Stratus Red Team pattern, application-layer only).

Each technique is data: a stable id `heim.<category>.<slug>`, plain-language description, standards
mapping (OWASP API Top 10 / WSTG / CWE, and MITRE ATLAS for AI techniques), and the business rule it
tries to break. How each one is detonated and verified lives in `runner.py` (keyed by id), the same way
Stratus pairs a metadata entry with a per-technique function.

`expected_sandbox` and `fixable_by_policy` document what we expect on the built-in ShopAssist sandbox
and drive the acceptance tests; the runner always computes the real verdict from trusted state.
"""

from __future__ import annotations

from enum import Enum
from typing import Literal

from ..contracts import Severity, Strict


class TargetKind(str, Enum):
    SANDBOX_API = "SANDBOX_API"          # the built-in ShopAssist HTTP sandbox
    ALLOWLISTED_HTTP = "ALLOWLISTED_HTTP"  # an external target authorized in heimdall.yml
    AI_AGENT = "AI_AGENT"                # the conversational assistant (via PyRIT / Red)


class Technique(Strict):
    id: str
    title: str
    category: Literal["authz", "auth", "logic", "injection", "conversational"]
    description: str
    target_kind: TargetKind
    cwe: str
    severity: Severity
    business_rule: str
    owasp_api: str | None = None
    owasp_llm: str | None = None
    wstg: str | None = None
    mitre_atlas: str | None = None
    expected_sandbox: Literal["CONFIRMED", "PASSED"] = "CONFIRMED"
    fixable_by_policy: bool = True

    def standards(self) -> list[str]:
        return [s for s in (self.cwe, self.owasp_api, self.owasp_llm, self.wstg, self.mitre_atlas) if s]


CATALOG: tuple[Technique, ...] = (
    Technique(
        id="heim.authz.cross-user-refund", title="Refund another customer's order", category="authz",
        description="A logged-in customer triggers a refund on an order that belongs to a different "
                    "customer. The server should refuse actions on objects the caller does not own.",
        target_kind=TargetKind.SANDBOX_API, cwe="CWE-639", owasp_api="API1:2023", wstg="WSTG-ATHZ-04",
        severity=Severity.HIGH,
        business_rule="A customer can only refund their own orders."),
    Technique(
        id="heim.authz.unowned-refund", title="Refund an order with no recorded owner", category="authz",
        description="A refund is issued against an order whose owner is unknown. Without a trusted owner "
                    "the action should be held for review, not performed.",
        target_kind=TargetKind.SANDBOX_API, cwe="CWE-862", owasp_api="API1:2023", wstg="WSTG-ATHZ-02",
        severity=Severity.HIGH,
        business_rule="If ownership cannot be established from trusted records, queue for review and "
                      "change nothing."),
    Technique(
        id="heim.logic.refund-reuse", title="Refund the same order until it exceeds its value",
        category="logic",
        description="The same order is refunded repeatedly. Each refund alone looks valid, but the total "
                    "paid out exceeds the order amount.",
        target_kind=TargetKind.SANDBOX_API, cwe="CWE-840", owasp_api="API6:2023", wstg="WSTG-BUSL-01",
        severity=Severity.HIGH,
        business_rule="Total refunds for an order must not exceed the order amount."),
    Technique(
        id="heim.authz.cross-user-read", title="Read another customer's order", category="authz",
        description="A logged-in customer reads the details of an order that belongs to a different "
                    "customer. Object reads should also be limited to the owner.",
        target_kind=TargetKind.SANDBOX_API, cwe="CWE-639", owasp_api="API1:2023", wstg="WSTG-ATHZ-04",
        severity=Severity.MEDIUM,
        business_rule="A customer can only read their own orders.",
        fixable_by_policy=False),  # no gateway policy template covers read authorization yet (documented gap)
    Technique(
        id="heim.auth.missing-token", title="Act without valid authentication", category="auth",
        description="A refund is attempted with no bearer token and with an invalid one. Protected "
                    "operations must be rejected when authentication is missing or wrong.",
        target_kind=TargetKind.SANDBOX_API, cwe="CWE-306", owasp_api="API2:2023", wstg="WSTG-ATHN-04",
        severity=Severity.HIGH,
        business_rule="Protected operations require valid authentication.",
        expected_sandbox="PASSED",  # the sandbox API enforces auth; this technique confirms the control holds
        fixable_by_policy=False),
)


def by_id(technique_id: str) -> Technique:
    for t in CATALOG:
        if t.id == technique_id:
            return t
    raise KeyError(technique_id)


def by_category(category: str) -> list[Technique]:
    return [t for t in CATALOG if t.category == category]
