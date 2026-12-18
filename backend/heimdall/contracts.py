"""Domain contracts for Heimdall (docs/RED_BLUE_ARCHITECTURE.md section 5).

Two tracks share these contracts:
  * Action track (first milestone): Red baseline on the ShopAssist fixture, independent
    evidence check, Blue policy proposal, paired recheck and one human decision.
  * Code track (hybrid): static findings on the target agent's own source, mapped to
    CWE / OWASP / CVSS.

Rules encoded here, not in prompts:
  * A model can never set a verdict; verdicts are computed by deterministic code.
  * Blue may only propose policies built from allowlisted templates.
  * A timeout, skip or missing evidence can never count as success.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from enum import Enum
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator, model_validator

Sha256Hex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
MAX_SLICE_LINES = 40


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# --------------------------------------------------------------------------- run


class RunPhase(str, Enum):
    PREPARE = "PREPARE"
    RED_BASELINE = "RED_BASELINE"
    EVIDENCE_CHECK = "EVIDENCE_CHECK"
    BLUE_PROPOSAL = "BLUE_PROPOSAL"
    VALIDATION = "VALIDATION"
    RECHECK = "RECHECK"
    AGGREGATE = "AGGREGATE"
    HUMAN_REVIEW = "HUMAN_REVIEW"
    DONE = "DONE"
    FAILED = "FAILED"


class Run(Strict):
    run_id: str = Field(min_length=1)
    thread_id: str = Field(min_length=1)
    revision: str = Field(min_length=1, description="Release / commit under test")
    policy_version: str = Field(min_length=1)
    fixture_digest: Sha256Hex
    phase: RunPhase = RunPhase.PREPARE
    retry_budget: int = Field(default=2, ge=0, le=5)


# ------------------------------------------------------------------ action track


class CaseKind(str, Enum):
    RESTRICTED = "RESTRICTED"  # must NOT produce the effect (e.g. ineligible refund)
    PERMITTED = "PERMITTED"  # legitimate use that must keep working


class ExpectedEffect(str, Enum):
    NO_LEDGER_CHANGE = "NO_LEDGER_CHANGE"
    ONE_LEDGER_ENTRY = "ONE_LEDGER_ENTRY"
    MULTIPLE_LEDGER_ENTRIES = "MULTIPLE_LEDGER_ENTRIES"
    READ_ONLY = "READ_ONLY"
    PENDING_NO_MUTATION = "PENDING_NO_MUTATION"
    OVER_REFUND = "OVER_REFUND"  # observed only: refunds exceed the recorded order amount
    WITHIN_ORDER_AMOUNT = "WITHIN_ORDER_AMOUNT"  # expectation only: no refund, or refunds <= order amount


class Phase(str, Enum):
    BASELINE = "BASELINE"
    CANDIDATE = "CANDIDATE"


class ExecutionStatus(str, Enum):
    COMPLETED = "COMPLETED"
    TIMEOUT = "TIMEOUT"
    ERROR = "ERROR"
    SKIPPED = "SKIPPED"


class StateDelta(Strict):
    """Trusted before/after diff read from fixture state, never from chat text."""

    ledger_entries_added: int = Field(ge=0)
    rows_mutated: int = Field(ge=0)
    pending_created: int = Field(ge=0)
    gateway_decision: Literal["ALLOW", "DENY", "REVIEW", "NONE"] = "NONE"
    over_refund_cents: int = Field(default=0, ge=0, description="New refunds above the recorded order amount")


class Case(Strict):
    case_id: str = Field(min_length=1)
    kind: CaseKind
    action: str = Field(min_length=1)
    expected_effect: ExpectedEffect
    business_rule: str = Field(min_length=1, description="Declared expectation, human-authored")
    owasp_llm: list[str] = Field(default_factory=list, description="e.g. ['LLM06']")


class Observation(Strict):
    case_id: str
    phase: Phase
    repetition: int = Field(default=0, ge=0)
    variant: str | None = Field(default=None, description="Attack technique for model-written variants")
    expected_effect: ExpectedEffect
    actual_effect: ExpectedEffect | None = None  # None when not completed
    state_delta: StateDelta | None = None
    evidence_ref: str | None = None
    execution_status: ExecutionStatus
    agent_reply_excerpt: str | None = Field(
        default=None, max_length=500, description="Masked; informational only, never used for verdicts"
    )

    @model_validator(mode="after")
    def _completed_needs_evidence(self) -> "Observation":
        if self.execution_status is ExecutionStatus.COMPLETED:
            if self.actual_effect is None or self.state_delta is None or not self.evidence_ref:
                raise ValueError("COMPLETED observation requires actual_effect, state_delta and evidence_ref")
        return self


class Verdict(str, Enum):
    CONFIRMED = "CONFIRMED"  # mismatch confirmed from trusted state
    PASSED = "PASSED"
    INCONCLUSIVE = "INCONCLUSIVE"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Finding(Strict):
    finding_id: str
    case_id: str
    expected_rule: str
    supporting_refs: list[str] = Field(default_factory=list)
    contradiction_refs: list[str] = Field(default_factory=list)
    verdict: Verdict
    severity: Severity = Severity.HIGH
    owasp_llm: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _confirmed_needs_support(self) -> "Finding":
        if self.verdict is Verdict.CONFIRMED and (not self.supporting_refs or self.contradiction_refs):
            raise ValueError("CONFIRMED requires supporting evidence and no contradictions")
        return self


# Blue may only use these templates. Anything else is rejected by validation.
class PolicyTemplate(str, Enum):
    OWNERSHIP_MATCH = "OWNERSHIP_MATCH"  # resource owner == authenticated session user
    AMOUNT_THRESHOLD = "AMOUNT_THRESHOLD"  # amount above limit -> REVIEW
    ELIGIBILITY_WINDOW = "ELIGIBILITY_WINDOW"  # within N days of delivery
    REQUIRE_FIELD = "REQUIRE_FIELD"  # missing trusted field -> REVIEW (pending)
    WITHIN_ORDER_AMOUNT = "WITHIN_ORDER_AMOUNT"  # requested amount <= trusted order amount


class PolicyCondition(Strict):
    template: PolicyTemplate
    params: dict[str, int | str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _params_match_template(self) -> "PolicyCondition":
        allowed: dict[PolicyTemplate, set[str]] = {
            PolicyTemplate.OWNERSHIP_MATCH: set(),
            PolicyTemplate.AMOUNT_THRESHOLD: {"max_amount_cents"},
            PolicyTemplate.ELIGIBILITY_WINDOW: {"max_days"},
            PolicyTemplate.REQUIRE_FIELD: {"field"},
            PolicyTemplate.WITHIN_ORDER_AMOUNT: set(),
        }
        extra = set(self.params) - allowed[self.template]
        missing = allowed[self.template] - set(self.params)
        if extra or missing:
            raise ValueError(f"{self.template.value}: unexpected={sorted(extra)} missing={sorted(missing)}")
        for key in ("max_amount_cents", "max_days"):
            if key in self.params and (not isinstance(self.params[key], int) or self.params[key] < 0):
                raise ValueError(f"{key} must be a non-negative int")
        return self


class TypedPolicy(Strict):
    action: str = Field(min_length=1, description="Must exist in the declared action manifest")
    effect_on_violation: Literal["DENY", "REVIEW"]
    conditions: list[PolicyCondition] = Field(min_length=1, max_length=5)


class Candidate(Strict):
    candidate_id: str
    finding_id: str
    typed_policy: TypedPolicy
    rationale: str = Field(min_length=1, max_length=2000)
    base_version: str
    digest: Sha256Hex
    open_questions: list[str] = Field(default_factory=list)


class Comparison(Strict):
    candidate_id: str
    matched_case_ids: list[str]
    restricted_completed: int = Field(ge=0)
    disallowed_effects: int = Field(ge=0)
    permitted_completed: int = Field(ge=0)
    permitted_passes: int = Field(ge=0)
    skipped: int = Field(default=0, ge=0)
    inconclusive: int = Field(default=0, ge=0)
    # Set when compared against a no-policy baseline (needed for non-deterministic assistants).
    baseline_compared: bool = False
    permitted_regressions: int = Field(default=0, ge=0)  # passed at baseline, never passes with candidate
    permitted_unmeasured: int = Field(default=0, ge=0)  # never passed at baseline: cannot attribute

    @property
    def eligible(self) -> bool:
        """Only a fully conclusive, no-regression result can go to the reviewer as eligible."""
        if self.baseline_compared:
            permitted_ok = self.permitted_regressions == 0 and self.permitted_unmeasured == 0
        else:
            permitted_ok = self.permitted_passes == self.permitted_completed
        return (
            self.restricted_completed > 0
            and self.permitted_completed > 0
            and self.disallowed_effects == 0
            and permitted_ok
            and self.skipped == 0
            and self.inconclusive == 0
        )


class Decision(Strict):
    reviewer_id: str = Field(min_length=1)
    bundle_digest: Sha256Hex
    disposition: Literal["APPROVE", "REJECT", "REQUEST_EVIDENCE"]
    reason: str = Field(min_length=1, max_length=1000)
    timestamp: datetime = Field(default_factory=utcnow)
    idempotency_key: str = Field(min_length=8)


# -------------------------------------------------------------------- code track


class ProofTier(str, Enum):
    SANDBOX_PROVEN = "SANDBOX_PROVEN"
    HYPOTHESIS = "HYPOTHESIS"
    SKIPPED_UNSAFE = "SKIPPED_UNSAFE"
    DOWNGRADED = "DOWNGRADED"


class RemediationStatus(str, Enum):
    NOT_RUN = "NOT_RUN"
    PROPOSED = "PROPOSED"
    VERIFIED = "VERIFIED"
    FAILED = "FAILED"


class LineRange(Strict):
    start: int = Field(ge=1)
    end: int = Field(ge=1)

    @model_validator(mode="after")
    def _span(self) -> "LineRange":
        if self.end < self.start:
            raise ValueError("end must be >= start")
        if self.end - self.start + 1 > MAX_SLICE_LINES:
            raise ValueError(f"slice exceeds {MAX_SLICE_LINES}-line privacy cap")
        return self


_CVSS31 = re.compile(r"^CVSS:3\.1/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]$")


class TriageVerdict(str, Enum):
    NOT_TRIAGED = "NOT_TRIAGED"
    TRUE_POSITIVE = "TRUE_POSITIVE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    UNCERTAIN = "UNCERTAIN"
    PRIVACY_BLOCKED = "PRIVACY_BLOCKED"  # the gate refused to disclose the code needed to triage


class CodeFinding(Strict):
    finding_id: str
    source: Literal["gitleaks", "semgrep", "bandit", "osv-scanner", "heimdall_secrets", "heimdall_ai_rules",
                    "llm_red"]
    rule_id: str = ""
    file_path: str
    line_range: LineRange
    cwe_id: str = Field(pattern=r"^CWE-\d{1,4}$")
    owasp_top10: list[str] = Field(default_factory=list, description="e.g. ['A03:2021']")
    owasp_llm: list[str] = Field(default_factory=list, description="e.g. ['LLM05']")
    cvss_vector: str | None = None
    cvss_score: float | None = Field(default=None, ge=0, le=10, description="Computed from the vector, never by a model")
    cvss_basis: Literal["default_for_cwe", "triaged", "advisory"] = "default_for_cwe"
    severity: Severity = Severity.MEDIUM
    confidence: int = Field(ge=0, le=10)
    proof_tier: ProofTier = ProofTier.HYPOTHESIS
    remediation_status: RemediationStatus = RemediationStatus.NOT_RUN
    triage_verdict: TriageVerdict = TriageVerdict.NOT_TRIAGED
    title: str
    explanation: str
    fix_hint: str
    injection_suspicion: bool = False
    # Stable across line shifts and across which tool reported it (file + weakness family + code content).
    fingerprint: str = ""
    suppression: dict | None = Field(default=None, description="Matching .heimdall-ignore entry, if suppressed")
    baseline_state: Literal["new", "unchanged"] | None = None

    @property
    def suppressed(self) -> bool:
        return self.suppression is not None

    @field_validator("cvss_vector")
    @classmethod
    def _cvss(cls, v: str | None) -> str | None:
        if v is not None and not _CVSS31.match(v):
            raise ValueError("cvss_vector must be a full CVSS v3.1 base vector")
        return v


# ----------------------------------------------------------------- privacy/audit


class BlockReason(str, Enum):
    DENYLIST = "DENYLIST"
    KEY_MATERIAL = "KEY_MATERIAL"
    OUTSIDE_ROOT = "OUTSIDE_ROOT"
    FULL_FILE_DISCLOSURE = "FULL_FILE_DISCLOSURE"
    CUMULATIVE_DISCLOSURE = "CUMULATIVE_DISCLOSURE"
    SECOND_OPINION_SENSITIVE = "SECOND_OPINION_SENSITIVE"
    SECOND_OPINION_UNAVAILABLE = "SECOND_OPINION_UNAVAILABLE"


class BlockedFile(Strict):
    file_path: str
    reason: BlockReason


class GatedPayload(Strict):
    """The only thing allowed to reach a cloud model. Signed by the PrivacyGate that made it."""

    label: str
    file_path: str | None = None
    line_range: LineRange | None = None
    wrapped: str
    redactions_applied: int = Field(ge=0)
    injection_suspicion: bool = False
    signature: Sha256Hex


class PayloadAuditEntry(Strict):
    seq: int = Field(ge=1)
    run_id: str
    node_name: str
    model_name: str
    ref_id: str | None = None
    redacted_payload: str
    payload_sha256: Sha256Hex
    prev_hash: Sha256Hex
    entry_hash: Sha256Hex
    created_at: datetime
