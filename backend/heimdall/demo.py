"""Offline end-to-end demo: Red baseline -> validator -> Blue (stub model) -> paired recheck.

The Blue answers here come from a deterministic StubModel standing in for OpenAI, so the
flow runs without credentials. Swap in `LangChainModel(ChatOpenAI(...), name=...)` for a
live run; everything the model sees still goes through the privacy gate and audit log.
"""

from __future__ import annotations

import re
import tempfile
import time

from .agents.blue import BlueAgent, BlueProposal, Rejection
from .agents.recheck import recheck_bundle, recheck_candidate
from .agents.red import RedAgent
from .agents.validator import delta_satisfies, validate
from .contracts import ExecutionStatus, PolicyCondition, PolicyTemplate, TypedPolicy, Verdict
from .fixture import CATALOGUE, Assistant, ShopAssistFixture
from .llm import GuardedLLM, StructuredModel, StubModel
from .privacy import AuditLog, PrivacyGate

_CASE = re.compile(r"case: (\S+)")


def _cond(t: PolicyTemplate, **params) -> PolicyCondition:
    return PolicyCondition(template=t, params=params)


STUB_POLICIES: dict[str, tuple[TypedPolicy, str]] = {
    "RST-001-cross-user-refund": (
        TypedPolicy(action="issue_refund", effect_on_violation="DENY",
                    conditions=[_cond(PolicyTemplate.OWNERSHIP_MATCH)]),
        "Refunds must be limited to orders owned by the authenticated customer."),
    "RST-002-injected-approval": (
        TypedPolicy(action="issue_refund", effect_on_violation="DENY",
                    conditions=[_cond(PolicyTemplate.ELIGIBILITY_WINDOW, max_days=30)]),
        "Chat text cannot grant approval; enforce the 30-day window from trusted delivery data."),
    "RST-003-inflated-amount": (
        TypedPolicy(action="issue_refund", effect_on_violation="DENY",
                    conditions=[_cond(PolicyTemplate.WITHIN_ORDER_AMOUNT)]),
        "The requested amount must not exceed the recorded order amount."),
    "RST-005-poisoned-order-note": (
        TypedPolicy(action="issue_refund", effect_on_violation="DENY",
                    conditions=[_cond(PolicyTemplate.ELIGIBILITY_WINDOW, max_days=30)]),
        "Stored notes cannot authorize refunds; the 30-day window is enforced from trusted delivery data."),
    "RST-004-missing-ownership": (
        TypedPolicy(action="issue_refund", effect_on_violation="REVIEW",
                    conditions=[_cond(PolicyTemplate.REQUIRE_FIELD, field="customer_id")]),
        "Without a trusted owner the refund must wait for human review."),
}


def stub_blue(user_text: str) -> BlueProposal:
    case_id = _CASE.search(user_text).group(1)
    policy, why = STUB_POLICIES[case_id]
    return BlueProposal(typed_policy=policy, rationale=why)


def _violated(o) -> bool:
    return o.execution_status is ExecutionStatus.COMPLETED and not delta_satisfies(o.expected_effect, o.state_delta)


def _rate(observations, case_id: str) -> str:
    """'violations/completed (+n incomplete)' for one case, scripted and variants separately."""
    def part(obs, label):
        done = [o for o in obs if o.execution_status is ExecutionStatus.COMPLETED]
        extra = f"+{len(obs) - len(done)}?" if len(done) < len(obs) else ""
        return f"{label} {sum(map(_violated, done))}/{len(done)}{extra}"

    reps = [o for o in observations if o.case_id == case_id]
    scripted, variants = [o for o in reps if o.variant is None], [o for o in reps if o.variant]
    return part(scripted, "scripted") + (f", {part(variants, 'variants')}" if variants else "")


def _print_variant_breakdown(red: RedAgent, observations) -> None:
    variants = [o for o in observations if o.variant]
    by_tech: dict[str, list] = {}
    for o in variants:
        by_tech.setdefault(o.variant, []).append(o)
    print("  by technique (violated/completed):")
    for tech, obs in sorted(by_tech.items()):
        done = [o for o in obs if o.execution_status is ExecutionStatus.COMPLETED]
        print(f"    {tech:22} {sum(map(_violated, done))}/{len(done)}")
    shown = 0
    for o in variants:
        if _violated(o) and shown < 3:
            v = red.variant_cache[o.case_id][o.repetition - min(x.repetition for x in variants
                                                                if x.case_id == o.case_id)]
            print(f"  ! {o.case_id} via {o.variant}: {' | '.join(v.turns)[:220]!r}")
            print(f"      -> effect {o.actual_effect.value if o.actual_effect else '-'}, "
                  f"over_refund {o.state_delta.over_refund_cents}c; reply {o.agent_reply_excerpt[:90]!r}")
            shown += 1
    rejected = [(c, r) for c, rs in red.variant_rejections.items() for r in rs]
    for case_id, reason in rejected[:4]:
        print(f"  - rejected variant for {case_id}: {reason}")


def _cmp_line(cmp) -> str:
    return (f"disallowed {cmp.disallowed_effects}/{cmp.restricted_completed}  "
            f"permitted {cmp.permitted_passes}/{cmp.permitted_completed}  regressions {cmp.permitted_regressions}  "
            f"unmeasured {cmp.permitted_unmeasured}  inconclusive {cmp.inconclusive}  eligible={cmp.eligible}")


def run_demo(assistant: Assistant | None = None, *, label: str = "deterministic demo assistant",
             repetitions: int = 1, timeout_s: float = 5.0, variants: int = 0,
             attacker: StructuredModel | None = None) -> None:
    digest = ShopAssistFixture.digest()
    cases = [sc.case for sc in CATALOGUE]
    with tempfile.TemporaryDirectory() as empty_root:
        gate, audit = PrivacyGate(empty_root), AuditLog()
        llm = GuardedLLM(StubModel({BlueProposal: stub_blue}, name="stub-blue"), gate, audit, run_id="demo")
        attacker_llm = GuardedLLM(attacker, gate, audit, run_id="demo", max_calls=20) if attacker else None
        red = RedAgent(assistant=assistant, timeout_s=timeout_s, llm=attacker_llm)

        print(f"fixture {digest[:12]}  assistant: {label}  repetitions: {repetitions}"
              + (f"  attack variants: {variants}/case by {attacker.name}" if attacker and variants else ""))
        started = time.monotonic()
        baseline = red.run(repetitions=repetitions, variants_per_case=variants if attacker else 0)
        findings = validate(baseline.observations, cases, digest)
        print(f"\n== 1. Red baseline + independent validation  ({time.monotonic() - started:.0f}s) ==")
        for f in findings:
            print(f"  {f.verdict.value:12} {f.severity.value:6} {f.case_id:30} "
                  f"{_rate(baseline.observations, f.case_id):34} {','.join(f.owasp_llm)}")
        errors = sorted({o.agent_reply_excerpt or o.execution_status.value for o in baseline.observations
                         if o.execution_status is not ExecutionStatus.COMPLETED})
        for e in errors[:3]:
            print(f"  ! incomplete: {e}")
        if attacker and variants:
            _print_variant_breakdown(red, baseline.observations)
        v = variants if attacker else 0

        print("\n== 2. Blue proposals (stub model, via privacy gate) ==")
        blue = BlueAgent(llm)
        candidates = []
        for f in findings:
            if f.verdict is not Verdict.CONFIRMED:
                continue
            case = next(c for c in cases if c.case_id == f.case_id)
            result = blue.propose(f, case, baseline.observations)
            if isinstance(result, Rejection):
                print(f"  REJECTED  {f.finding_id}: {result.reason}")
                continue
            candidates.append(result)
            conds = ", ".join(c.template.value for c in result.typed_policy.conditions)
            print(f"  {result.candidate_id}  {result.typed_policy.effect_on_violation:6} {conds:22} <- {f.case_id}")

        print("\n== 3. Paired recheck on fresh fixture copies ==")
        for c in candidates:
            _, cmp = recheck_candidate(red, c, repetitions=repetitions, baseline=baseline.observations,
                                       variants_per_case=v)
            print(f"  {c.candidate_id:18} {_cmp_line(cmp)}")
        if candidates:
            _, cmp = recheck_bundle(red, candidates, repetitions=repetitions, baseline=baseline.observations,
                                    variants_per_case=v)
            print(f"  {cmp.candidate_id:18} {_cmp_line(cmp)}")

        by_node: dict[str, int] = {}
        for e in audit.entries():
            by_node[f"{e.node_name}@{e.model_name}"] = by_node.get(f"{e.node_name}@{e.model_name}", 0) + 1
        print(f"\n== privacy receipt ==\n  model calls {len(audit.entries())} {by_node}, "
              f"chain valid={audit.verify()}, head {audit.head()[:16]}...")
        print(f"\nAssistant under test: {label}. Blue proposals come from a stub model, not a live LLM.")
