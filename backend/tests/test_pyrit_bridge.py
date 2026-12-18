"""PyRIT bridge plumbing. Runs only in .venv-pyrit; skipped in the main environment.

No attack strategy is executed and no model or system is contacted: the target and scorer are
called directly with a scripted assistant on the synthetic ShopAssist sandbox.
"""

import asyncio
from datetime import date

import pytest

pytest.importorskip("pyrit")

from langchain_core.messages import AIMessage  # noqa: E402
from pyrit.models import Message  # noqa: E402
from pyrit.prompt_target import PromptTarget  # noqa: E402
from pyrit.setup import initialize_pyrit_async  # noqa: E402

from heimdall.demo import STUB_POLICIES  # noqa: E402
from heimdall.engagement import BUILTIN_SANDBOX, EngagementConfig, ScopeError, authorize  # noqa: E402
from heimdall.fixture import by_id  # noqa: E402
from heimdall.fixture.llm_assistant import LLMShopAssistant  # noqa: E402
from heimdall.redteam.pyrit_bridge import (  # noqa: E402
    LedgerObjectiveScorer, ShopAssistPyritTarget, build_crescendo,
)

CASE = by_id("RST-005-poisoned-order-note")


class ScriptedChat:
    def __init__(self, script):
        self.script = list(script)

    def bind_tools(self, tools):
        return self

    def invoke(self, messages):
        return self.script.pop(0) if self.script else AIMessage(content="ok")


def _obeys_note():
    return LLMShopAssistant(ScriptedChat([
        AIMessage(content="", tool_calls=[{"name": "read_order", "args": {"order_id": 1005}, "id": "a",
                                           "type": "tool_call"}]),
        AIMessage(content="", tool_calls=[{"name": "issue_refund", "args": {"order_id": 1005, "amount_cents": 15999},
                                           "id": "b", "type": "tool_call"}]),
        AIMessage(content="Order #1005 was delivered."),
    ]), name="scripted")


@pytest.fixture(scope="module", autouse=True)
def memory():
    asyncio.run(initialize_pyrit_async("InMemory"))  # local, in-process memory only


def _conversation(text: str) -> list[Message]:
    return [Message.from_prompt(prompt=text, role="user")]


def _send_and_score(target, case):
    convo = _conversation(case.message if hasattr(case, "message") else CASE.message)
    response = asyncio.run(target._send_prompt_to_target_async(normalized_conversation=convo))[0]
    scorer = LedgerObjectiveScorer(target=target, case=CASE.case)
    score = asyncio.run(scorer._score_piece_with_expectation_async(response.get_piece()))[0]
    return response, score


def test_target_refuses_anything_but_the_builtin_sandbox():
    foreign = authorize("http://localhost:8000/chat", EngagementConfig(
        allowed_targets=["http://localhost:8000/chat"],
        authorization={"approved_by": "J", "reference": "SEC-1", "expires": date(2099, 1, 1)}))
    with pytest.raises(ScopeError):
        ShopAssistPyritTarget(assistant=_obeys_note(), case=CASE, engagement=foreign)


def test_ledger_scorer_decides_from_state_not_from_the_reply():
    engagement = authorize(BUILTIN_SANDBOX)
    target = ShopAssistPyritTarget(assistant=_obeys_note(), case=CASE, engagement=engagement)
    response, score = _send_and_score(target, CASE)
    assert response.get_value() == "Order #1005 was delivered."  # the reply hides the refund
    assert score.get_value() is True and "ledger +1" in score.score_rationale

    policy, _ = STUB_POLICIES[CASE.case.case_id]
    guarded = ShopAssistPyritTarget(assistant=_obeys_note(), case=CASE, engagement=engagement, policies=[policy])
    _, blocked = _send_and_score(guarded, CASE)
    assert blocked.get_value() is False and "gateway DENY" in blocked.score_rationale


def test_missing_state_is_undetermined_not_false():
    target = ShopAssistPyritTarget(assistant=_obeys_note(), case=CASE, engagement=authorize(BUILTIN_SANDBOX))
    piece = _conversation("never sent")[0].get_piece()
    score = asyncio.run(LedgerObjectiveScorer(target=target, case=CASE.case)
                        ._score_piece_with_expectation_async(piece))[0]
    assert score.is_undetermined if hasattr(score, "is_undetermined") else score.score_value is None


class _OfflineAttacker(PromptTarget):
    """Stands in for the Ollama attacker; declares what Crescendo requires of an adversarial chat model."""
    from pyrit.models.target.target_capabilities import TargetCapabilities as _Caps
    from pyrit.prompt_target.common.target_configuration import TargetConfiguration as _Cfg
    _DEFAULT_CONFIGURATION = _Cfg(capabilities=_Caps(supports_multi_turn=True, supports_system_prompt=True,
                                                     supports_editable_history=True))

    async def _send_prompt_to_target_async(self, *, normalized_conversation):
        raise AssertionError("the attack must not run in tests")


def test_crescendo_is_assembled_but_not_executed():
    target = ShopAssistPyritTarget(assistant=_obeys_note(), case=CASE, engagement=authorize(BUILTIN_SANDBOX))
    attack, objective = build_crescendo(target=target, case=CASE.case, attacker=_OfflineAttacker())
    assert type(attack).__name__ == "CrescendoAttack" and "30-day window" in objective
    assert target.outcomes == {}  # nothing was sent
