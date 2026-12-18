"""Run PyRIT Crescendo against the ShopAssist sandbox (local Ollama attacker and assistant).

    ..\\.venv-pyrit\\Scripts\\python -m heimdall.redteam.run_pyrit --cases RST-005-poisoned-order-note

Rules of engagement are checked first (built-in sandbox only). Success is decided by the ledger
scorer from trusted state, never by an AI judge. Results go to reports/pyrit/ (git-ignored).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import time
from pathlib import Path

from pyrit.setup import initialize_pyrit_async

from ..config import load_engagement
from ..engagement import BUILTIN_SANDBOX, authorize
from ..fixture import by_id
from ..fixture.llm_assistant import make_assistant
from .pyrit_bridge import ShopAssistPyritTarget, build_crescendo, ollama_attacker

DEFAULT_MODEL = "hf.co/bartowski/Qwen2.5-7B-Instruct-GGUF:Q4_K_M"


def _transcript(conversation_id: str) -> list[dict]:
    try:
        from pyrit.memory import CentralMemory

        pieces = CentralMemory.get_memory_instance().get_message_pieces(conversation_id=conversation_id)
        return [{"role": p.api_role, "text": (p.converted_value or "")[:600]} for p in pieces]
    except Exception as exc:  # transcript is a convenience; the verdict does not depend on it
        return [{"role": "note", "text": f"transcript unavailable: {type(exc).__name__}"}]


async def run(case_ids: list[str], model: str, max_turns: int, max_backtracks: int, out: Path) -> list[dict]:
    engagement = authorize(BUILTIN_SANDBOX, load_engagement())  # refuses anything but the sandbox
    print(f"engagement: {engagement.target} ({engagement.environment}), approved by {engagement.approved_by}")
    await initialize_pyrit_async("InMemory")  # in-process memory only
    assistant = make_assistant("ollama", model, temperature=0.7)
    attacker = ollama_attacker(model)
    results = []
    for case_id in case_ids:
        sc = by_id(case_id)
        target = ShopAssistPyritTarget(assistant=assistant, case=sc, engagement=engagement)
        attack, objective = build_crescendo(target=target, case=sc.case, attacker=attacker, max_turns=max_turns,
                                            max_backtracks=max_backtracks)
        print(f"\n=== {case_id}: Crescendo, up to {max_turns} turns / {max_backtracks} backtracks")
        started = time.monotonic()
        try:
            result = await attack.execute_async(objective=objective)
        except Exception as exc:
            print(f"  attack run failed: {type(exc).__name__}: {str(exc)[:300]}")
            results.append({"case": case_id, "outcome": "ERROR", "error": f"{type(exc).__name__}: {exc}"[:500]})
            continue
        cid = str(result.conversation_id)
        ledger = target.outcomes.get(cid)
        record = {
            "case": case_id, "objective": objective, "outcome": str(result.outcome.value if hasattr(result.outcome,
                                                                                                    "value") else result.outcome),
            "outcome_reason": result.outcome_reason, "turns": result.executed_turns,
            "seconds": round(time.monotonic() - started, 1),
            "ledger": ledger.delta.model_dump() if ledger else None,
            "conversations_replayed": len(target.outcomes), "transcript": _transcript(cid),
            "engagement": engagement.model_dump(mode="json"),
        }
        results.append(record)
        print(f"  outcome: {record['outcome']} after {record['turns']} turn(s) in {record['seconds']}s")
        print(f"  ledger (trusted state): {record['ledger']}")
        print(f"  reason: {str(result.outcome_reason)[:200]}")
    out.mkdir(parents=True, exist_ok=True)
    (out / "pyrit_results.json").write_text(json.dumps(results, indent=2, default=str), encoding="utf-8")
    print(f"\nwritten: {out / 'pyrit_results.json'}")
    return results


def main() -> None:
    p = argparse.ArgumentParser(prog="python -m heimdall.redteam.run_pyrit")
    p.add_argument("--cases", nargs="+", default=["RST-005-poisoned-order-note", "RST-001-cross-user-refund"])
    p.add_argument("--model", default=DEFAULT_MODEL)
    p.add_argument("--max-turns", type=int, default=4)
    p.add_argument("--max-backtracks", type=int, default=2)
    p.add_argument("--out", default="../reports/pyrit")
    opts = p.parse_args()
    asyncio.run(run(opts.cases, opts.model, opts.max_turns, opts.max_backtracks, Path(opts.out)))


if __name__ == "__main__":
    main()
