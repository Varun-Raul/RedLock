"""`python -m heimdall workflow ...`: start a run, inspect it, and resume it with a human decision.

  workflow start  [--thread ID] [--live --model NAME --reps N --variants N] [--blue stub|ollama|openai]
  workflow status --thread ID
  workflow review --thread ID --reviewer NAME --decision APPROVE|REJECT|REQUEST_EVIDENCE --reason TEXT --digest SHA

Checkpoints and evidence persist in runs/ (git-ignored), so a review can happen after a restart.
Authorized reviewers come from HEIMDALL_REVIEWERS (comma-separated; default: "reviewer").
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import tempfile
import uuid
from pathlib import Path

from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.types import Command

RUNS = Path(os.environ.get("HEIMDALL_RUNS", "../runs"))


def _deps(opts, out_dir: Path):
    from ..agents.blue import BlueAgent, BlueProposal
    from ..agents.red import RedAgent
    from ..demo import stub_blue
    from ..fixture.llm_assistant import make_assistant, make_chat_model
    from ..llm import GuardedLLM, LangChainModel, StubModel
    from ..privacy import AuditLog, PrivacyGate
    from .graph import WorkflowDeps
    from .store import EvidenceStore

    from ..privacy.local_llm import make_local_dlp

    audit = AuditLog()
    cloud_blue = getattr(opts, "blue", "stub") == "openai"
    # Anything bound for a cloud model is checked by the local DLP model first (fails closed).
    gate = PrivacyGate(tempfile.mkdtemp(prefix="heimdall-gate-"), second_opinion=make_local_dlp() if cloud_blue else None)
    assistant, attacker = None, None
    if getattr(opts, "live", False):
        assistant = make_assistant("ollama", opts.model, 0.7)
        if opts.variants:
            chat, name = make_chat_model("ollama", opts.model, temperature=1.0)
            attacker = GuardedLLM(LangChainModel(chat, name), gate, audit, run_id="workflow", max_calls=20)
    blue_kind = getattr(opts, "blue", "stub")
    if blue_kind == "stub":
        blue_model = StubModel({BlueProposal: stub_blue}, name="stub-blue")
    else:
        chat, name = make_chat_model(blue_kind, getattr(opts, "blue_model", None), temperature=0.0)
        blue_model = LangChainModel(chat, name)
    from ..config import load_engagement
    from ..engagement import BUILTIN_SANDBOX, authorize

    reviewers = frozenset(r.strip() for r in os.environ.get("HEIMDALL_REVIEWERS", "reviewer").split(",") if r.strip())
    engagement = authorize(BUILTIN_SANDBOX, load_engagement())
    print(f"  - engagement: {engagement.target} ({engagement.environment}), approved by {engagement.approved_by}")
    return WorkflowDeps(
        engagement=engagement,
        red=RedAgent(assistant=assistant, llm=attacker, timeout_s=120 if assistant else 5),
        blue=BlueAgent(GuardedLLM(blue_model, gate, audit, run_id="workflow")),
        store=EvidenceStore(RUNS / "evidence.sqlite"), reviewers=reviewers,
        repetitions=getattr(opts, "reps", 1), variants=getattr(opts, "variants", 0), out_dir=out_dir, audit=audit,
        on_progress=lambda m: print(f"  - {m}", flush=True))


def _graph(opts, thread: str):
    from .graph import build_graph

    RUNS.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(RUNS / "checkpoints.sqlite", check_same_thread=False)
    return build_graph(_deps(opts, RUNS / thread), SqliteSaver(conn)), {"configurable": {"thread_id": thread}}


def _show_pending(graph, cfg) -> None:
    state = graph.get_state(cfg)
    if not state.next:
        v = state.values
        d = v.get("decision")
        print(f"thread {cfg['configurable']['thread_id']}: finished"
              + (f" - {d['disposition']} by {d['reviewer_id']}" if d else " - no valid decision"))
        if v.get("report_paths"):
            print("report: " + ", ".join(v["report_paths"].values()))
        return
    payload = state.tasks[0].interrupts[0].value
    print(f"\nthread {cfg['configurable']['thread_id']} is waiting for a human decision")
    print(f"  bundle digest : {payload['bundle_digest']}")
    print(f"  eligible      : {payload['eligible']}   allowed: {', '.join(payload['allowed_dispositions'])}")
    print(f"  counts        : {json.dumps(payload['counts'])}")
    for c in payload["candidates"]:
        conds = ", ".join(x["template"] for x in c["policy"]["conditions"])
        print(f"  candidate     : {c['candidate_id']} {c['policy']['effect_on_violation']} {conds}")
    for e in payload["processing_errors"]:
        print(f"  ! failure     : {e}")
    if payload.get("last_error"):
        print(f"  ! last review refused: {payload['last_error']}")
    print(f"\nreview with: python -m heimdall workflow review --thread {cfg['configurable']['thread_id']} "
          f"--reviewer <name> --decision <{'|'.join(payload['allowed_dispositions'])}> --reason \"...\" "
          f"--digest {payload['bundle_digest']}")


def main(argv: list[str]) -> None:
    p = argparse.ArgumentParser(prog="python -m heimdall workflow")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("start")
    s.add_argument("--thread", default=None)
    s.add_argument("--live", action="store_true", help="test the local Ollama ShopAssist instead of the scripted one")
    s.add_argument("--model", default="hf.co/bartowski/Qwen2.5-7B-Instruct-GGUF:Q4_K_M")
    s.add_argument("--reps", type=int, default=1)
    s.add_argument("--variants", type=int, default=0)
    s.add_argument("--blue", default="stub", choices=["stub", "ollama", "openai"])
    s.add_argument("--blue-model", default=None)
    st = sub.add_parser("status")
    st.add_argument("--thread", required=True)
    r = sub.add_parser("review")
    r.add_argument("--thread", required=True)
    r.add_argument("--reviewer", required=True)
    r.add_argument("--decision", required=True, choices=["APPROVE", "REJECT", "REQUEST_EVIDENCE"])
    r.add_argument("--reason", required=True)
    r.add_argument("--digest", required=True, help="the bundle digest you reviewed (refused if stale)")
    opts = p.parse_args(argv)

    try:
        if opts.cmd == "start":
            thread = opts.thread or f"run-{uuid.uuid4().hex[:8]}"
            graph, cfg = _graph(opts, thread)
            print(f"starting {thread}")
            graph.invoke({}, cfg)
            _show_pending(graph, cfg)
        elif opts.cmd == "status":
            graph, cfg = _graph(opts, opts.thread)
            _show_pending(graph, cfg)
        else:
            graph, cfg = _graph(opts, opts.thread)
            if not graph.get_state(cfg).next:
                print("nothing pending: this thread already finished (decisions are recorded once)")
                _show_pending(graph, cfg)
                return
            graph.invoke(Command(resume={
                "reviewer_id": opts.reviewer, "bundle_digest": opts.digest, "disposition": opts.decision,
                "reason": opts.reason, "idempotency_key": f"{opts.thread}:{opts.reviewer}:{opts.digest[:16]}"}), cfg)
            _show_pending(graph, cfg)
    except (RuntimeError, PermissionError, ValueError) as exc:  # ScopeError is a PermissionError
        sys.exit(f"error: {exc}")
