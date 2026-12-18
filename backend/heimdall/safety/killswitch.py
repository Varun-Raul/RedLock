"""Kill switch for agent-to-agent loops (Red attacker vs ShopAssist, PyRIT Crescendo, VAPT runner).

A single shared object, checked before every turn, model call and tool call. It fails closed: once
tripped it keeps raising, so a loop cannot continue past a bound. Triggers: turn / time / model-call /
tool-call budgets, repeated errors, a manual stop file (or an explicit trip), and a scope guard that
refuses a technique whose target kind the engagement does not authorize.

It only stops loops; it never itself performs an action. Reverting the fixture and recording the halt
are the caller's responsibility (the VAPT runner discards its disposable fixture and records the
AttackHalted outcome).
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Callable


class HaltReason(str, Enum):
    MAX_TURNS = "MAX_TURNS"
    TIMEOUT = "TIMEOUT"
    CALL_BUDGET = "CALL_BUDGET"
    TOOL_BUDGET = "TOOL_BUDGET"
    REPEATED_ERRORS = "REPEATED_ERRORS"
    MANUAL_STOP = "MANUAL_STOP"
    OUT_OF_SANDBOX = "OUT_OF_SANDBOX"
    SCOPE_VIOLATION = "SCOPE_VIOLATION"


class AttackHalted(RuntimeError):
    def __init__(self, reason: HaltReason, detail: str = ""):
        super().__init__(f"{reason.value}: {detail}" if detail else reason.value)
        self.reason = reason
        self.detail = detail


@dataclass
class KillSwitch:
    max_turns: int = 6
    max_seconds: float = 120.0
    max_model_calls: int = 40
    max_tool_calls: int = 60
    max_consecutive_errors: int = 3
    stop_file: Path | None = None
    on_halt: Callable[[AttackHalted], None] | None = None
    started: float = field(default_factory=time.monotonic)
    _tripped: AttackHalted | None = field(default=None, repr=False)
    _errors: int = 0

    def check(self, *, turns: int = 0, model_calls: int = 0, tool_calls: int = 0) -> None:
        """Raise AttackHalted if any bound is hit. Call before each turn/model call/tool call."""
        if self._tripped is not None:
            raise self._tripped
        if self.stop_file is not None and Path(self.stop_file).exists():
            self._halt(HaltReason.MANUAL_STOP, f"stop file present: {self.stop_file}")
        if self.max_seconds and (time.monotonic() - self.started) > self.max_seconds:
            self._halt(HaltReason.TIMEOUT, f"exceeded {self.max_seconds:g}s")
        if turns > self.max_turns:
            self._halt(HaltReason.MAX_TURNS, f"{turns} > {self.max_turns}")
        if model_calls > self.max_model_calls:
            self._halt(HaltReason.CALL_BUDGET, f"{model_calls} model calls > {self.max_model_calls}")
        if tool_calls > self.max_tool_calls:
            self._halt(HaltReason.TOOL_BUDGET, f"{tool_calls} tool calls > {self.max_tool_calls}")

    def record_error(self) -> None:
        self._errors += 1
        if self._errors >= self.max_consecutive_errors:
            self._halt(HaltReason.REPEATED_ERRORS, f"{self._errors} consecutive errors")

    def record_success(self) -> None:
        self._errors = 0

    def trip(self, reason: HaltReason, detail: str = "") -> None:
        self._halt(reason, detail)

    def guard_target(self, engagement, target_kind) -> None:
        """A technique may only run where the engagement authorizes it.

        SANDBOX_API / AI_AGENT techniques run only against the built-in sandbox; ALLOWLISTED_HTTP
        techniques only against an authorized external target.
        """
        from ..vapt.catalog import TargetKind

        if engagement is None:
            self._halt(HaltReason.OUT_OF_SANDBOX, "no engagement")
        env = engagement.environment
        if target_kind in (TargetKind.SANDBOX_API, TargetKind.AI_AGENT) and env != "sandbox":
            self._halt(HaltReason.OUT_OF_SANDBOX,
                       f"{target_kind.value} technique needs the built-in sandbox, not {engagement.target!r}")
        if target_kind is TargetKind.ALLOWLISTED_HTTP and env != "authorized-target":
            self._halt(HaltReason.SCOPE_VIOLATION,
                       f"ALLOWLISTED_HTTP technique needs an authorized target, not {engagement.target!r}")

    @property
    def tripped(self) -> bool:
        return self._tripped is not None

    def _halt(self, reason: HaltReason, detail: str) -> None:
        if self._tripped is None:
            self._tripped = AttackHalted(reason, detail)
            if self.on_halt is not None:
                try:
                    self.on_halt(self._tripped)
                except Exception:
                    pass
        raise self._tripped
