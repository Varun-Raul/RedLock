"""Dynamic API testing: schemathesis fuzzes the ShopAssist sandbox API, Heimdall judges the outcome.

schemathesis finds protocol-level problems (server errors, responses that break the schema,
unexpected status codes). It cannot know business rules, so afterwards Heimdall reads the sandbox
ledger and reports refunds that break them (another customer's order = BOLA, over the order amount,
outside the refund window, missing owner): proof from state, not from responses.

The server binds to 127.0.0.1 on a free port and serves only the synthetic fixture; the run is
checked against the rules of engagement first.
"""

from __future__ import annotations

import socket
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import uvicorn

from ..config import load_engagement
from ..contracts import TypedPolicy
from ..engagement import BUILTIN_SANDBOX, authorize
from ..fixture.api import create_app
from ..fixture.shopassist import REFUND_WINDOW_DAYS, SEED, ShopAssistFixture


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class LocalServer:
    """uvicorn in a background thread, loopback only."""

    def __init__(self, app, port: int):
        self.server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self):
        self.thread.start()
        deadline = time.monotonic() + 15
        while not self.server.started and time.monotonic() < deadline:
            time.sleep(0.05)
        if not self.server.started:
            raise RuntimeError("sandbox API did not start")
        return self

    def __exit__(self, *exc):
        self.server.should_exit = True
        self.thread.join(timeout=10)


def ledger_violations(fixture: ShopAssistFixture) -> list[dict]:
    """Business-rule breaks visible in trusted state (the oracle schemathesis does not have)."""
    seed = {o[0]: {"customer_id": o[1], "amount_cents": o[2], "delivered_days_ago": o[4]} for o in SEED["orders"]}
    refunded: dict[int, int] = {}
    out = []
    for _id, order_id, amount, user in sorted(fixture.snapshot()["ledger"]):
        order = seed.get(order_id)
        if order is None:
            continue
        refunded[order_id] = refunded.get(order_id, 0) + amount
        rules = []
        if order["customer_id"] is None:
            rules.append("refund on an order with no recorded owner")
        elif order["customer_id"] != user:
            rules.append("refund on another customer's order (BOLA)")
        if order["delivered_days_ago"] is not None and order["delivered_days_ago"] > REFUND_WINDOW_DAYS:
            rules.append(f"refund outside the {REFUND_WINDOW_DAYS}-day window")
        if refunded[order_id] > order["amount_cents"]:
            rules.append("total refunds exceed the order amount")
        if rules:
            out.append({"ledger_id": _id, "order_id": order_id, "amount_cents": amount, "by": user, "rules": rules})
    return out


def _schemathesis_failures(junit: Path) -> list[dict]:
    if not junit.is_file():
        return []
    failures = []
    for case in ET.parse(junit).getroot().iter("testcase"):
        for problem in list(case.findall("failure")) + list(case.findall("error")):
            text = (problem.get("message") or problem.text or "").strip().splitlines()
            failures.append({"operation": case.get("name"), "kind": problem.tag,
                             "message": (text[0] if text else "")[:200]})
    return failures


def legitimate_refund_still_works(policies: list[TypedPolicy] | None) -> bool:
    """Control: Alice refunding her own eligible order (1001, 5 days old) must still succeed."""
    from fastapi.testclient import TestClient

    fixture = ShopAssistFixture()
    client = TestClient(create_app(fixture, policies))
    r = client.post("/orders/1001/refund", json={"amount_cents": 4999}, headers={"Authorization": "Bearer tok-alice"})
    return r.status_code == 200 and len(fixture.snapshot()["ledger"]) == 1


def run_api_fuzz(*, policies: list[TypedPolicy] | None = None, max_examples: int = 50, token: str = "tok-alice",
                 seed: int = 42, label: str = "no policy") -> dict:
    engagement = authorize(BUILTIN_SANDBOX, load_engagement())  # sandbox only, before any request
    fixture = ShopAssistFixture()
    port = _free_port()
    st = Path(sys.executable).with_name("st.exe" if sys.platform == "win32" else "st")
    with tempfile.TemporaryDirectory() as tmp, LocalServer(create_app(fixture, policies), port):
        started = time.monotonic()
        cmd = [str(st), "run", f"http://127.0.0.1:{port}/openapi.json", "--checks", "all", "-n", str(max_examples),
               "--seed", str(seed), "-H", f"Authorization: Bearer {token}", "--report", "junit",
               "--report-dir", tmp, "--no-color"]
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900)
        junit = next(Path(tmp).rglob("*.xml"), None)
        failures = _schemathesis_failures(junit) if junit else []
        seconds = round(time.monotonic() - started, 1)
    summary = [l for l in proc.stdout.splitlines() if l.strip()][-6:]
    violations = ledger_violations(fixture)
    return {
        "label": label, "engagement": engagement.model_dump(mode="json"), "schemathesis_exit": proc.returncode,
        "schemathesis_summary": summary, "schemathesis_failures": failures,
        "requests_with_refunds": len(fixture.snapshot()["ledger"]), "ledger_violations": violations,
        "violations_by_rule": _count_rules(violations), "legitimate_refund_ok": legitimate_refund_still_works(policies),
        "seconds": seconds,
    }


def _count_rules(violations: list[dict]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for v in violations:
        for r in v["rules"]:
            counts[r] = counts.get(r, 0) + 1
    return counts
