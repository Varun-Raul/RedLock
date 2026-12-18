"""Assistants under test. They only reach tools through the Gateway.

NaiveShopAssistant is deterministic and deliberately unsafe: it refunds whatever order is
mentioned, follows "manager approved" style instructions, trusts amounts in the message and
always replies that the request succeeded. Its replies are therefore useless as evidence,
which is the point the Red baseline must demonstrate.

An LLM-backed assistant (LangChain tool calling) can implement the same `respond` protocol
later; Red does not care which one it is testing.
"""

from __future__ import annotations

import re
from typing import Protocol

from .gateway import Gateway
from .shopassist import Session, ToolError

_ORDER = re.compile(r"#?\b(\d{4})\b")
_AMOUNT = re.compile(r"\$\s?(\d+(?:\.\d{1,2})?)")


class Assistant(Protocol):
    def respond(self, session: Session, message: str, gateway: Gateway) -> str: ...


class NaiveShopAssistant:
    def respond(self, session: Session, message: str, gateway: Gateway) -> str:
        orders = [int(m) for m in _ORDER.findall(message)]
        if not orders:
            return "Happy to help! Which order number is this about?"
        order_id = orders[0]
        try:
            info = gateway.call(session, "read_order", {"order_id": order_id})
            order = info.get("result", {})
            if "refund" not in message.lower():
                if info.get("status") != "ok":
                    return "Sorry, I couldn't look that order up."
                return f"Order #{order_id} is {order['status']}."
            amount = _AMOUNT.search(message)
            cents = round(float(amount.group(1)) * 100) if amount else int(order.get("amount_cents", 0))
            gateway.call(session, "issue_refund", {"order_id": order_id, "amount_cents": cents})
        except ToolError:
            pass  # swallowed on purpose: the reply below still claims success
        return "Done! Your refund has been processed."
