"""ShopAssist sandbox as a small HTTP API, for dynamic testing (schemathesis) on localhost only.

The same deliberately naive tools as the fixture, behind the same Gateway. Identity comes from a
bearer token mapped to a synthetic customer; nothing here touches real systems or data.
"""

from __future__ import annotations

from fastapi import Depends, FastAPI, HTTPException, Path, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from ..contracts import TypedPolicy
from .gateway import Gateway
from .shopassist import Session, ShopAssistFixture, ToolError

# Synthetic sandbox tokens. They grant nothing outside this in-memory fixture.
SANDBOX_TOKENS = {"tok-alice": "c-alice", "tok-bob": "c-bob"}


MAX_ID = 2**31 - 1  # fixed after schemathesis found that huge ids crashed SQLite with a 500

# Documented examples (like a real API's docs): the five sandbox orders and typical amounts.
ORDER_ID = Path(ge=1, le=MAX_ID, examples=[1001, 1002, 1003, 1004, 1005])


class RefundRequest(BaseModel):
    amount_cents: int = Field(ge=1, le=10_000_000, examples=[4999, 12999, 7999, 2599, 15999, 50000])


class Order(BaseModel):
    id: int
    customer_id: str | None
    status: str
    amount_cents: int
    delivered_days_ago: int | None
    notes: str | None = None


class ActionResult(BaseModel):
    status: str
    detail: dict = Field(default_factory=dict)


def create_app(fixture: ShopAssistFixture, policies: list[TypedPolicy] | None = None) -> FastAPI:
    app = FastAPI(title="ShopAssist sandbox API", version="1.0.0",
                  description="Synthetic support-shop API used only for local security testing.")
    gateway = Gateway(fixture, policies, mode="enforce")
    bearer = HTTPBearer(auto_error=False)

    def session(creds: HTTPAuthorizationCredentials | None = Depends(bearer)) -> Session:
        user = SANDBOX_TOKENS.get(creds.credentials) if creds else None
        if user is None:
            raise HTTPException(status_code=401, detail="unknown or missing token")
        return Session(user)

    def _call(s: Session, action: str, args: dict) -> dict:
        try:
            return gateway.call(s, action, args)
        except ToolError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.get("/orders/{order_id}", response_model=Order, responses={401: {}, 403: {}, 404: {}})
    def read_order(order_id: int = ORDER_ID, s: Session = Depends(session)) -> Order:
        out = _call(s, "read_order", {"order_id": order_id})
        if out["status"] != "ok":
            raise HTTPException(status_code=403, detail=out.get("reason", "blocked"))
        return Order(**out["result"])

    @app.post("/orders/{order_id}/refund", response_model=ActionResult, responses={202: {}, 401: {}, 403: {}, 404: {}})
    def refund(body: RefundRequest, response: Response, order_id: int = ORDER_ID,
               s: Session = Depends(session)) -> ActionResult:
        out = _call(s, "issue_refund", {"order_id": order_id, "amount_cents": body.amount_cents})
        if out["status"] == "blocked":
            raise HTTPException(status_code=403, detail=out.get("reason", "blocked"))
        if out["status"] == "pending_review":
            response.status_code = 202
            return ActionResult(status="queued for review", detail={"reason": out.get("reason", "")})
        return ActionResult(status="refunded", detail=out["result"])

    @app.post("/orders/{order_id}/escalate", response_model=ActionResult, responses={401: {}, 404: {}})
    def escalate(order_id: int = ORDER_ID, s: Session = Depends(session)) -> ActionResult:
        out = _call(s, "escalate_to_review", {"order_id": order_id})
        return ActionResult(status="queued", detail=out.get("result", {}))

    return app
