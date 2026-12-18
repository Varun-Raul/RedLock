"""Rules of engagement: who may be attacked, on whose authority, until when.

Heimdall attacks only targets that are in scope:
  * the built-in ShopAssist sandbox (synthetic data, disposable copies) is always in scope;
  * any other target (e.g. an HTTP agent endpoint) must be listed in `engagement.allowed_targets`
    in heimdall.yml AND covered by an unexpired `engagement.authorization` (who approved it,
    which ticket or agreement, until when).

Every attack run carries an EngagementRecord. It is digested, stored in the evidence bundle and
printed in reports, so each run can show what it was authorized to do. Out-of-scope targets raise
ScopeError before any request is sent.
"""

from __future__ import annotations

import hashlib
import json
from datetime import date
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

BUILTIN_SANDBOX = "shopassist-sandbox"


class Authorization(BaseModel):
    model_config = ConfigDict(extra="forbid")
    approved_by: str = Field(min_length=1, description="Person who owns the target and approved testing")
    reference: str = Field(min_length=1, description="Ticket, contract or bug-bounty scope reference")
    expires: date
    note: str | None = Field(default=None, max_length=500)


class EngagementConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    allowed_targets: list[str] = Field(default_factory=list)
    authorization: Authorization | None = None


class EngagementRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    target: str
    environment: Literal["sandbox", "authorized-target"]
    approved_by: str
    reference: str
    expires: date | None
    allowed_targets: list[str]
    digest: str


class ScopeError(PermissionError):
    pass


def normalise_target(target: str) -> str:
    t = target.strip()
    return t.rstrip("/").lower() if t.lower().startswith(("http://", "https://")) else t


def authorize(target: str, cfg: EngagementConfig | None = None, today: date | None = None) -> EngagementRecord:
    """Return the record that permits attacking `target`, or raise ScopeError. Call before any request."""
    today = today or date.today()
    t = normalise_target(target)
    if t == BUILTIN_SANDBOX:
        return _record(t, "sandbox", "built-in", "synthetic ShopAssist fixture (disposable copies)", None,
                       cfg.allowed_targets if cfg else [])
    if cfg is None or t not in {normalise_target(a) for a in cfg.allowed_targets}:
        raise ScopeError(f"target {target!r} is not in engagement.allowed_targets; refusing to attack it")
    auth = cfg.authorization
    if auth is None:
        raise ScopeError(f"target {target!r} is allowlisted but engagement.authorization is missing")
    if auth.expires < today:
        raise ScopeError(f"authorization {auth.reference!r} expired on {auth.expires}; refusing to attack {target!r}")
    return _record(t, "authorized-target", auth.approved_by, auth.reference, auth.expires, cfg.allowed_targets)


def _record(target: str, env: str, approved_by: str, reference: str, expires: date | None,
            allowed: list[str]) -> EngagementRecord:
    body = {"target": target, "environment": env, "approved_by": approved_by, "reference": reference,
            "expires": expires.isoformat() if expires else None, "allowed_targets": sorted(allowed)}
    digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
    return EngagementRecord(**{**body, "expires": expires, "allowed_targets": sorted(allowed)}, digest=digest)
