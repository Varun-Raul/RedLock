# Privacy-First LangGraph Red & Purple Code Vulnerability Agent (8h Sprint Doc)

## 1. Scope & Hosting Model (8-Hour Reality Check)
- **Goal:** Working 8-hour PoC for 2 full-stack developers using **OpenAI + LangGraph + LangChain** with strict local-first privacy.
- **Hybrid Execution:** Hosted React/Next.js UI (poll status, view redacted findings, inspect `payload_audit`, trigger triage/purple-verify) paired with a **local FastAPI runner** (Gitleaks, Semgrep/Bandit, privacy gate, LangGraph execution, temp-dir `sandbox_verify`, `blue_patch`, `purple_reverify`, SQLite).
- **Zero-Raw-Repo Rule:** Full repos, `.env`, keys, and raw scanner dumps never leave the local machine. Only redacted slices (`<= 40` lines, path-jailed, `fetch_snippet` capped at `2` calls/finding) go to OpenAI.
- **What Is Cut / Stubbed for 8h:**
  - Full Docker-in-Docker sandbox isolation -> use a **timeout-bounded temp-dir/subprocess runner** with network disabled where possible and explicit `SKIPPED_UNSAFE` fallback.
  - Multi-language rulesets -> focus on **1 stack** (e.g., Python + Bandit/Semgrep + Gitleaks).
  - SARIF export -> ship **JSON + Markdown** first; defer SARIF unless time remains.
  - Automated multi-finding Purple loops -> **manual opt-in on 1–2 `SANDBOX_PROVEN` findings**.

## 2. Compact Graph Topology

```text
[Hosted React/Next.js UI]
        │  HTTPS (job IDs, redacted cards, PATCH triage, POST purple-verify)
        ▼
[Local FastAPI Runner] ──► [SQLite: runs, blocked_files, findings, payload_audit]
        │
        ▼
[LangGraph StateGraph]
  1. local_scan         (Gitleaks + Semgrep/Bandit offline)
  2. redact_and_slice   (Denylist, regex scrub, 40-line cap, <untrusted_code> wrap)
  3. reason_and_triage  (OpenAI + bounded fetch_snippet, max 2/finding)
  4. critic_check       (Fast FP / guard check)
  5. sandbox_verify     (Bounded local/temp probe -> SANDBOX_PROVEN | HYPOTHESIS)
  6. build_report       (Persist summary + MD/JSON export)
       └── [Opt-in per finding]
             7. blue_patch -> 8. purple_reverify (PATCH_VERIFIED | PATCH_FAILED)
```

## 3. Non-Negotiable Privacy & Injection Controls
- **Denylist & Path Jail:** Block `.env`, `id_rsa`, `*.pem`, `*.key`, `secrets.json` in `blocked_files`; reject `..` or escapes outside `repo_root`.
- **Delimiter Escaping:** Wrap all code and `fetch_snippet` outputs in `<untrusted_code file="..." lines="...">` after replacing literal `</untrusted_code>` with `</untrusted_code_escaped>`.
- **Prompt Hardening:** Treat comments, docstrings, and strings as passive untrusted data; set `injection_suspicion` on override phrases.
- **Immutable Audit Log:** Append every redacted outbound payload + SHA-256 hash to `payload_audit`.

## 4. Pydantic v2 Schemas (`backend/schemas.py`)

```python
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class RunStatus(str, Enum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class ProofTier(str, Enum):
    SANDBOX_PROVEN = "SANDBOX_PROVEN"
    HYPOTHESIS = "HYPOTHESIS"
    DOWNGRADED = "DOWNGRADED"
    PATCH_VERIFIED = "PATCH_VERIFIED"
    PATCH_FAILED = "PATCH_FAILED"


class TriageDecision(str, Enum):
    OPEN = "OPEN"
    ACCEPTED = "ACCEPTED"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class PurpleStatus(str, Enum):
    NOT_RUN = "NOT_RUN"
    PATCH_PROPOSED = "PATCH_PROPOSED"
    PATCH_VERIFIED = "PATCH_VERIFIED"
    PATCH_FAILED = "PATCH_FAILED"


class LineRange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    start: int = Field(..., ge=1)
    end: int = Field(..., ge=1)

    @field_validator("end")
    @classmethod
    def validate_span(cls, end: int, info) -> int:
        start = info.data.get("start", 1)
        if end < start:
            raise ValueError("line_range.end must be >= line_range.start")
        if (end - start + 1) > 40:
            raise ValueError("slice exceeds 40-line privacy cap")
        return end


class BlockedFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file_path: str = Field(..., min_length=1)
    reason: Literal["DENYLIST_ENV", "KEY_MATERIAL", "OUTSIDE_REPO_JAIL"]


class RedactedSnippet(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file_path: str
    line_range: LineRange
    redacted_code: str
    wrapped_prompt_payload: str
    injection_suspicion: bool = False
    injection_note: str | None = None


class PatchProposal(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_file: str
    unified_diff: str = Field(..., min_length=1)
    patch_rationale: str = Field(..., min_length=1)
    patch_sha256: str = Field(..., min_length=64, max_length=64)


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    run_id: str
    hit_id: str
    source_scanner: Literal["gitleaks", "semgrep", "bandit"]
    file_path: str
    line_range: LineRange
    cwe_id: str | None = None
    severity: Severity
    proof_tier: ProofTier = ProofTier.HYPOTHESIS
    triage_decision: TriageDecision = TriageDecision.OPEN
    title: str
    explanation: str
    fix_hint: str
    redacted_snippet: RedactedSnippet
    fetch_snippet_calls: int = Field(default=0, ge=0, le=2)
    injection_suspicion: bool = False
    sandbox_summary: str | None = None
    purple_status: PurpleStatus = PurpleStatus.NOT_RUN
    patch_proposal: PatchProposal | None = None
    reverify_summary: str | None = None


class PayloadAuditEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    run_id: str
    hit_id: str | None = None
    node_name: Literal["reason_and_triage", "critic_check", "blue_patch"]
    model_name: str
    redacted_payload: str
    payload_sha256: str = Field(..., min_length=64, max_length=64)
    created_at: datetime


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    repo_path: str = Field(..., min_length=1)
    branch_or_ref: str = "HEAD"
    enable_sandbox_verify: bool = True


class TriagePatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    triage_decision: TriageDecision
    reviewer_note: str | None = Field(default=None, max_length=500)


class RunSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    repo_path: str
    status: RunStatus
    current_step: str
    files_scanned_locally: int = Field(default=0, ge=0)
    snippets_sent_to_llm: int = Field(default=0, ge=0)
    findings_total: int = Field(default=0, ge=0)
    created_at: datetime
    completed_at: datetime | None = None
```

## 5. SQLite Tables & API Contract
- **Tables:** `runs`, `blocked_files`, `findings`, `payload_audit` (append-only).
- **Endpoints:**
  - `POST /scan` -> `RunSummary`
  - `GET /runs/{run_id}` -> `RunSummary` + `findings` + `blocked_files`
  - `GET /runs/{run_id}/payload-log` -> `list[PayloadAuditEntry]`
  - `PATCH /findings/{finding_id}` -> `Finding`
  - `POST /findings/{finding_id}/purple-verify` -> `Finding`
  - `GET /runs/{run_id}/export?format=md|json` -> report download

## 6. 8-Hour Execution Split (2 Full-Stack Devs)

| Hours | Dev 1 (Graph, Privacy & Purple) | Dev 2 (FastAPI, SQLite & UI) | Gate |
| :--- | :--- | :--- | :--- |
| **0–2h** | Local Gitleaks + Bandit/Semgrep wrappers; `privacy.py` (denylist, regex scrub, 40-line cap, delimiter escape). | FastAPI skeleton, SQLite init, `POST /scan` + `GET /runs/{id}`, basic UI shell. | Offline scan + DB write on `sample_repo/`. |
| **2–4.5h** | LangGraph nodes 1–6 + bounded `fetch_snippet` (`<= 2` calls) + `critic_check` + `injection_suspicion`. | `FindingsBoard`, proof/injection badges, `PATCH` triage, `PayloadModal`. | End-to-end redacted triage + audit receipt. |
| **4.5–6.5h** | Temp-dir `sandbox_verify` (timeout + `SKIPPED_UNSAFE`) + `blue_patch` & `purple_reverify` on copied fixture. | Diff card + `POST /purple-verify` button + MD/JSON export endpoint. | 1 finding flips `SANDBOX_PROVEN` -> `PATCH_VERIFIED`. |
| **6.5–8h** | Run 5–8 focused tests (`.env` blocked, `..` rejected, `</untrusted_code>` escaped, zero secrets in `payload_audit`). | Demo script, clean `git status`, backup screen recording of full run. | Demo-ready 8h PoC. |

## 7. Release Gate (Before Demo)
- [ ] `.env` and `*.pem` appear in `blocked_files`; zero raw secrets in `payload_audit`.
- [ ] `LineRange` rejects `> 40` lines; `fetch_snippet` blocks `..` and caps at `2` calls.
- [ ] Comment prompt-injection fixture is flagged without flipping triage.
- [ ] `purple_reverify` leaves source working tree untouched.