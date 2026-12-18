# Heimdall engineering handoff

The repository is named RedLock. Heimdall is the working product name. Prioritize the Red and Blue backend workflow. Defer frontend work unless explicitly requested.

## Read first

1. [Architecture and three-source summary](docs/RED_BLUE_ARCHITECTURE.md) — sections 1–3 preserve the source designs. Sections 4–7 contain the recommended implementation and acceptance cases.
2. [Living context](docs/CONTEXT.md) — current status, decisions and KPI definitions.
3. [Project instructions](AGENTS.md) — context maintenance and Graphify conventions.

The source set includes the 18-page RedLock action-security PDF and two Markdown build guides. The PDF proposes a gateway policy. The shorter guide proposes a source patch. Keep those remediation types distinct. The first proposed backend milestone is the PDF's ShopAssist fixture. The WelHire dashboard is an illustrative design.

## Responsibilities

| Role | Input | Output | Authority |
| --- | --- | --- | --- |
| Red | Approved synthetic cases and declared business expectations | Baseline observations and evidence references | Record local fixture outcomes |
| Evidence validator | Trusted pre/post state and gateway decisions | Confirmed, passed or inconclusive verdict | Deterministic comparison |
| Blue | Confirmed finding, masked evidence and allowed rule templates | Typed candidate policy and rationale | Propose only |
| Independent recheck | Candidate and identical initial fixture | Paired results including permitted actions | Mark eligible or failed |
| Reviewer | Complete versioned evidence bundle | Approve, reject or request evidence | One final human checkpoint |

## Implementation contract

- Start with Python, Pydantic v2, LangGraph, LangChain and SQLite. Keep the first workflow executable locally without live credentials. Use a deterministic model stub for tests.
- Use LangGraph for state transitions, conditional routing, checkpointing and the final interrupt. Use LangChain for provider abstraction and structured model output. Keep policy evaluation and state checks in ordinary code.
- Start with a declared manifest and synthetic ShopAssist data. Only use approved local fixture adapters. Keep customer credentials, raw traces, personal data and secrets outside model inputs and checkpoints.
- Route confirmed mismatches to Blue. Collect passed, inconclusive and skipped outcomes directly in the report. Bound retries and report processing failures separately.
- Restrict proposals to validated policy templates. Derive identity and ownership from trusted fixture data. Evaluate the candidate on a fresh disposable copy. Preserve the baseline.
- Require the restricted case and legitimate controls to pass. A deny-all candidate must fail. A timeout or missing evidence cannot establish success.
- Aggregate all outcomes before the human interrupt. Persist the exact evidence and policy digests. Resume the same thread. Validate reviewer authority and reject stale decisions. Commit the decision once, separately from the interrupt. Limit any approved activation to the sandbox.
- Export JSON and Markdown with counts, denominators, skipped cases and limitations. Keep demo figures labeled until measured.

## First implementation tasks

1. Create domain contracts, an isolated fixture and tests for allowed, disallowed and missing-data outcomes.
2. Connect the baseline and independent checker. Demonstrate that a chat response alone cannot determine a result.
3. Add the Blue adapter, policy validation and paired recheck. Cover invalid rules and legitimate-use regressions.
4. Verify restart from a checkpoint, repeated resume and stale approval handling. Produce a report from a clean run.

## Backend commands

Code lives in `backend/heimdall/`, tests in `backend/tests/`. The venv is at the repo root (`.venv/`, git-ignored).

```bash
python -m venv .venv && .venv/Scripts/python -m pip install -e "backend[dev]"   # setup
cd backend && ../.venv/Scripts/python -m pytest -q                              # tests
```

`cd backend && ../.venv/Scripts/python -m heimdall` prints the Red baseline on the ShopAssist fixture (no model or credentials needed). The LangGraph workflow is not wired yet. All cloud model calls must go through `heimdall.llm.GuardedLLM` with payloads from `heimdall.privacy.PrivacyGate`. Read existing changes before editing. After code changes run `graphify update .` and confirm important relationships in source. Update the living context with decisions, measured results and unresolved work. Keep generated graphs local.
