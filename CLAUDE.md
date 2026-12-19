# Heimdall engineering handoff

The repository is named RedLock. Heimdall is the working product name. Prioritize the Red and Blue backend workflow. Defer frontend work unless explicitly requested.

## Read first

1. [Architecture and three-source summary](docs/RED_BLUE_ARCHITECTURE.md) — sections 1–3 preserve the source designs. Sections 4–7 contain the recommended implementation and acceptance cases.
2. [Living context](docs/CONTEXT.md) — current status, decisions and KPI definitions.
3. [Project instructions](AGENTS.md) — context maintenance and Graphify conventions.
4. [Contract](docs/CONTRACT.md) — final contract for scans between the dashboard, Node API (`api/`) and Python connector, with `docs/sample-scan-report.json`. Section 7 (sandbox attack runs) is a proposal.
5. [Backend handoff](docs/BACKEND_HANDOFF.md) — what works and what to build next. `contracts/openapi.yaml` and `db/` are the older draft, for reference. `frontend/` is the agreed dashboard and login (React; `npm install && npm run dev` there shows sample data from `docs/api-examples.json`, and the API serves its build with real data); do not redesign it. After changing `contracts/openapi.yaml`, run the backend tests. After changing worker output, run `contracts/make_examples.py`.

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

`cd backend && ../.venv/Scripts/python -m heimdall` runs Red baseline → validator → Blue (stub model) → paired recheck offline; add `red` to print only the Red baseline. No model or credentials needed. `python -m heimdall live --model hf.co/bartowski/Qwen2.5-7B-Instruct-GGUF:Q4_K_M --reps 3` runs the same flow against a local Ollama assistant (install with `ollama pull <that name>`; Ollama's default registry is blocked on the office network). `python -m heimdall scan <folder|https git URL> --out reports/x [--triage ollama|openai]` scans code and writes JSON, SARIF, Markdown and PDF (`--with-bench` adds the scorecard to the PDF); Defaults can live in `heimdall.yml` (copy `heimdall.example.yml`; git-ignored; found in the current or parent folder or via `--config`; flags override it; no secrets). CI options: `--baseline previous/report.json --fail-on-new HIGH`, suppressions in `.heimdall-ignore.yml` (reason + expiry required; a cloned repo's own file needs `--trust-repo-ignore`); `python -m heimdall worker` runs scans requested from the dashboard through the Node API in `api/` (see `api/README.md`; tests: `cd api && npm test`); `python -m heimdall bench [--triage ollama --model ...]` scores the scanners against `bench/ground_truth.json`; Semgrep and Gitleaks run through Docker when not installed locally (start Docker Desktop first). In Docker: `TARGET=C:/path/to/repo docker compose run --rm scan`. LangGraph workflow: `python -m heimdall workflow start [--live --variants N]`, then `workflow review --thread ID --reviewer NAME --decision APPROVE|REJECT|REQUEST_EVIDENCE --reason "..." --digest SHA` (reviewers from `HEIMDALL_REVIEWERS`; checkpoints and evidence in `runs/`). Attack runs obey the rules of engagement in `heimdall/engagement.py` (built-in sandbox always in scope; any other target needs `engagement.allowed_targets` plus an unexpired authorization in heimdall.yml). `python -m heimdall vapt [--policies none|blue] [--technique ID] [--max-seconds N]` runs the dynamic VAPT technique catalog (`heimdall/vapt/`) against the sandbox and writes `reports/vapt/vapt_report.{json,md}`; every agent/attack loop is bounded by the kill switch (`heimdall/safety/killswitch.py`; create a `STOP` file beside the output dir to halt). The PyRIT bridge (`heimdall/redteam/pyrit_bridge.py`) lives in a separate `.venv-pyrit` (`pip install -e "backend[dev,redteam]"`); its tests skip elsewhere. All cloud model calls must go through `heimdall.llm.GuardedLLM` with payloads from `heimdall.privacy.PrivacyGate`. Read existing changes before editing. After code changes run `graphify update .` and confirm important relationships in source. Update the living context with decisions, measured results and unresolved work. Keep generated graphs local.
