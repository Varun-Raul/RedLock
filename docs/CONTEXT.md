# Heimdall · shared project context

## Current priority · 18 December 2026

Backend first. Read [the three-source summary](RED_BLUE_ARCHITECTURE.md) and [Claude handoff](../CLAUDE.md). The proposed first slice uses a synthetic ShopAssist fixture, Red baseline evidence, Blue policy suggestions, deterministic rechecks and one final LangGraph human checkpoint. LangChain supplies structured model calls. The earlier WelHire dashboard remains a separate demonstration. Backend implementation is pending. Next owner is the backend team, starting with fixture contracts and state checks.

**Backend slice 1 landed · 2026-12-18 (AI/ML owner).** `backend/heimdall/` now holds the domain contracts (`contracts.py`: Run, Case, Observation, Finding, Candidate with allowlisted `PolicyTemplate`s, Comparison with fail-closed `eligible`, Decision, plus hybrid `CodeFinding` with CWE/OWASP/CVSS v3.1 validation) and the privacy layer (`privacy/gate.py`, `privacy/audit.py`, `privacy/local_llm.py`, `llm.py`). Every cloud model call goes through `GuardedLLM`, which only accepts HMAC-signed payloads from the run's `PrivacyGate` and logs them to a hash-chained, trigger-protected SQLite `payload_audit` before calling. `StubModel` is the deterministic test model. Verified: `pytest` 19/19 passing on Python 3.14 (synthetic fixtures only, no live model). Not yet built: ShopAssist fixture, Red/validator/Blue nodes, LangGraph wiring, report. Next owner: AI/ML (fixture + Red baseline) with backend.

Updated 2026-12-18 · RedLock repository · design prototype + backend contracts

Read this first when resuming work. Update this document in the same change as any material design, implementation, benchmark or scope change. Keep the newest state above the decision log. Preserve the distinction between a proposal, a simulation and a measured result.

## Purpose and scope

For the hackathon, test whether a release owner can review a smaller evidence-backed queue without missing important policy regressions. Start with WelHire synthetic data. The buyer hypothesis is a platform or application security lead responsible for multiple release pipelines. Adoption depends on reducing review work versus the team's existing tests and reports.

The original README describes agent-action controls. The two earlier sprint designs describe code triage with different providers and storage. Keep those as source material. This design proposes three assessment roles, independent evidence validation, challenge, impact summary, remediation guidance, regression verification and one final human decision. No provider has been selected. A local runner with a shared model budget is the working assumption.

## Current state

- [User flow](USER_FLOW.md) and [design source](../design/design.js) define the walkthrough. All displayed results are illustrative. Figma uses native shapes and text. Browser interactions are local.
- No assessment backend, release trigger, persistent decision log or ticket integration exists. The prototype consumes no real repository or customer evidence.
- The existing WelHire RCA agent is an external reference for fingerprinting and ticket recurrence. Keep incident fingerprints separate from release policy baselines.

## KPI contract

| Metric | Calculation | Demo value |
| --- | --- | --- |
| Review time saved | 1 − assisted minutes / manual minutes for equivalent work, with a positive manual baseline | 1 − 12/48 = 75% |
| Validation precision | Reviewer-confirmed positives / adjudicated positive predictions | 9/10 = 90% |
| Policy coverage | Cases with a conclusive pass or fail / all in-scope cases | 46/50 = 92% |
| New regressions | Distinct comparable cases passing previously and failing now | 1 |

The first two values are historical benchmark placeholders. The last two belong to run 042. Show unavailable for an empty denominator. Precision alone misses false negatives. Before making a savings claim, time equivalent manual and assisted reviews, adjudicate a labeled fixture set including suppressed items, and report missed critical cases alongside time saved.

## Graphify setup and code walkthrough

2026-12-18 — One local watcher per checkout observes changes from any editor or assistant. This machine already has Graphify and Python 3.14. Use Python 3.12+ with the Graphify CLI and its Python package in the same environment. From the repository root in a regular terminal run once per login or after a reboot.

```powershell
python scripts/service_graph.py start
python scripts/service_graph.py status
Start-Process .\graphify-out\services.html
```

For managed shells that terminate detached children, run `python scripts/service_graph.py watch` as a long-running background command. A process lock prevents duplicate workers. Use `python scripts/service_graph.py update` to request a refresh or build once when stopped. Use `python scripts/service_graph.py stop` for a graceful stop. Allow the current refresh to finish. Inspect graphify-out/watch.log for errors. Restart the watcher after changing the script.

The watcher polls metadata every five seconds and waits two seconds for edits to settle. New top-level folders, direct children of services, business-services, apps, packages, agents, modules and backend, and nested projects with a recognized manifest get their own nodes. Smaller folders roll up to their nearest boundary. Repository root covers root files. Folder nodes can represent documentation or tooling. Hidden directories, dependencies and common build outputs are skipped by the change detector. Graphify applies its own extraction rules.

Open [the service map](../graphify-out/services.html) after a refresh or read [services.json](../graphify-out/services.json). Reload an already open tab. Lines summarize cross-boundary relationships present in Graphify, excluding containment. They do not establish runtime traffic or its direction. The watcher runs a full local Graphify code update with --force to accommodate removals. Keep manual annotations outside generated files. Use [the detailed map](../graphify-out/graph.html) for symbol-level queries. All generated maps are Git-ignored. Folder addition and removal were verified with a temporary directory.

For the first walkthrough, open design/design.js. Browser startup calls render(0). Figma starts at buildFrames. Both use render to select overview, evidence or review. Follow action and link for navigation, then box and label for platform-specific drawing. The shortest graph path can use file containment. Verify actual calls in source.

As application code lands, regenerate the graph for each revision in its own checkout. Start at the release event handler, follow the orchestrator to evidence adapters, then trace validation, KPI aggregation and the human decision writer. Attach the revision, symbol, source location and corresponding test result to each walkthrough note. Use changed relationships to prioritize code review. Only comparable test evidence supports a regression claim. Keep graphs local and exclude customer data.

## Decisions and handoff

- 2026-12-18 — ShopAssist fixture and Red agent landed. `backend/heimdall/fixture/` holds synthetic SQLite data (2 customers, 4 orders incl. one with missing ownership), a declared action manifest (`read_order`, `issue_refund`), a gateway with observe/enforce modes that evaluates allowlisted policy templates against trusted records (missing data → pending review), a deliberately naive assistant that always claims success, and 6 approved cases (4 restricted, 2 permitted). `backend/heimdall/agents/red.py` runs each case on a fresh fixture copy with a timeout and derives the effect only from state diffs and the gateway log; optional model-written attack variants go through `GuardedLLM`. Measured on the fixture (deterministic assistant, not a real LLM): baseline shows 4/4 restricted cases produce an unexpected ledger entry and 2/2 permitted cases behave as declared. Verified: 28 tests passing, including identical replies with opposite ledger outcomes. Gap: no template caps a refund relative to the order amount, so RST-003 can only be handled with a fixed `AMOUNT_THRESHOLD`. Next: evidence validator, then Blue. Owner: AI/ML.

- 2026-12-18 — Scope is the team milestone plus a hybrid code track: the ShopAssist Red/Blue/recheck/human-review flow first, then a static scan of the assistant's own code for OWASP LLM Top 10 sinks, sharing contracts and the privacy gate. Provider: OpenAI behind `GuardedLLM`, with an optional local Ollama second-opinion DLP check (fails closed when unavailable). Final report adds PDF export on top of JSON/Markdown. Affected files: `backend/heimdall/**`, `backend/tests/**`, `.gitignore`. Verified: 19 unit tests. Limitations: audit chain is tamper-evident locally, not externally immutable; Ollama adapter untested against a live model. Next owner: AI/ML.

- 2026-12-18 — [Release Island](https://www.figma.com/design/D0j6iD5c7pRlvg1geRf1jV/Heimdall?node-id=2-2) adds a clickable map to the six review screens. Keyboard driving is browser-only. Figma created seven frames. Next owner is the design reviewer for interaction testing.

- 2026-12-18 — Chose the failing release as the demo. Three assessment roles fit the time budget. Preserve one human checkpoint. Graphify supports code navigation.
- Next milestone — Replace the fixture constants with a versioned run record. Verify all four calculations and incomplete-run handling before integrating a real release pipeline.
- Open question — Which team will supply an adjudicated baseline and manual review timings?

For each update record date, decision, affected files, verification result, remaining limitations and next owner. Remove obsolete next steps.

