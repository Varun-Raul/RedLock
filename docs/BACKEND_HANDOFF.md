# Backend handoff: connect React, Node and the Python worker

> **See [CONTRACT.md](CONTRACT.md) for the final contract.** It covers folder and GitHub scans and matches the dashboard. This page is the older draft: do not build from it. The product takes a local repo folder, analyses it and shows the results in the dashboard in `frontend/`. This contract and database cover only the sandbox attack workflow, not repo scans or that dashboard. They will be revised first. The dashboard already expects `GET /api/v1/target`, `GET /api/v1/runs`, `POST /api/v1/runs`, `GET /api/v1/runs/{id}` and `POST /api/v1/runs/{id}/decision`, with the shapes in `docs/api-examples.json`. `contracts/openapi.yaml` uses different paths and names.

19 December 2026. For whoever builds the Node API and the worker adapter.

**What to build:** a Node API in `api/`, and a `python -m heimdall worker` command that takes jobs from it. The contract, database schema, sample data and UI exist. The Node API and the adapter do not.

```mermaid
flowchart LR
    UI[React UI] -->|/api/v1, session cookie| API[Node API]
    API --> DB[(PostgreSQL)]
    W[Python worker] -->|/internal/v1, worker token| API
    W --> S[(SQLite in runs/)]
```

- Only Node touches PostgreSQL. Only the worker touches its checkpoint and evidence files in `runs/`.
- The worker calls Node, never the other way round. It needs no open port and no database password.
- Jobs wait in a PostgreSQL table, so the POC needs no Redis.

## What is in the repo

| Path | Use |
| --- | --- |
| `contracts/openapi.yaml` | The contract. If code and contract disagree, change the contract first and tell the others. |
| `contracts/examples/` | Real worker output for an approvable run, a run that cannot be approved, and a recorded decision |
| `contracts/make_examples.py` | Creates those examples. Its `run_finished` function is the mapping the adapter needs. |
| `db/schema.sql`, `db/seed.sql` | Tables, constraints, demo users and the ShopAssist target |
| `db/queries.sql` | Claiming, leasing and deciding, where a locking mistake would hurt |
| `frontend/` | The dashboard and login, on sample data from `docs/api-examples.json`. Run `npm install && npm run dev`. It does not call an API yet. |

```bash
cd backend && ../.venv/Scripts/python -m pytest -q    # includes the contract tests
cd db && npm install && npm test                      # schema and queries, no database server needed
```

## One campaign, end to end

| Step | Who | Campaign status |
| --- | --- | --- |
| `POST /api/v1/campaigns` stores the campaign and a `RUN_CAMPAIGN` job | UI, Node | QUEUED |
| `POST /internal/v1/jobs/claim` | Worker | RUNNING |
| `POST …/events` at least every 20 s | Worker | RUNNING |
| `POST …/finish` with `RUN_FINISHED` | Worker | AWAITING_REVIEW |
| `POST …/decision` stores the decision and a `RESUME_REVIEW` job | UI, Node | DECIDING |
| `POST …/finish` with `REVIEW_RECORDED` | Worker | COMPLETED |
| `POST …/finish` with `REVIEW_REFUSED` | Worker | back to AWAITING_REVIEW |
| `POST …/finish` with `JOB_FAILED`, or three expired leases | Worker, Node | FAILED |

## Node API

Suggested: Fastify and `pg`, with types generated from the contract and requests validated against it.

1. Validate every request and reject unknown fields. Return the contract's `Error` shape for every failure.
2. Take the reviewer from the session, never from the body. For the POC, a dev login that sets the cookie for a seeded user is enough.
3. Store `bundle` and `bundle_digest` as received. Do not recompute the digest: it depends on Python's JSON formatting and will not match in JavaScript.
4. Store the whole `finish` result in one transaction, starting with `lock_job_for_finish`. `finishRun` in `db/schema.test.mjs` shows the inserts.
5. Run `expire_dead_jobs` before each claim.
6. Keep `/internal/v1` off the public network, and compare the worker token in constant time.

## Worker adapter

1. Build the graph as `workflow/cli.py` does. `assistant: OLLAMA` means `--live`. `blue`, `repetitions` and `variants_per_case` map to `--blue`, `--reps` and `--variants`.
2. Use `campaign_id` as the LangGraph `thread_id`.
3. Turn `on_progress` messages into events. The text before the colon is the graph node, which gives the phase. Send heartbeats from a separate thread, because a live model call can outlast the lease.
4. On `RUN_CAMPAIGN`, check `graph.get_state(cfg)` first:
   - Empty: call `invoke({}, cfg)`.
   - Waiting at `human_review`: send the finished result again.
   - Anything else: call `invoke(None, cfg)` to continue from the checkpoint.
5. On `RESUME_REVIEW`, pass `decision` to `Command(resume=...)` unchanged, then read the state:
   - Still at `human_review`: send `REVIEW_REFUSED` with the interrupt's `last_error`.
   - Finished with a decision: send `REVIEW_RECORDED`. Do the same if it had already finished before this job.
   - Finished without a decision (this happens after five refusals): send `JOB_FAILED`.
6. On `LEASE_LOST`, stop and discard the result.
7. Set `HEIMDALL_REVIEWERS` to the same user IDs as the reviewers in PostgreSQL, or every decision will be refused.
8. Run one worker. Checkpoints are local files, so a second machine cannot continue the first one's campaign.

**Watch out:** `candidate_id` is a hash of the policy, so two findings can share one. Match a candidate by `finding_id`, and a replay by `candidate_id` plus `matched_case_ids`.

## Where the contract differs from the PDF

| PDF | Contract | Why |
| --- | --- | --- |
| `POST /suggestions/{id}/approve` | One decision per campaign, tied to the evidence digest | The worker reviews all policies together and has one human checkpoint |
| `POST /findings/{id}/suggest` | None | The worker proposes policies as part of the run |
| `POST /targets`, `POST /targets/{id}/discover` | `GET /targets` only | REA discovery is not built, and the worker attacks the built-in sandbox only |
| Rules in YAML with CEL | Typed policies from five templates | This is what the worker validates and replays |
| `success_rate: 0.7` | Count and denominator | 7 of 10 and 70 of 100 are different evidence |
| Redis job queue | PostgreSQL job table | One worker does not need a second service |
| `gateway:/v1/tools/{action}` | None | The gateway runs inside the worker |

## Build order

1. Node serves targets, campaigns and campaign detail from PostgreSQL. Done when the API returns a campaign loaded from `finish_eligible.json`.
2. Claim, events and finish work with a scripted run. Done when **New campaign** reaches "Needs your decision" with 12 of 15 before and 0 of 15 after.
3. Decision and resume work. Done when approving twice leaves one decision, and a viewer cannot decide.
4. Failure cases work. Done when killing the worker mid-run lets a restarted worker finish the same campaign.

## Not tested yet

- React, Node and the worker running together.
- Two workers claiming at the same moment. The database tests use one connection.
- The schema on a PostgreSQL server. The tests use PGlite, an embedded build.

## To decide together

1. Should the demo attack a live model or the scripted assistant? The sample numbers come from the scripted one, which is built to be fooled.
2. Does the POC need discovery, the PDF's second demo step?
3. Should reviewers see the replay evidence as well as its counts? The worker currently discards those rows.
4. Should code scanning appear in this UI? It works from the command line but is not in this contract.
5. Is tenant separation needed now? The PDF asks for a tenant on every row. This schema has none.
6. Where will it run, and how will people sign in?
