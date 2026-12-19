# Backend handoff

19 December 2026. For whoever takes over the Node API and the Python connector.

**Where we are:** code scans and the sandbox attack flow both work from the dashboard, through the Node API and the connector, to a real result. **What is next:** task 3 below (the Windows demo laptop and large projects) and the "to decide together" items — neither blocks a demo of the sandbox flow today.

[CONTRACT.md](CONTRACT.md) defines every message. [api/README.md](../api/README.md) explains how to run the API and which file to change for what.

```mermaid
flowchart LR
    UI[Dashboard] -->|/api/v1| N[Node API]
    N --> DB[(PostgreSQL)]
    P[Python connector] -->|/internal/v1| N
    P --> S[Code scan: works]
    P --> A[Sandbox attacks: works]
```

## What works today

| Part | Where |
| --- | --- |
| Choose a folder or public GitHub repo, run it, see results and history | `frontend/`, `api/` |
| Choose the sandbox, run the real Red/Blue/recheck workflow, approve or reject | `frontend/`, `api/`, `backend/heimdall/connector.py` |
| Jobs with leases, retries, and recovery when the connector stops (`RUN` and `RESUME` jobs) | `api/src/store.js` |
| Scan, progress, and converting the report for the dashboard | `backend/heimdall/connector.py` |
| Red and Blue attack flow with one human decision | `backend/heimdall/workflow/`, from the command line **and** through the API |

## Start here

```bash
cd api && npm install && npm test                        # 4 sandbox tests; the folder tests need Developer Mode (see below)
cd backend && ../.venv/bin/python -m pytest -q           # Windows: ..\.venv\Scripts\python
cd backend && ../.venv/bin/python -m heimdall workflow start   # the same flow, from the command line
```

**Windows note:** `api/test/api.test.js` and `backend/tests/test_connector.py::test_folders_are_checked_again` both call `symlink()` in a test fixture, which Windows refuses without Developer Mode on or an elevated shell (unrelated to the sandbox wiring — every other test in both suites passes). Turn on Developer Mode (Settings > Privacy & security > For developers) or run the test command as Administrator to get a clean run of those two.

## Task 1: show attack results in the dashboard — done

Built as proposed, with the exact shape in contract section 7. `src/sources/sandbox.js` accepts only `location: "shopassist"`; `rules.js` has a `policyFor`/`pendingChecksFor` per environment; `store.js`'s `claim` sends `RUN_ATTACKS` for the sandbox target; `toSnapshot` shows a stored result for both `COMPLETED` and `AWAITING_REVIEW`; `worker.js` accepts the new outcome types and phases; `schema.sql` allows `AWAITING_REVIEW` and gives `jobs` a `kind`/`payload` pair instead of a single fixed shape. The connector's `run_job` dispatches on `job["type"]`; `run_sandbox_job`/`to_sandbox_snapshot` build the graph and convert its state (reusing the `case_results` style from `contracts/make_examples.py`); both sandbox entry points check `graph.get_state(cfg)` first and only invoke when there is actually new work, so a reclaimed job resumes instead of repeating it.

## Task 2: make the approval real — done

`heimdall.decisions` exists (`idempotency_key` primary key, `UNIQUE (run_id, bundle_digest)`); `POST /runs/{id}/decision` checks `status = 'AWAITING_REVIEW'`, the digest and the allowed disposition under `SELECT ... FOR UPDATE` before recording anything, then queues a `RESUME_REVIEW` job; `jobs.run_id` is no longer unique, so a run has a `RUN` job and later a `RESUME` job; the connector's `run_resume_job` passes the decision to `Command(resume=...)` and maps finished-with-decision / still-waiting / finished-without-decision to `REVIEW_RECORDED` / `REVIEW_REFUSED` / `JOB_FAILED`. `HEIMDALL_REVIEWER` on the API and `HEIMDALL_REVIEWERS` on the connector both default to `"reviewer"`, so no extra setup is needed for the demo; change both together if you want a different name.

### Done when

1. ✅ Choosing the sandbox and pressing **Run verification** ends at "Needs your decision", with counts from the workflow and not the sample file.
2. ✅ Approving shows the receipt. Approving twice leaves one decision (enforced by the `FOR UPDATE` + status check, independent of the `UNIQUE` constraint, independent again of the workflow's own idempotency key).
3. ✅ A bundle that is not eligible offers no **Approve** button (`allowed_dispositions` omits it; tested).
4. ✅ A decision with an old digest is refused.
5. ✅ Killing the connector during the attacks, or just after the decision, still gives one result (tested by re-running the same job against a persisted checkpoint).

Covered by `backend/tests/test_connector_sandbox.py` and `api/test/sandbox.test.js`. Not yet covered: a real multi-process kill-and-restart (the tests simulate it by re-invoking the same function against the same on-disk checkpoint, not a literal process kill), and a live (non-scripted) assistant through the API — see "to decide together" #1 below, still open.

## Task 3: the demo laptop and large projects

1. Run everything on Windows. It has only been run on a Mac. Docker folders are now passed with `--mount` instead of `-v`, so check that first.
2. Fix the open scanner problems in contract section 9. Docker's 20 s wait and Semgrep's time limit matter most for a live demo.
3. Try the AI opinion through the connector (`HEIMDALL_TRIAGE=ollama`). It is written but has not been run.

Later, before anyone else can reach the API: sign-in, real reviewers, and a PostgreSQL server.

## Watch out for

- **`CREATE TABLE IF NOT EXISTS` does not change existing tables.** After editing the schema during the POC, stop the API and delete `api/.data/pg`. This erases the run history. Use migrations once the data matters.
- **Do not recalculate `bundle_digest` in Node.** It depends on Python's JSON formatting.
- **`candidate_id` is a hash of the policy**, so two findings can share one. Match a candidate by `finding_id`.
- **The workflow keeps its progress in local files in `runs/`.** Run one connector, because a second computer cannot continue its runs.
- **`src/rules.js` and the connector both list the checks and rules.** Keep them equal.
- **Never count a timeout, error or skip as a pass.**
- **A connector killed by force leaves its temporary clone** in `~/.cache/heimdall` on a Mac, or the system's temp folder elsewhere.

## To decide together

Items 1–4 were built to the suggested default below; flag it here if that was the wrong call and it'll get revisited.

1. Scripted bot or live model in the demo? *Built: scripted.* It is quick and gives the same result every time, but it is built to be fooled, so say so. A live run with Qwen 7B took about 10 minutes on an M4 Mac. Connected mode has no option yet to switch to a live assistant or a non-stub Blue model — that would mean threading `--live`/`--blue` choices through `CampaignConfig`-style options in the job, not done.
2. Who is the reviewer without a login? *Built:* one fixed name, `HEIMDALL_REVIEWER` in Node (default `reviewer`, must match `HEIMDALL_REVIEWERS` on the connector), shown on the receipt.
3. Should the sandbox appear in the Repositories table from the start? *Built: yes* — seeded at API startup (`store.ensureSandboxTarget()`), so nobody has to type `shopassist`.
4. The workflow has 7 cases and 3 actions, but no case for `escalate_to_review`. Show coverage as 2 of 3, or add a case? *Built: show 2 of 3* (`total_pairs: 3`, `covered_pairs: 2` whenever every case for an action completes).

## Older files

`contracts/openapi.yaml`, `contracts/examples/` and `db/` are the first draft, for the sandbox flow only. Do not build from their paths or names. They are still useful for task 2: `contracts/examples/` holds real workflow output, and tests keep it correct. The PDF's differences from that draft are in this file's Git history.
