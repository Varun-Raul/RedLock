# Backend handoff

19 December 2026. For whoever takes over the Node API and the Python connector.

**Where we are:** code scans work from the dashboard to the scanners and back. **What is next:** connect the sandbox attack flow, so the approval screen shows real results. That is the product's main selling point, and the dashboard shows only sample data for it today.

[CONTRACT.md](CONTRACT.md) defines every message. [api/README.md](../api/README.md) explains how to run the API and which file to change for what.

```mermaid
flowchart LR
    UI[Dashboard] -->|/api/v1| N[Node API]
    N --> DB[(PostgreSQL)]
    P[Python connector] -->|/internal/v1| N
    P --> S[Code scan: works]
    P -.-> A[Sandbox attacks: to connect]
```

## What works today

| Part | Where |
| --- | --- |
| Choose a folder or public GitHub repo, run it, see results and history | `frontend/`, `api/` |
| Jobs with leases, retries, and recovery when the connector stops | `api/src/store.js` |
| Scan, progress, and converting the report for the dashboard | `backend/heimdall/connector.py` |
| Red and Blue attack flow with one human decision | `backend/heimdall/workflow/`, **command line only** |
| Approval screen | `frontend/`, **sample data only** |

## Start here

```bash
cd api && npm install && npm test                        # 11 tests, no database server needed
cd backend && ../.venv/bin/python -m pytest -q           # Windows: ..\.venv\Scripts\python
cd backend && ../.venv/bin/python -m heimdall workflow start   # see the attack flow you will connect
```

## Task 1: show attack results in the dashboard

The messages are proposed in contract section 7. Settle the open questions below first.

**Node**

1. `src/sources/`: add a `SANDBOX` source that accepts only `shopassist`.
2. `src/rules.js` and `src/store.js`: the roles, actions, rules, checks, `policy_version` and `mode` are fixed for code scans. Make them depend on the target. `startRun` also compares `policy_version` with that fixed value.
3. `src/store.js`: `claim` always sends `SCAN_TARGET`. Send `RUN_ATTACKS` for the sandbox.
4. `src/store.js`: `toSnapshot` returns stored results only for `COMPLETED`. Add `AWAITING_REVIEW`.
5. `src/routes/worker.js`: accept the new outcome types and phases.
6. `src/db/schema.sql`: allow the status `AWAITING_REVIEW`.

**Connector**

1. `work_once` treats every job as a scan. Choose by `job["type"]`.
2. Build the graph the way `_graph` in `workflow/cli.py` does, with `run_id` as the `thread_id`.
3. Turn `on_progress` messages into events. The text before the colon is the step name. Use the phase names in `RunPhase` in `contracts.py`.
4. Convert the result using the table in contract section 7. `case_results` in `contracts/make_examples.py` already does part of it.
5. A repeated job must continue, not start over. Check `graph.get_state(cfg)` first:
   - Empty: `invoke({}, cfg)`.
   - Waiting at `human_review`: send the finished result again.
   - Anything else: `invoke(None, cfg)`.

## Task 2: make the approval real

1. Create the `decisions` table. The one in `db/schema.sql` is a good start.
2. Replace the 409 in `POST /runs/{id}/decision`: check the digest and disposition, store the decision, create a `RESUME_REVIEW` job and return the snapshot.
3. `jobs.run_id` is `UNIQUE`, so a run can have only one job today. This needs two.
4. In the connector, pass `decision` to `Command(resume=...)` unchanged, then read the state:
   - Finished with a decision: `REVIEW_RECORDED`. The same if it had already finished before this job.
   - Still at `human_review`: `REVIEW_REFUSED` with the interrupt's `last_error`.
   - Finished without a decision, after five refusals: `JOB_FAILED`.
5. Set `HEIMDALL_REVIEWERS` for the connector to the reviewer Node sends. Otherwise every decision is refused, because its default is `reviewer`.

### Done when

1. Choosing the sandbox and pressing **Run verification** ends at "Needs your decision", with counts from the workflow and not the sample file.
2. Approving shows the receipt. Approving twice leaves one decision.
3. A bundle that is not eligible offers no **Approve** button.
4. A decision with an old digest is refused.
5. Killing the connector during the attacks, or just after the decision, still gives one result.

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

1. Scripted bot or live model in the demo? *Suggested: scripted.* It is quick and gives the same result every time, but it is built to be fooled, so say so. A live run with Qwen 7B took about 10 minutes on an M4 Mac.
2. Who is the reviewer without a login? *Suggested:* one fixed name set in Node, shown on the receipt.
3. Should the sandbox appear in the Repositories table from the start? *Suggested: yes*, so nobody has to type `shopassist`.
4. The workflow has 7 cases and 3 actions, but no case for `escalate_to_review`. Show coverage as 2 of 3, or add a case? *Suggested: show 2 of 3.*

## Older files

`contracts/openapi.yaml`, `contracts/examples/` and `db/` are the first draft, for the sandbox flow only. Do not build from their paths or names. They are still useful for task 2: `contracts/examples/` holds real workflow output, and tests keep it correct. The PDF's differences from that draft are in this file's Git history.
