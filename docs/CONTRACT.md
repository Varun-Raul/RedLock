# Heimdall contract: UI, Node API and Python connector

Version 2.1.0, 19 December 2026. Final for folder and GitHub scans. To change it, edit this file first and tell the others.

| Part | State |
| --- | --- |
| Folder and GitHub scans, sections 2 to 6 | Built in `api/` and `backend/heimdall/connector.py` |
| Sandbox attack runs, section 7 | Built in `api/` and `backend/heimdall/connector.py`, 2026-12-19 |

**Changes.** 2.1.0 adds `GET /api/v1/targets`, and describes the limits and error codes as built. The connector messages did not change, so it still sends `contract_version: "2.0.0"`.

Heimdall scans a **local folder** or a **public GitHub repository** and shows the results in the existing dashboard in `frontend/`. This document fixes what the three parts send each other. It follows the calls the dashboard already makes, so the dashboard needed only the repo box and table.

**Sample:** [sample-scan-report.json](sample-scan-report.json) holds one example of each message. It was converted from a real scan of `bench/seeded_repo`. The API and connector tests compare their output with it.

This replaces `contracts/openapi.yaml` (1.0.0), which is kept only as reference for section 7. What to build next is in [BACKEND_HANDOFF.md](BACKEND_HANDOFF.md).

## 1. Who does what

```mermaid
flowchart LR
    UI[Dashboard] -->|/api/v1| N[Node API]
    N --> DB[(PostgreSQL)]
    P[Python connector] -->|/internal/v1| N
    P --> H[Heimdall scan]
    H --> F[Local folder or GitHub clone]
```

| Part | Does | Does not |
| --- | --- | --- |
| Dashboard | Shows what Node returns | Work out results or counts |
| Node | Checks input, stores runs, serves the dashboard | Read the scanned code or change results |
| Python connector | Takes a job, runs the scan, converts the report to the dashboard's shape | Touch the database |

All three run on the same computer, because the connector must be able to read the folder. Node listens on `127.0.0.1` only.

## 2. Dashboard triggers

These are the calls in `frontend/api.js` today.

| In the dashboard | Call | Node does |
| --- | --- | --- |
| Page opens, or the window gets focus | `GET /api/v1/target` | Returns the selected folder or repo |
| Same | `GET /api/v1/runs` | Returns the last 20 runs **of that target**, newest first |
| Same, and every 2 s while a run is active | `GET /api/v1/runs/{run_id}` | Returns the `Snapshot` |
| **Run verification** | `POST /api/v1/runs` | Creates the run and a job, returns `Run` with 201 |
| **Approve / Reject / Request evidence** | `POST /api/v1/runs/{run_id}/decision` | Only for sandbox runs, see section 7 |

Both POST calls above carry an `Idempotency-Key` header. `POST /api/v1/target` needs none. The same key with the same body returns the first result again. The same key with a different body returns 409.

**Two more calls.** They let the user choose what to scan and see every repository scanned so far:

| New | Call | Node does |
| --- | --- | --- |
| Choose a folder or repo | `POST /api/v1/target` | Checks the input, selects it and returns `Target` |
| Repositories table | `GET /api/v1/targets` | Returns a list: never scanned first, then the latest run first. `[]` when empty |

Each item has `target_id`, `name`, `environment`, `source`, `selected`, `runs` (how many were started) and `last_run`: `null`, or `{run_id, status, created_at, confirmed_findings}`. `confirmed_findings` is `null` unless that run completed. Choosing a row sends its `source` to `POST /api/v1/target`.

After that, **Run verification** works unchanged, because it sends back the `target_id` it got from `GET /target`.

**Connected mode.** The dashboard uses mock data unless `window.heimdallRequest` exists. Node serves `frontend/dist` and adds this line to the `<head>` of `index.html`. The dashboard code stays the same.

```html
<script>window.heimdallRequest = (path, options) => fetch(path, options)</script>
```

## 3. Input: folder or public GitHub repo

```json
{ "type": "FOLDER", "location": "C:/code/my-project" }
{ "type": "GITHUB", "location": "https://github.com/owner/repo" }
```

| Type | Accepted | Refused with 400 |
| --- | --- | --- |
| `FOLDER` | An existing folder inside one of the folders listed in `HEIMDALL_SCAN_ROOTS`, after resolving links and `..`. Not set: this repository only | Anything outside those folders, a whole drive, network paths |
| `GITHUB` | `https://github.com/{owner}/{repo}`, optionally ending in `.git` | Other sites, `git@` addresses, and URLs with a username, token, query or extra path |

- The user types or pastes the path. Browsers do not give a web page the real path of a picked folder.
- The connector checks the input again before scanning, so `HEIMDALL_SCAN_ROOTS` must be the same for the API and the connector.
- Node looks the repo up when it is chosen, so a missing or private one is refused straight away.
- GitHub repos are cloned without any saved sign-in and with prompts turned off, so a private repo fails instead of using someone's account. The clone is temporary and deleted after the scan.
- The scan only reads. It never runs the code, installs packages or writes into the folder.

## 4. Messages the dashboard reads

`SetTarget`, `Target`, `Targets`, `StartRun`, `Run` and `Snapshot` are in the sample file. Every field in the sample is required. `null` is allowed only where shown below.

### Target

| Field | Value for a scan |
| --- | --- |
| `target_id` | Made by Node. Choosing the same location again returns the same id |
| `name` | Folder or repo name |
| `environment` | `LOCAL` or `GITHUB`. `SANDBOX` is the attack demo |
| `revision` | Short Git commit, or `local` when there is none |
| `policy_version` | Version of the rules, `scan-rules-1` |
| `roles` | `["Repository"]` |
| `actions` | `["Secrets", "Dependencies", "Code", "AI agent"]` |
| `permissions` | One rule for each action |
| `active_rules` | `null` |
| `source` | The input from section 3 |

### Run

| Field | Meaning |
| --- | --- |
| `status` | `QUEUED`, `RUNNING`, `COMPLETED` or `FAILED`. Sandbox runs also use `AWAITING_REVIEW` |
| `phase` | `null`, `PREPARE`, `SCAN`, `AI_REVIEW`, `REPORT` or `DONE` |
| `mode` | `CODE_SCAN` |
| `scheduled` | Number of checks. Always equals held + violated + inconclusive + skipped once finished |
| `covered_pairs`, `total_pairs` | Actions where **every** scanner finished, out of 4 |
| `confirmed_findings` | Number of findings listed. See the wording decision in section 8 |
| `finished_at` | `null` until the run ends |
| `critical_regressions` | `null` |

### Snapshot

`run`, `checks`, `findings`, `candidates`, `baseline`, `bundle_comparison`, `bundle_digest`, `allowed_dispositions`, `receipt`, `warnings`.

- For a scan, `candidates` and `allowed_dispositions` are `[]`. `baseline`, `bundle_comparison`, `bundle_digest` and `receipt` are `null`.
- While a run is active, `findings` is `[]` and each check has `outcome: "PENDING"` and `observed: null`.
- While a run is queued, a warning says that the scanner must be started. When a run failed, all six checks are `INCONCLUSIVE`.
- All lists are always present, even when empty. The dashboard breaks if one is missing.
- `warnings` must not contain the same text twice. Every screen except Policies shows them.

**Check.** One per scanner, always all six.

| Scanner says | `outcome` | Shown as |
| --- | --- | --- |
| Ran, found nothing | `HELD` | Held |
| Ran, found something | `VIOLATED` | Violated |
| Failed or timed out | `INCONCLUSIVE` | Inconclusive |
| Did not run, or had no files it can read | `SKIPPED` | Skipped |

A scanner that failed must never appear as `HELD`. For anything inconclusive or skipped, `observed` gives the reason and `warnings` says the scan is incomplete. `violations` is the scanner's own result count. `completed` is 0, so the dashboard shows "—" for the violation rate, which does not apply to a scan.

**Finding.** Fields the dashboard shows:

| Field | Value |
| --- | --- |
| `finding_id` | From the scan report, unique in the run |
| `case_id` | The check it came from, such as `SCAN-gitleaks` |
| `title` | Title, then file and line: `Hard-coded secret · app/config.py:12` |
| `severity` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` or `INFO` |
| `expected_rule` | The rule for that action |
| `owasp_llm` | List, may be empty |
| `first_seen_revision`, `regression` | `null` for now |
| `evidence` | List of `{ref_id, source, excerpt}`: what was found, then the suggested fix, then the AI opinion if there is one. `ref_id` is unique within the finding |

Extra fields the dashboard ignores for now: `file_path`, `line`, `cwe_id`, `owasp_top10`, `cvss_score`, `proof_tier`, `ai_review`.

Rules for findings:

1. Never send a secret's value or a copy of the code. Send the file, line and description.
2. An AI "false positive" opinion stays a label. The finding is still listed and counted. In a real scan, the small local model wrongly dismissed a production secret.
3. Findings accepted in `.heimdall-ignore.yml` are left out, and a warning says how many.
4. Send at most 1,000 findings, most severe first. Above that, a warning gives the full number, and the full report file has them all.

### Errors

Every error uses `{ "code": "...", "message": "..." }`. The dashboard shows `message`, so write it for the user.

| Status | Code | When |
| --- | --- | --- |
| 400 | `INVALID_INPUT` | Bad folder, URL or body |
| 403 | `FORBIDDEN_ORIGIN` | The request came from another website |
| 404 | `NOT_FOUND` | Unknown run, or no target chosen yet |
| 409 | `TARGET_CHANGED` | `target_id` or `policy_version` is not the selected one |
| 409 | `RUN_ACTIVE` | That target already has a run in progress |
| 409 | `KEY_REUSED` | The same key came with a different body |
| 409 | `REVIEW_CHANGED` | The decision is for an older result. Always, until section 7 is built |
| 500 | `INTERNAL` | A bug. The details are only in the API log |

The connector can also get 401 `UNAUTHORIZED` for a wrong token and 409 `LEASE_LOST`.

When a run fails, the dashboard only shows "Verification failed". Put the reason in `warnings`, for example "The repository could not be downloaded. Check that it is public."

## 5. Python connector

A new command, `python -m heimdall worker`. It calls Node, so it needs no open port. Every call sends `X-Worker-Token`. Node creates the token in `api/.data/worker-token`, where the connector finds it. `HEIMDALL_WORKER_TOKEN` overrides it for both.

| Step | Call | Notes |
| --- | --- | --- |
| Take a job | `POST /internal/v1/jobs/claim` | Every 2 s when idle. 204 means nothing to do |
| Report progress | `POST /internal/v1/jobs/{job_id}/events` | At least every 20 s, even during a slow scanner. Extends the 60 s lease and returns `lease_expires_at` |
| Finish | `POST /internal/v1/jobs/{job_id}/finish` | Sends the result. Body limit 20 MB. Safe to repeat. Returns 204 |

```json
// claim: request, then response
{ "worker_id": "laptop-1", "contract_version": "2.0.0" }
{ "type": "SCAN_TARGET", "job_id": "job-1", "run_id": "run-1", "attempt": 1,
  "lease_token": "…", "lease_expires_at": "2026-12-19T06:01:00Z",
  "source": { "type": "FOLDER", "location": "C:/code/my-project" },
  "options": { "triage": "none", "model": null } }

// events
{ "lease_token": "…", "events": [
  { "seq": 1, "phase": "SCAN", "message": "Semgrep finished", "done": 2, "total": 6, "at": "2026-12-19T06:00:30Z" } ] }

// finish, success
{ "lease_token": "…", "outcome": { "type": "SCAN_FINISHED", "revision": "fae7be3",
  "snapshot": { "…": "Snapshot from section 4" }, "report": { "…": "report.json as the scan writes it" } } }

// finish, failure
{ "lease_token": "…", "outcome": { "type": "JOB_FAILED", "error": "The folder no longer exists." } }
```

- A 409 `LEASE_LOST` means another connector has the job. Stop and drop the result.
- Node gives a job up to 3 attempts, then marks the run `FAILED`.
- `triage` is `none` or `ollama`. The cloud option is not offered, so code stays on the computer.
- If at least one scanner ran, send `SCAN_FINISHED`, with failed scanners marked inconclusive. If none ran, send `JOB_FAILED`.
- Node fills in `run_id`, `target_id`, `created_at`, `finished_at` and `status`, and stores the rest of the snapshot as received.

### From `report.json` to checks

| `tools[].name` | `case_id` | Action |
| --- | --- | --- |
| `gitleaks` | `SCAN-gitleaks` | Secrets |
| `heimdall_secrets` | `SCAN-heimdall-secrets` | Secrets |
| `osv-scanner` | `SCAN-osv` | Dependencies |
| `semgrep` | `SCAN-semgrep` | Code |
| `bandit` (Python only) | `SCAN-bandit` | Code |
| `heimdall_ai_rules` (Python only) | `SCAN-ai-rules` | AI agent |

When `inventory.python_files` is 0, the two Python-only checks are `SKIPPED` with "No Python files". Scanners often report the same problem, so the checks' result counts can add up to more than the number of findings.

## 6. What Node stores

| Table | Holds |
| --- | --- |
| `targets` | `target_id`, `name`, `environment`, `source_type`, `location`, `revision`, and which one is selected |
| `runs` | `run_id`, `target_id`, `status`, `phase`, times, `error`, idempotency key, `request`, `snapshot` (JSON), `report` (JSON) |
| `jobs` | Job, attempt, lease token and expiry |
| `decisions` | Sandbox runs only. Not created yet |

`GET /runs/{id}` can then return the stored snapshot without rebuilding it. The tables are in `api/src/db/schema.sql`, in the `heimdall` schema. By default they live in an embedded PostgreSQL in `api/.data/`; `DATABASE_URL` selects a server. `db/schema.sql` is the older draft; its `decisions` table is a useful start for section 7.

Reports list weaknesses in someone's code, so treat the database as confidential. Reject any POST whose `Origin` is not the dashboard's own address, and any request whose `Host` is not `localhost` or `127.0.0.1`.

## 7. Sandbox attack runs

**Built 2026-12-19,** as proposed below. The remaining open items are in [BACKEND_HANDOFF.md](BACKEND_HANDOFF.md)'s "to decide together" section.

The Red and Blue workflow already runs from the command line (`python -m heimdall workflow`). It uses the same `Run` and `Snapshot` as a scan, with the approval fields filled in. `docs/api-examples.json` shows the shape, and the dashboard already draws it. Its numbers are illustrative: the real workflow has 7 cases, not 6.

**Choosing it:** `POST /api/v1/target` with `{ "type": "SANDBOX", "location": "shopassist" }`. No other location is accepted.

**Jobs.** Claim, events and finish work as in section 5. `thread_id` in the workflow is the `run_id`.

```json
// claim response for a new run
{ "type": "RUN_ATTACKS", "source": { "type": "SANDBOX", "location": "shopassist" },
  "options": { "mode": "SCRIPTED", "repetitions": 3 } }
// finish: the run now waits for a person
{ "type": "ATTACKS_FINISHED", "revision": "shopassist-demo", "snapshot": {}, "report": {} }

// claim response after someone decides
{ "type": "RESUME_REVIEW", "decision": { "reviewer_id": "demo-reviewer", "bundle_digest": "…",
  "disposition": "APPROVE", "reason": "…", "idempotency_key": "…" } }
// finish: the decision counted, or it was refused and the run waits again
{ "type": "REVIEW_RECORDED", "activated": true, "recorded_at": "2026-12-19T06:05:00Z" }
{ "type": "REVIEW_REFUSED", "error": "…" }
```

The claim examples leave out the fields every job has: `job_id`, `run_id`, `attempt`, `lease_token` and `lease_expires_at`.

| Moment | `status` | `allowed_dispositions` |
| --- | --- | --- |
| Attacks running | `RUNNING` | `[]` |
| `ATTACKS_FINISHED` stored | `AWAITING_REVIEW` | As the workflow returns them. No `APPROVE` when the bundle is not eligible |
| Decision accepted by Node | `RUNNING` | `[]` |
| `REVIEW_RECORDED` | `COMPLETED`, with `receipt` filled in | `[]` |
| `REVIEW_REFUSED` | `AWAITING_REVIEW`, with the reason in `warnings` | As before |

**Decision.** The body is `{disposition, reason, bundle_digest}`. Node adds the reviewer itself and never takes it from the body. It returns 409 `REVIEW_CHANGED` when the digest is not the stored one, the disposition is not allowed, or the run is not waiting. Node stores the digest as received and never recalculates it.

**Receipt:** `{disposition, reason, bundle_digest, reviewer_id, recorded_at, sandbox_activated}`.

**From the workflow to the snapshot**

| Snapshot | Comes from |
| --- | --- |
| `checks[].outcome` | Verdict: `CONFIRMED` is `VIOLATED`, `PASSED` is `HELD`, `INCONCLUSIVE` stays |
| `checks[].attempts`, `completed`, `violations` | `executions`, `completed` and `failures` from `case_results` in `contracts/make_examples.py` |
| `findings` | Confirmed cases only |
| `baseline` | Not in the bundle. Add it up from `case_results`: restricted cases give `disallowed_effects` and `restricted_completed`, permitted cases give `permitted_passes` and `permitted_completed` |
| `candidates[].comparison` | The bundle's `comparisons` entry with the same `candidate_id` and `scope: "candidate"` |
| `bundle_comparison` | The entry with `scope: "bundle"` |
| `candidates[].base_version` | `run.policy_version` |
| `bundle_digest`, `allowed_dispositions` | The workflow's interrupt |

## 8. Decisions

Confirmed on 19 December 2026.

1. **The words "confirmed violations".** Done in the dashboard: scans say "possible issues" and attack runs say "confirmed problems". Field names such as `confirmed_findings` and `VIOLATED` did not change.
2. **The input box.** Done: one text field with a "Use this" button next to **Run verification**, calling `POST /api/v1/target`.
3. **Sign-in.** In connected mode the current login page is skipped. The POC has no login in connected mode, since Node only answers on the same computer. Add real sign-in before anyone else can reach it.

Small leftovers that can wait: connected mode says "Sandbox" in the header and sidebar, and "Violation rate" and "First seen" stay empty for scans.

## 9. Scanner problems

Most were found while scanning a 6,259-file project. Those not marked done are open.

- **Done.** A scanner that times out leaves its Docker container running. The connector now stops it when the job ends.
- **Done.** Colima on a Mac shares only the home folder, so scans of cloned repos read an empty folder and looked clean. Clones now go to `~/.cache/heimdall`, and an unreadable folder is reported as failed.
- Heimdall gives up on Docker after 20 s. Waking it took 45 s, and three scanners were skipped.
- Docker reads Windows folders slowly. Semgrep hit its 15-minute limit, but took 6 minutes on a copy inside Docker without Git history.
- OSV ran past its limit while looking up Java libraries online. It finished in seconds with `--no-resolve`, which checks only the dependencies the project lists itself.
- The command finishes normally even when a scanner failed, so the connector reads `tools[].status`.
- Bandit finds nothing, without an error, when the folder path contains a comma.

## 10. Done when

All checked on 19 December 2026 on a Mac, with the limits noted. Nothing has been checked on Windows.

| # | Scans are done when | Checked by |
| --- | --- | --- |
| 1 | A folder and a public GitHub repo can each be scanned from the dashboard | Browser |
| 2 | A folder outside `HEIMDALL_SCAN_ROOTS` and a private repo are refused with a clear message | Tests and browser. A missing repo was tried, not a real private one |
| 3 | With Docker off, the run completes with the three Docker checks skipped, and a warning. It never looks clean | Real run |
| 4 | Stopping the connector mid-scan and starting it again finishes the run once | Real run |
| 5 | Clicking **Run verification** twice creates one run | Tests, and simultaneous requests on PostgreSQL 17 |
| 6 | No secret value appears in the snapshot, the stored report or the logs | Tests and real run |

For sandbox runs, see "Done when" in [BACKEND_HANDOFF.md](BACKEND_HANDOFF.md).
