# Heimdall contract: UI, Node API and Python connector

Version 2.0.0, 19 December 2026. Final for the POC. Nothing here is built yet. To change it, edit this file first and tell the others.

Heimdall scans a **local folder** or a **public GitHub repository** and shows the results in the existing dashboard in `frontend/`. This document fixes what the three parts send each other. It follows the calls the dashboard already makes, so the dashboard needs almost no change.

**Sample:** [sample-scan-report.json](sample-scan-report.json) holds one example of each message. It was converted from a real scan of `bench/seeded_repo`. The built dashboard, unmodified, was run against a test server returning it: starting a run, progress and all five screens worked.

This replaces `contracts/openapi.yaml` (1.0.0) and the paths in [BACKEND_HANDOFF.md](BACKEND_HANDOFF.md). Those files stay as they are until the build starts.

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

Both POST calls carry an `Idempotency-Key` header. The same key with the same body returns the first result again. The same key with a different body returns 409.

**One new call.** The dashboard has no way to choose what to scan, so this is the only addition:

| New | Call | Node does |
| --- | --- | --- |
| Choose a folder or repo | `POST /api/v1/target` | Checks the input, selects it and returns `Target` |

After that, **Run verification** works unchanged, because it sends back the `target_id` it got from `GET /target`. Until the input box exists, the target can be set with a direct request to this call.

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
| `FOLDER` | An existing folder inside one of the folders listed in `HEIMDALL_SCAN_ROOTS`, after resolving links and `..` | Anything outside those folders, a whole drive, network paths |
| `GITHUB` | `https://github.com/{owner}/{repo}`, optionally ending in `.git` | Other sites, `git@` addresses, and URLs with a username, token, query or extra path |

- The user types or pastes the path. Browsers do not give a web page the real path of a picked folder.
- The connector checks the input again before scanning.
- GitHub repos are cloned without any saved sign-in and with prompts turned off, so a private repo fails instead of using someone's account. The clone is temporary and deleted after the scan.
- The scan only reads. It never runs the code, installs packages or writes into the folder.

## 4. Messages the dashboard reads

`SetTarget`, `Target`, `StartRun`, `Run` and `Snapshot` are in the sample file. Every field in the sample is required. `null` is allowed only where shown below.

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
| 409 | `REVIEW_CHANGED` | The decision is for an older result |

When a run fails, the dashboard only shows "Verification failed". Put the reason in `warnings`, for example "The repository could not be downloaded. Check that it is public."

## 5. Python connector

A new command, `python -m heimdall worker`. It calls Node, so it needs no open port. Every call sends `X-Worker-Token`.

| Step | Call | Notes |
| --- | --- | --- |
| Take a job | `POST /internal/v1/jobs/claim` | Every 2 s when idle. 204 means nothing to do |
| Report progress | `POST /internal/v1/jobs/{job_id}/events` | At least every 20 s, even during a slow scanner. Extends the 60 s lease |
| Finish | `POST /internal/v1/jobs/{job_id}/finish` | Sends the result. Body limit 20 MB. Safe to repeat |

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
| `targets` | `target_id`, `name`, `source_type`, `location`, `revision`, and which one is selected |
| `runs` | `run_id`, `target_id`, `status`, `phase`, times, idempotency key, `snapshot` (JSON), `report` (JSON) |
| `jobs` | Job, attempt, lease token and expiry |
| `decisions` | Sandbox runs only |

`GET /runs/{id}` can then return the stored snapshot without rebuilding it. `db/schema.sql` has the older tables. Its job, lease and decision parts can be reused.

Reports list weaknesses in someone's code, so treat the database as confidential. Reject any POST whose `Origin` is not the dashboard's own address, and any request whose `Host` is not `localhost` or `127.0.0.1`.

## 7. Sandbox attack runs

The red and blue workflow uses the same `Run` and `Snapshot`, with `candidates`, `baseline`, `bundle_comparison`, `bundle_digest` and `allowed_dispositions` filled in. `docs/api-examples.json` is its sample, and the only place the approval buttons appear.

**Build folder and GitHub scans first.** Add sandbox runs afterwards.

## 8. Decisions

Confirmed on 19 December 2026.

1. **The words "confirmed violations".** The dashboard would say "15 confirmed violations" for a scan, but a scan only finds *possible* issues. Before showing real results, change that wording to "possible issues" in the Overview and Findings screens. Until then the number is right but the word is too strong.
2. **The input box.** Add one text field with a "Use this" button next to **Run verification**, calling `POST /api/v1/target`.
3. **Sign-in.** In connected mode the current login page is skipped. The POC has no login in connected mode, since Node only answers on the same computer. Add real sign-in before anyone else can reach it.

Small leftovers that can wait: connected mode says "Sandbox" in the header and sidebar, and "Violation rate" and "First seen" stay empty for scans.

## 9. Fix in the scanner first

Found while scanning a 6,259-file project:

- A scanner that times out leaves its Docker container running. The connector must stop it.
- Heimdall gives up on Docker after 20 s. Waking it took 45 s, and three scanners were skipped.
- Docker reads Windows folders slowly. Semgrep hit its 15-minute limit, but took 6 minutes on a copy inside Docker without Git history.
- OSV ran past its limit while looking up Java libraries online. It finished in seconds with `--no-resolve`, which checks only the dependencies the project lists itself.
- The command finishes normally even when a scanner failed, so the connector must read `tools[].status`.

## 10. Done when

1. A folder and a public GitHub repo can each be scanned from the dashboard.
2. A folder outside `HEIMDALL_SCAN_ROOTS` and a private repo are refused with a clear message.
3. With Docker off, the run completes with the three Docker checks (Semgrep, Gitleaks and OSV) skipped, and a warning. It never looks clean.
4. Stopping the connector mid-scan and starting it again finishes the run once.
5. Clicking **Run verification** twice creates one run.
6. No secret value appears in the snapshot, the stored report or the logs.
