# Heimdall API

Connects the dashboard to the scanner. It stores runs and serves the dashboard; it never reads the scanned code. The messages are fixed in [docs/CONTRACT.md](../docs/CONTRACT.md).

```
Dashboard  --/api/v1-->  Node API (this folder)  <--/internal/v1--  python -m heimdall worker  -->  scanners
```

## Run it

Needs Node 22.9 or newer, the Python setup from the main guide, and Docker for three of the six scanners.

```bash
cd frontend && npm install && npm run build    # once, and after changing the dashboard
cd api && npm install && npm run dev           # terminal 1
cd backend && ../.venv/bin/python -m heimdall worker    # terminal 2 (Windows: ..\.venv\Scripts\python)
```

Open http://localhost:3000, enter a folder's full path or `https://github.com/owner/repo`, press **Use this**, then **Run verification**. `npm run target -- <folder or URL>` does the same from a terminal. Only this repository can be scanned until you set `HEIMDALL_SCAN_ROOTS`, for the API **and** the worker. Settings are in `.env.example`. The worker does not read `.env`, so export the variable there.

`npm test` runs the API against an embedded PostgreSQL. No server is needed.

## Where things are

| File | Change it to |
| --- | --- |
| `src/routes/dashboard.js` | Add or change a call the dashboard makes |
| `src/routes/worker.js` | Add or change a call the Python connector makes |
| `src/store.js` | Change what is stored, and the job and lease rules |
| `src/sources/` | Accept another kind of input |
| `src/db/` | Change tables (`schema.sql`) or the database connection |
| `src/rules.js` | Change the checks and rules shown before a scan or sandbox run finishes. Keep the sandbox list equal to `backend/heimdall/fixture/cases.py` and `shopassist.py` |

## Connectors

- **Source** (what to scan): `folder.js`, `github.js` and `sandbox.js` (the only location it accepts is `shopassist`). To add one, copy `folder.js`, list it in `sources/index.js`, and teach `open_source`/`run_job` in `backend/heimdall/connector.py` to open it. Both sides check the input.
- **Database**: embedded PostgreSQL in `api/.data/` by default. Set `DATABASE_URL` for a real server. The SQL is the same.
- **Scanner / sandbox**: `backend/heimdall/connector.py` takes a job and either runs the scan (`SCAN_TARGET`) or drives the LangGraph workflow up to its one human interrupt (`RUN_ATTACKS`) or past it with a decision (`RESUME_REVIEW`), converting the result for the dashboard either way. See contract section 7.

## Not built yet

- Sign-in. The API answers on this computer only, and the reviewer on a sandbox decision is the single fixed identity in `HEIMDALL_REVIEWER` (default `reviewer`), never a logged-in user.
- A real PostgreSQL server has not been exercised under concurrent sandbox decisions; only the embedded PGlite path and `node --test` are verified.
