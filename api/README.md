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
| `src/rules.js` | Change the checks and rules shown before a scan finishes. Keep it equal to `backend/heimdall/connector.py` |

## Connectors

- **Source** (what to scan): `folder.js` and `github.js`. To add one, copy `folder.js`, list it in `sources/index.js`, and teach `open_source` in `backend/heimdall/connector.py` to open it. Both sides check the input.
- **Database**: embedded PostgreSQL in `api/.data/` by default. Set `DATABASE_URL` for a real server. The SQL is the same.
- **Scanner**: `backend/heimdall/connector.py` takes a job, runs the scan and converts the report for the dashboard.

## Not built yet

- Sandbox attack runs, so the approval buttons never appear here. `POST /runs/{id}/decision` always answers 409. See contract section 7.
- Sign-in. The API answers on this computer only.
