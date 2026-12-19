# Heimdall — setup guide (Windows)

Written for the demo laptop (ASUS TUF F15, RTX 3050 4 GB VRAM, 16 GB RAM, Windows 11).
Commands are PowerShell, run from the repo root unless noted. Do all of this **the day before**,
not at the venue.

The core demo (static scan, VAPT, workflow, reports) needs **no GPU and no AI model**. Ollama is only
for the optional "live" AI-agent demo, and the 4 GB GPU needs the smaller 3B model (step 6).

---

## 1. Prerequisites (install once)

1. **Git** — https://git-scm.com/download/win  (verify: `git --version`)
2. **Python 3.12** (3.11–3.13 all work; not 3.14) — https://www.python.org/downloads/
   During install tick **"Add python.exe to PATH"**.  Verify: `py -3.12 --version`
3. **Docker Desktop** (optional but recommended, for Semgrep / Gitleaks / OSV) —
   https://www.docker.com/products/docker-desktop/ . Needs WSL2 + virtualization on in BIOS.
   Without it those three tools show "skipped" and the rest of the scan still runs.
4. **Ollama** (optional, only for the live AI-agent demo) — https://ollama.com/download

---

## 2. Get the code

```powershell
cd C:\Users\<you>\Downloads        # or anywhere with ~2 GB free
git clone https://github.com/Varun-Raul/RedLock.git
cd RedLock
```

## 3. Create the virtual environment and install

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python -m pip install --upgrade pip
.\.venv\Scripts\python -m pip install -e "backend[dev]"
```
(Needs internet. This pulls FastAPI, LangGraph, pydantic, reportlab, bandit, jsonschema, etc.)

## 4. Verify it works (no GPU, no model)

```powershell
cd backend
..\.venv\Scripts\python -m pytest -q          # expect ~164 passed, 1 skipped
..\.venv\Scripts\python -m heimdall           # offline Red -> Blue -> recheck demo
cd ..
```
If the tests pass, the project is set up correctly.

## 5. Generate the demo artifacts (do this before presenting)

```powershell
cd backend
..\.venv\Scripts\python -m heimdall vapt --policies none  --out ..\reports\vapt
..\.venv\Scripts\python -m heimdall vapt --policies blue  --out ..\reports\vapt-blue
..\.venv\Scripts\python -m heimdall scan https://github.com/fportantier/vulpy --out ..\reports\vulpy
cd ..
```
Open `reports\vulpy\report.pdf` and `reports\vapt\vapt_report.md`. (The scan needs Docker running for
the full tool set; without Docker it still produces a report from Bandit + the built-in rules.)

## 6. Optional: the live AI-agent demo (needs Ollama)

The RTX 3050 has only 4 GB VRAM, so use the **3B** model, not the 7B:

```powershell
ollama pull qwen2.5:3b
```
If your network blocks Ollama's registry (ours did), pull from Hugging Face instead:
```powershell
ollama pull hf.co/bartowski/Qwen2.5-3B-Instruct-GGUF:Q4_K_M
```
Then run (from `backend`):
```powershell
..\.venv\Scripts\python -m heimdall live --model qwen2.5:3b --reps 2 --variants 3
```
Check it's on the GPU: `ollama ps` should show the model loaded. Expect a few minutes; if it feels
slow, drop `--variants` and `--reps`. Models can go on the big disk: `setx OLLAMA_MODELS E:\ollama`
(then restart Ollama).

## 7. Optional: PyRIT (separate environment — only if demoing PyRIT)

```powershell
py -3.12 -m venv .venv-pyrit
.\.venv-pyrit\Scripts\python -m pip install -e "backend[dev,redteam]"
```

---

## Suggested demo order (5 min, GPU-free)

1. `python -m heimdall vapt --policies none`  → attacks succeed (CONFIRMED).
2. `python -m heimdall vapt --policies blue`  → same attacks blocked (PASSED). ← the headline.
3. Open a generated `report.pdf` → plain-language findings mapped to CWE/OWASP/CVSS.
4. `python -m heimdall scan <a small repo> --out reports\live` → fresh report.
5. (Optional, 3B) the live AI-agent attack proven from the ledger.

Run each once beforehand so you can fall back to the saved report/PDF if anything hiccups live.

---

## Troubleshooting

- **`py` not found** → reinstall Python with "Add to PATH", or use the full path to `python.exe`.
- **pip install fails on a package** → you're probably on Python 3.14; use 3.12.
- **Scan shows semgrep/gitleaks/osv "skipped"** → Docker Desktop isn't running. Start it; the first
  scan downloads the images (~1–2 GB, one time).
- **Ollama model won't download** → network block; use the `hf.co/...` pull in step 6.
- **Live model very slow / out of memory** → use `qwen2.5:3b`, lower `--reps`/`--variants`, or skip the
  live demo (everything else is GPU-free).
- **git push asks to log in** → only needed to push; not needed to run or present.
- **Reports aren't in git** → `reports/` and `runs/` are intentionally git-ignored; they're generated
  locally by the commands above.
