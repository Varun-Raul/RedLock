"""Connector between the Node API (api/) and the code scanner: `python -m heimdall worker`.

It asks Node for a job, runs the scan and returns the result in the dashboard's shape. The messages are defined in
docs/CONTRACT.md sections 4 and 5. It opens no port and never touches the database.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from .code import scan
from .code.report import to_json
from .code.scanners import docker_status, stop_containers
from .contracts import utcnow

CONTRACT_VERSION = "2.0.0"
REPO = Path(__file__).resolve().parents[2]
MAX_FINDINGS = 1000
HEARTBEAT_S = 15
GITHUB_REPO = re.compile(r"https://github\.com/[A-Za-z0-9][A-Za-z0-9-]{0,38}/(?!\.{1,2}$)[A-Za-z0-9._-]{1,100}")

RULES = {
    "Secrets": "No passwords, keys or tokens in the code",
    "Dependencies": "No dependencies with published vulnerabilities",
    "Code": "No unsafe code patterns (OWASP Top 10 rules)",
    "AI agent": "AI output and tools are checked before use",
}
CHECKS = {  # scanner -> (case_id, action, summary, reads only Python)
    "gitleaks": ("SCAN-gitleaks", "Secrets", "Gitleaks: secrets in files", False),
    "heimdall_secrets": ("SCAN-heimdall-secrets", "Secrets", "Heimdall: secrets in files", False),
    "osv-scanner": ("SCAN-osv", "Dependencies", "OSV: known vulnerable packages", False),
    "semgrep": ("SCAN-semgrep", "Code", "Semgrep: unsafe code patterns", False),
    "bandit": ("SCAN-bandit", "Code", "Bandit: unsafe Python", True),
    "heimdall_ai_rules": ("SCAN-ai-rules", "AI agent", "Heimdall: unsafe AI agent code", True),
}
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


class JobError(Exception):
    """The job cannot be done. The message is shown to the user."""


class LeaseLost(Exception):
    """Another connector has the job."""


# ------------------------------------------------------------------ sources


def open_source(source: dict) -> str:
    """Checks the input again and returns what the scanner should open. Add new source types here."""
    kind, location = source["type"], source["location"]
    if kind == "FOLDER":
        folder = Path(location).resolve()
        if not folder.is_dir():
            raise JobError("The folder no longer exists.")
        allowed = os.environ.get("HEIMDALL_SCAN_ROOTS") or str(REPO)
        roots = [Path(p).resolve() for p in allowed.split(os.pathsep) if p]
        if folder == Path(folder.anchor) or not any(folder.is_relative_to(root) for root in roots):
            raise JobError("That folder is outside the connector's HEIMDALL_SCAN_ROOTS.")
        return str(folder)
    if kind == "GITHUB":
        if not GITHUB_REPO.fullmatch(location):
            raise JobError("That is not a public GitHub repository address.")
        return location
    raise JobError("This connector does not support that kind of source.")


# ------------------------------------------------------------------ report.json -> dashboard


def _check(tool: dict, python_files: int) -> dict:
    case_id, action, summary, python_only = CHECKS[tool["name"]]
    note, hits = tool["note"], tool["hits"]
    if tool["status"] == "failed":
        outcome, observed = "INCONCLUSIVE", note or "The scanner failed"
    elif tool["status"] != "ran":
        outcome, observed = "SKIPPED", note or "The scanner did not run"
    elif python_only and python_files == 0:
        outcome, observed = "SKIPPED", "No Python files"
    elif tool["name"] == "osv-scanner" and hits == 0 and note and not note.startswith("package names"):
        outcome, observed = "SKIPPED", note[0].upper() + note[1:]  # no file it can read
    elif hits:
        outcome, observed = "VIOLATED", f"{hits} result{'' if hits == 1 else 's'}"
    else:
        outcome, observed = "HELD", "No results"
    return {"case_id": case_id, "role": "Repository", "action": action, "summary": summary,
            "expected": RULES[action], "observed": observed, "outcome": outcome,
            "attempts": 0 if tool["status"] == "skipped" else 1, "completed": 0, "violations": hits}


def _finding(f: dict, finding_id: str) -> dict:
    case_id, action, *_ = CHECKS[f["source"]]
    line = f["line_range"]["start"]
    place = f"{f['file_path']}:{line}"
    detail, _, opinion = f["explanation"].partition("\n\nTriage: ")
    evidence = [{"ref_id": place, "source": f["source"], "excerpt": detail},
                {"ref_id": "Suggested fix", "source": "FIX", "excerpt": f["fix_hint"]}]
    if opinion:
        evidence.append({"ref_id": f["triage_verdict"], "source": "AI_REVIEW", "excerpt": opinion})
    return {"finding_id": finding_id, "case_id": case_id, "title": f"{f['title']} · {place}",
            "severity": f["severity"], "expected_rule": RULES[action], "owasp_llm": f["owasp_llm"],
            "first_seen_revision": None, "regression": None, "evidence": evidence, "file_path": f["file_path"],
            "line": line, "cwe_id": f["cwe_id"], "owasp_top10": f["owasp_top10"], "cvss_score": f["cvss_score"],
            "proof_tier": f["proof_tier"], "ai_review": f["triage_verdict"]}


def to_snapshot(report: dict) -> dict:
    """Node fills in the run's ids, times and status."""
    tools = {t["name"]: t for t in report["tools"]}
    missing = {"status": "skipped", "note": "The scanner did not run", "hits": 0}
    files = report["inventory"]
    checks = [_check(tools.get(name) or {"name": name, **missing}, files["python_files"]) for name in CHECKS]
    count = {o: sum(c["outcome"] == o for c in checks) for o in ("HELD", "VIOLATED", "INCONCLUSIVE", "SKIPPED")}
    finished = [all(c["outcome"] in ("HELD", "VIOLATED") for c in checks if c["action"] == action) for action in RULES]

    active = sorted((f for f in report["findings"] if not f["suppression"]),
                    key=lambda f: SEVERITIES.index(f["severity"]))
    findings, seen = [], {}
    for f in active[:MAX_FINDINGS]:
        n = seen[f["finding_id"]] = seen.get(f["finding_id"], 0) + 1
        findings.append(_finding(f, f["finding_id"] if n == 1 else f"{f['finding_id']}-{n}"))

    warnings = ["Findings come from reading the code. Nothing was run or attacked, so check each one before acting on it."]
    incomplete = [c for c in checks if c["outcome"] in ("INCONCLUSIVE", "SKIPPED")]
    if incomplete:
        warnings.append("This scan is incomplete. " + " ".join(
            f"{c['summary'].split(':')[0]} ({c['action'].lower()}) {'failed' if c['outcome'] == 'INCONCLUSIVE' else 'was skipped'}: "
            f"{c['observed'].rstrip('.')}." for c in incomplete))
    reads = f"Reads: {files['all_files']} files, {files['python_files']} of them Python."
    osv = tools.get("osv-scanner", missing)
    if osv["status"] == "ran" and osv["note"].startswith("package names"):
        reads += " Dependency names and versions were sent to OSV.dev; no code was."
        if "could NOT be checked" in osv["note"]:
            warnings.append("Some dependencies have no fixed version and could not be checked. Pin or lock them.")
    warnings.append(reads)
    hidden = len(report["findings"]) - len(active)
    if hidden:
        warnings.append(f"{hidden} accepted finding(s) from .heimdall-ignore.yml are not listed.")
    if note := (report.get("suppressions") or {}).get("note"):
        warnings.append(note)
    if len(active) > MAX_FINDINGS:
        warnings.append(f"Showing the {MAX_FINDINGS} most severe of {len(active)} findings. The full report has them all.")

    run = {"scheduled": len(checks), **{k.lower(): v for k, v in count.items()}, "covered_pairs": sum(finished),
           "total_pairs": len(RULES), "confirmed_findings": len(findings)}
    return {"run": run, "checks": checks, "findings": findings, "candidates": [], "baseline": None,
            "bundle_comparison": None, "bundle_digest": None, "allowed_dispositions": [], "receipt": None,
            "warnings": warnings}


# ------------------------------------------------------------------ talking to Node


class NodeApi:
    def __init__(self, url: str, token: str):
        self.url, self.token = url.rstrip("/"), token

    def post(self, path: str, body: dict) -> dict | None:
        request = urllib.request.Request(f"{self.url}/internal/v1{path}", json.dumps(body).encode(),
                                         {"Content-Type": "application/json", "X-Worker-Token": self.token})
        try:
            with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310 (local API)
                data = response.read()
        except urllib.error.HTTPError as exc:
            if exc.code == 409:
                raise LeaseLost from exc
            raise
        return json.loads(data) if data else None


class Progress:
    """Sends events, and repeats the last one while a slow scanner runs so that Node keeps the job reserved."""

    def __init__(self, api: NodeApi, job: dict):
        self.api, self.job = api, job
        self.seq, self.last = 0, ("PREPARE", "Opening the target", 0, len(CHECKS))
        self.lost, self.stopped, self.lock = False, threading.Event(), threading.Lock()
        self.thread = threading.Thread(target=self._beat, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stopped.set()
        self.thread.join()

    def _beat(self):
        while not self.lost and not self.stopped.wait(HEARTBEAT_S):
            self._send()

    def _send(self):
        with self.lock:
            self.seq += 1
            phase, message, done, total = self.last
            event = {"seq": self.seq, "phase": phase, "message": message, "done": done, "total": total,
                     "at": utcnow().isoformat()}
            try:
                self.api.post(f"/jobs/{self.job['job_id']}/events",
                              {"lease_token": self.job["lease_token"], "events": [event]})
            except LeaseLost:
                self.lost = True
            except OSError as exc:  # Node may be restarting; the next event tries again
                print(f"could not report progress: {exc}", file=sys.stderr)

    def __call__(self, phase: str, message: str, done: int, total: int):
        self.last = (phase, message, done, total)
        self._send()
        if self.lost:
            raise LeaseLost


def _triage_model(options: dict):
    if options["triage"] == "none":
        return None
    if options["triage"] != "ollama":
        raise JobError("This connector only supports a local model for the AI opinion.")
    from .fixture.llm_assistant import make_chat_model
    from .llm import LangChainModel

    try:
        chat, name = make_chat_model("ollama", options["model"], temperature=0.0)
    except Exception as exc:
        raise JobError("The local model is not available. Start Ollama, or set HEIMDALL_TRIAGE=none.") from exc
    return LangChainModel(chat, name=name)


def run_job(job: dict, progress) -> dict:
    """Returns the outcome to send. Error details stay out of it: they can contain paths or file content."""
    docker_status.cache_clear()  # Docker may have been started or stopped since the last job
    try:
        result = scan(open_source(job["source"]), triage_model=_triage_model(job["options"]), run_id=job["run_id"],
                      anonymous=True, on_progress=progress)
        if not any(t.status == "ran" for t in result.tools):
            raise JobError("No scanner could run.")
        progress("REPORT", "Preparing the result", len(CHECKS), len(CHECKS))
        report = to_json(result)
        return {"type": "SCAN_FINISHED", "revision": (result.commit or "local")[:7], "snapshot": to_snapshot(report),
                "report": report}
    except JobError as exc:
        return {"type": "JOB_FAILED", "error": str(exc)}
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return {"type": "JOB_FAILED", "error": "The repository could not be downloaded. Check that it is public."}
    except LeaseLost:
        raise
    except Exception as exc:
        print(f"scan failed: {type(exc).__name__}", file=sys.stderr)
        return {"type": "JOB_FAILED", "error": f"The scan stopped unexpectedly ({type(exc).__name__})."}
    finally:
        stop_containers()


def work_once(api: NodeApi, worker_id: str) -> bool:
    """Does one job. False when there was none."""
    job = api.post("/jobs/claim", {"worker_id": worker_id, "contract_version": CONTRACT_VERSION})
    if job is None:
        return False
    print(f"{job['run_id']}: started (attempt {job['attempt']})", flush=True)
    try:
        with Progress(api, job) as progress:
            outcome = run_job(job, progress)
            for wait in (1, 3, 10, None):  # the result is valuable, so survive a short Node restart
                try:
                    try:
                        api.post(f"/jobs/{job['job_id']}/finish", {"lease_token": job["lease_token"], "outcome": outcome})
                    except urllib.error.HTTPError as exc:
                        if exc.code >= 500 or outcome["type"] == "JOB_FAILED":
                            raise
                        outcome = {"type": "JOB_FAILED", "error": "The result could not be stored. It may be too large."}
                        continue
                    break
                except OSError:
                    if wait is None:
                        raise
                    time.sleep(wait)
        print(f"{job['run_id']}: {outcome['type']}", flush=True)
    except LeaseLost:
        print(f"{job['run_id']}: another connector took over, result dropped", flush=True)
    return True


def _token() -> str:
    file = REPO / "api" / ".data" / "worker-token"
    token = os.environ.get("HEIMDALL_WORKER_TOKEN") or (file.read_text().strip() if file.is_file() else "")
    if not token:
        sys.exit("error: no worker token. Start the Node API once (it creates one) or set HEIMDALL_WORKER_TOKEN.")
    return token


def main(argv: list[str]) -> None:
    p = argparse.ArgumentParser(prog="python -m heimdall worker", description="Run scans requested through the Node API")
    p.add_argument("--api", default=os.environ.get("HEIMDALL_API", "http://127.0.0.1:3000"))
    p.add_argument("--worker-id", default=platform.node() or "worker")
    p.add_argument("--once", action="store_true", help="stop after one look for a job")
    opts = p.parse_args(argv)
    api = NodeApi(opts.api, _token())
    print(f"waiting for scans from {opts.api} (Ctrl+C to stop)", flush=True)
    online = True
    try:
        while True:
            busy = False
            try:
                busy = work_once(api, opts.worker_id)
                online = True
            except urllib.error.HTTPError as exc:
                if exc.code in (400, 401):
                    sys.exit("error: the API refused this connector. Check the worker token and that both are up to date.")
                print(f"API error {exc.code}", file=sys.stderr)
            except OSError:
                if online:
                    print("the API is not reachable, retrying", file=sys.stderr, flush=True)
                online = False
            if opts.once:
                return
            if not busy:
                time.sleep(2)
    except KeyboardInterrupt:
        print("stopped")
