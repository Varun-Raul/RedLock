"""The connector must produce what docs/CONTRACT.md promises the dashboard."""

import json
import subprocess
import urllib.error
from pathlib import Path

import pytest

from heimdall import connector
from heimdall.connector import JobError, LeaseLost, open_source, run_job, to_snapshot

SAMPLE = json.loads((Path(__file__).resolve().parents[2] / "docs" / "sample-scan-report.json").read_text(encoding="utf-8"))
NOTES = {"osv-scanner": "package names and versions sent to OSV.dev (no code)"}


def report(findings=(), python_files=1, **tools):
    """tools: scanner name with _ for - -> (status, hits, note); the rest ran and found nothing."""
    tools = {k.replace("osv_scanner", "osv-scanner"): v for k, v in tools.items()}
    rows = [(n, *tools.get(n, ("ran", 0, NOTES.get(n, "")))) for n in connector.CHECKS]
    return {"inventory": {"python_files": python_files, "python_lines": 1, "all_files": 3}, "findings": list(findings),
            "tools": [{"name": n, "status": s, "via": "", "hits": h, "note": note} for n, s, h, note in rows],
            "suppressions": {"note": ""}}


def finding(n=0, **kw):
    return {"finding_id": f"H-{n}", "source": "bandit", "file_path": "a.py", "line_range": {"start": 3, "end": 3},
            "cwe_id": "CWE-78", "owasp_top10": [], "owasp_llm": [], "cvss_score": 5.0, "severity": "MEDIUM",
            "proof_tier": "HYPOTHESIS", "triage_verdict": "NOT_TRIAGED", "title": "Shell", "explanation": "Detail",
            "fix_hint": "Fix", "suppression": None, **kw}


def outcomes(snapshot):
    return {c["case_id"]: c["outcome"] for c in snapshot["checks"]}


def test_snapshot_has_the_shape_of_the_contract_sample():
    snap, sample = to_snapshot(report([finding()])), SAMPLE["Snapshot"]
    assert snap.keys() == sample.keys()
    node_fields = {"run_id", "target_id", "revision", "policy_version", "created_at", "finished_at", "status", "phase",
                   "mode", "critical_regressions"}
    assert snap["run"].keys() == sample["run"].keys() - node_fields
    assert snap["findings"][0].keys() == sample["findings"][0].keys()
    fixed = ("case_id", "role", "action", "summary", "expected")
    assert [[c[k] for k in fixed] for c in snap["checks"]] == [[c[k] for k in fixed] for c in sample["checks"]]
    assert snap["checks"][0].keys() == sample["checks"][0].keys()


def test_failed_and_skipped_scanners_never_look_clean():
    snap = to_snapshot(report(semgrep=("failed", 0, "timed out"), gitleaks=("skipped", 0, "Docker not installed")))
    assert outcomes(snap) == {"SCAN-gitleaks": "SKIPPED", "SCAN-heimdall-secrets": "HELD", "SCAN-osv": "HELD",
                              "SCAN-semgrep": "INCONCLUSIVE", "SCAN-bandit": "HELD", "SCAN-ai-rules": "HELD"}
    run = snap["run"]
    assert run["held"] + run["violated"] + run["inconclusive"] + run["skipped"] == run["scheduled"] == 6
    assert run["covered_pairs"] == 2  # Secrets and Code each miss a scanner
    warning = next(w for w in snap["warnings"] if "incomplete" in w)
    assert "timed out" in warning and "Docker not installed" in warning


def test_scanners_with_nothing_to_read_are_skipped():
    got = outcomes(to_snapshot(report(python_files=0, osv_scanner=("ran", 0, "no dependency manifests or lockfiles found"))))
    assert [got[k] for k in ("SCAN-bandit", "SCAN-ai-rules", "SCAN-osv")] == ["SKIPPED"] * 3


def test_findings_are_sorted_limited_and_accepted_ones_left_out(monkeypatch):
    monkeypatch.setattr(connector, "MAX_FINDINGS", 2)
    triaged = finding(2, severity="HIGH", triage_verdict="FALSE_POSITIVE", explanation="Detail\n\nTriage: Looks fine")
    snap = to_snapshot(report([finding(1), triaged, finding(3), finding(4, suppression={"reason": "ok"})]))
    assert [f["finding_id"] for f in snap["findings"]] == ["H-2", "H-1"]  # a "false positive" opinion stays listed
    assert [e["excerpt"] for e in snap["findings"][0]["evidence"]] == ["Detail", "Fix", "Looks fine"]
    assert any("2 most severe of 3" in w for w in snap["warnings"]) and any("1 accepted" in w for w in snap["warnings"])
    assert len(set(snap["warnings"])) == len(snap["warnings"])


def test_folders_are_checked_again(tmp_path, monkeypatch):
    allowed, other = tmp_path / "allowed", tmp_path / "other"
    (allowed / "app").mkdir(parents=True)
    other.mkdir()
    (allowed / "link").symlink_to(other)
    monkeypatch.setenv("HEIMDALL_SCAN_ROOTS", str(allowed))
    assert open_source({"type": "FOLDER", "location": str(allowed / "app")}) == str((allowed / "app").resolve())
    for bad in (other, allowed / "link", allowed / ".." / "other", allowed / "gone", Path("/")):
        with pytest.raises(JobError):
            open_source({"type": "FOLDER", "location": str(bad)})


@pytest.mark.parametrize("url", ["git@github.com:a/b", "https://gitlab.com/a/b", "https://user@github.com/a/b",
                                 "https://github.com/a/b?x=1", "https://github.com/a/b/tree/main", "https://github.com/a/.."])
def test_only_plain_github_addresses_are_accepted(url):
    with pytest.raises(JobError):
        open_source({"type": "GITHUB", "location": url})


def job(source):
    return {"job_id": "j", "run_id": "r", "attempt": 1, "lease_token": "t", "source": source,
            "options": {"triage": "none", "model": None}}


def test_a_secret_never_leaves_in_the_result(tmp_path, monkeypatch):
    secret = "Tr0ub4dor&3-xyzzy"
    (tmp_path / "app.py").write_text(f'db_password = "{secret}"\n', encoding="utf-8")
    monkeypatch.setenv("HEIMDALL_SCAN_ROOTS", str(tmp_path))
    monkeypatch.setattr("heimdall.code.scanners.docker_binary", lambda: None)
    monkeypatch.setattr("heimdall.code.scanners.shutil.which", lambda name: None)
    phases = []
    out = run_job(job({"type": "FOLDER", "location": str(tmp_path)}), lambda *event: phases.append(event[0]))
    assert out["type"] == "SCAN_FINISHED" and out["snapshot"]["findings"]
    assert secret not in json.dumps(out)
    assert phases == ["SCAN"] * 6 + ["REPORT"]
    assert outcomes(out["snapshot"])["SCAN-semgrep"] == "SKIPPED"  # Docker is off


def test_a_failed_download_gives_a_clear_message(monkeypatch):
    def fail(*a, **k):
        assert k["anonymous"] is True
        raise subprocess.CalledProcessError(128, "git")
    monkeypatch.setattr(connector, "scan", fail)
    out = run_job(job({"type": "GITHUB", "location": "https://github.com/a/b"}), lambda *_: None)
    assert out == {"type": "JOB_FAILED", "error": "The repository could not be downloaded. Check that it is public."}


class FakeApi:
    def __init__(self, events=None):
        self.sent, self.events = [], events

    def post(self, path, body):
        self.sent.append((path, body))
        if path == "/jobs/claim":
            return job({"type": "FOLDER", "location": "/x"})
        if path.endswith("/events") and self.events:
            raise self.events


def test_a_lost_lease_stops_the_scan_and_drops_the_result(monkeypatch):
    monkeypatch.setattr(connector, "run_job", lambda job, progress: progress("SCAN", "x", 0, 6))
    api = FakeApi(LeaseLost())
    assert connector.work_once(api, "w") is True
    assert not any(path.endswith("/finish") for path, _ in api.sent)


def test_a_rejected_result_is_reported_as_failed(monkeypatch):
    monkeypatch.setattr(connector, "run_job", lambda job, progress: {"type": "SCAN_FINISHED"})
    api = FakeApi()
    plain = api.post

    def post(path, body):
        plain(path, body)
        if path.endswith("/finish") and body["outcome"]["type"] == "SCAN_FINISHED":
            raise urllib.error.HTTPError(path, 413, "too large", {}, None)
        return job({"type": "FOLDER", "location": "/x"}) if path == "/jobs/claim" else None
    api.post = post
    connector.work_once(api, "w")
    assert [b["outcome"]["type"] for p, b in api.sent if p.endswith("/finish")] == ["SCAN_FINISHED", "JOB_FAILED"]
