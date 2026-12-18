import json
from datetime import date

import pytest

from heimdall.code import scan, write_reports
from heimdall.code.baseline import gate_failures, load_ignore, resolve_ignore_file

FAST = ["bandit", "heimdall_secrets", "heimdall_ai_rules"]
TODAY = date(2026, 12, 18)

APP = '''import subprocess, pickle, hashlib
from flask import Flask, request
app = Flask(__name__)

def ping():
    return subprocess.check_output("ping " + request.args["h"], shell=True)

def load(blob):
    return pickle.loads(blob)

def digest(data):
    return hashlib.md5(data).hexdigest()
'''


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text(APP)
    (root / "tests").mkdir()
    (root / "tests" / "test_keys.py").write_text('db_password = "hunter2-test-only"\n')
    return root


def _scan(root, **kw):
    return scan(str(root), tools=FAST, today=TODAY, **kw)


def _by_cwe(result, cwe):
    return [f for f in result.findings if f.cwe_id == cwe]


def test_fingerprints_survive_line_shifts_and_differ_per_finding(repo):
    before = {f.cwe_id: f.fingerprint for f in _scan(repo).findings}
    (repo / "app.py").write_text("# header\n# more header\n\n" + APP)  # every line moves down by 3
    after = {f.cwe_id: f.fingerprint for f in _scan(repo).findings}
    assert before == after and len(set(before.values())) == len(before)


def test_baseline_marks_new_unchanged_and_fixed(repo, tmp_path):
    first = _scan(repo)
    base = write_reports(first, tmp_path / "base", pdf=False)["json"]
    # fix the pickle issue, introduce an eval
    (repo / "app.py").write_text(APP.replace("pickle.loads(blob)", "json.loads(blob)")
                                 + "\ndef calc(expr):\n    return eval(expr)\n")
    second = _scan(repo, baseline=base)
    assert second.baseline["new"] >= 1 and second.baseline["unchanged"] >= 2
    assert [x["cwe_id"] for x in second.baseline["fixed"]] == ["CWE-502"]
    new = [f for f in second.findings if f.baseline_state == "new"]
    assert any("eval" in f.title.lower() or f.cwe_id in ("CWE-78", "CWE-95") for f in new)
    assert all(f.baseline_state == "unchanged" for f in _by_cwe(second, "CWE-327"))


def test_fail_on_new_only_counts_new_unsuppressed_findings(repo, tmp_path):
    first = _scan(repo)
    assert gate_failures(first.findings, "HIGH")  # no baseline: everything counts as new
    base = write_reports(first, tmp_path / "base", pdf=False)["json"]
    assert gate_failures(_scan(repo, baseline=base).findings, "LOW") == []  # nothing changed


def _ignore(tmp_path, body):
    p = tmp_path / "ignore.yml"
    p.write_text(body)
    return p


def test_suppression_by_path_glob_and_by_fingerprint(repo, tmp_path):
    md5 = _by_cwe(_scan(repo), "CWE-327")[0].fingerprint
    ignore = _ignore(tmp_path, f"""version: 1
ignore:
  - path: "tests/**"
    cwe: CWE-798
    reason: Fake credentials used only by unit tests
    expires: 2027-06-30
    owner: alice
  - fingerprint: {md5}
    reason: MD5 used for cache keys, not security
    expires: 2027-01-31
""")
    result = _scan(repo, ignore_file=ignore)
    suppressed = {f.cwe_id for f in result.findings if f.suppressed}
    # the rule says CWE-798; bandit labels the same credential CWE-259 - family matching covers both
    assert "CWE-327" in suppressed and suppressed & {"CWE-798", "CWE-259"}
    assert result.suppressions["applied"] >= 2 and not result.suppressions["invalid"]
    secret = next(f for f in result.findings if f.cwe_id in ("CWE-798", "CWE-259"))
    assert secret.suppression["owner"] == "alice" and "tests/**" in secret.suppression["matched_by"]


def test_expired_and_incomplete_entries_are_not_applied_but_reported(repo, tmp_path):
    ignore = _ignore(tmp_path, """ignore:
  - path: "**"
    reason: Everything is fine
    expires: 2026-01-01
  - path: "app.py"
    expires: 2027-01-01
  - path: "app.py"
    reason: no expiry given
  - reason: matches nothing specific
    expires: 2027-01-01
""")
    rules, report = load_ignore(ignore, TODAY)
    assert rules == [] and len(report.expired) == 1 and len(report.invalid) == 3
    result = _scan(repo, ignore_file=ignore)
    assert not any(f.suppressed for f in result.findings)


def test_cloned_repo_cannot_silence_itself(tmp_path):
    (tmp_path / ".heimdall-ignore.yml").write_text("ignore: []\n")
    path, note = resolve_ignore_file(tmp_path, is_remote=True, explicit=None, trust_repo_ignore=False)
    assert path is None and "NOT applied" in note
    assert resolve_ignore_file(tmp_path, True, None, True)[0] is not None
    assert resolve_ignore_file(tmp_path, False, None, False)[0] is not None  # local folder: your own file
    explicit = tmp_path / "mine.yml"
    assert resolve_ignore_file(tmp_path, True, explicit, False) == (explicit, "")


def test_reports_list_suppressed_findings_and_baseline_in_sarif(repo, tmp_path):
    first = _scan(repo)
    base = write_reports(first, tmp_path / "base", pdf=False)["json"]
    ignore = _ignore(tmp_path, 'ignore:\n  - path: "tests/**"\n    reason: test fixtures\n    expires: 2027-06-30\n')
    result = _scan(repo, ignore_file=ignore, baseline=base)
    paths = write_reports(result, tmp_path / "out")
    md = paths["md"].read_text(encoding="utf-8")
    assert "Accepted risks (suppressions)" in md and "test fixtures" in md and "Changes since baseline" in md
    sarif = json.loads(paths["sarif"].read_text())
    results = sarif["runs"][0]["results"]
    assert all("heimdallFingerprint/v1" in r["partialFingerprints"] for r in results)
    assert {r.get("baselineState") for r in results} == {"unchanged"}
    sup = [r for r in results if r.get("suppressions")]
    assert sup and sup[0]["suppressions"][0]["status"] == "accepted"
    data = json.loads(paths["json"].read_text())
    assert data["summary"].get("HIGH", 0) + data["summary"].get("CRITICAL", 0) >= 1
    assert "hunter2-test-only" not in paths["md"].read_text(encoding="utf-8")


def test_old_baseline_without_fingerprints_is_rejected(repo, tmp_path):
    old = tmp_path / "old.json"
    old.write_text(json.dumps({"findings": [{"finding_id": "H-1", "title": "x"}]}))
    with pytest.raises(ValueError, match="no fingerprints"):
        _scan(repo, baseline=old)
