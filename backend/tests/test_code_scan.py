import json
from pathlib import Path

import pytest

from heimdall.code import scan, write_reports
from heimdall.code.ai_rules import scan_source
from heimdall.code.scanners import parse_gitleaks, parse_semgrep
from heimdall.code.standards import cvss_score, owasp_for, severity_for
from heimdall.code.triage import Triage
from heimdall.contracts import TriageVerdict
from heimdall.llm import StubModel

FAKE_KEY = "sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ012345"

APP = '''import sqlite3, subprocess, pickle, hashlib, yaml
from flask import Flask, request
app = Flask(__name__)
DB_PASSWORD = "SuperSecret123!"

@app.route("/user")
def user():
    name = request.args["name"]
    conn = sqlite3.connect("app.db")
    return conn.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall()

@app.route("/ping")
def ping():
    return subprocess.check_output("ping -c 1 " + request.args["host"], shell=True)

def load(blob):
    return pickle.loads(blob)

def digest(data):
    return hashlib.md5(data).hexdigest()
'''

AGENT = f'''import subprocess
from langchain_openai import ChatOpenAI
from langchain_core.messages import SystemMessage
from langchain_core.tools import tool

OPENAI_API_KEY = "{FAKE_KEY}"
llm = ChatOpenAI(api_key=OPENAI_API_KEY)

def calculator(question, user_name):
    prompt = [SystemMessage(f"You help {{user_name}}. Only do math."), question]
    answer = llm.invoke(prompt)
    code = answer.content
    return eval(code)

@tool
def run_shell(cmd: str) -> str:
    """Run a shell command for the user."""
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout

def safe(question):
    answer = llm.invoke(question)
    return answer.content.strip()
'''


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "app.py").write_text(APP)
    (tmp_path / "agent.py").write_text(AGENT)
    (tmp_path / ".env").write_text(f"OPENAI_API_KEY={FAKE_KEY}\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.py").write_text("eval(input())")  # vendored: must be skipped
    return tmp_path


def _by(result, **kw):
    return [f for f in result.findings if all(getattr(f, k) == v for k, v in kw.items())]


def test_standards_mapping_and_cvss_bands():
    assert owasp_for("CWE-89") == ["A03:2021"] and owasp_for("CWE-798") == ["A07:2021"]
    assert owasp_for("CWE-918") == ["A10:2021"] and owasp_for("CWE-99999") == []
    assert cvss_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert [severity_for(s).value for s in (9.8, 7.5, 5.3, 3.7, 0)] == ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


def test_ai_rules_find_llm_sinks_tools_and_dynamic_system_prompt():
    hits = {(h.rule_id, h.cwe, h.owasp_llm) for h in scan_source(AGENT)}
    assert ("AI001-llm-output-to-sink", "CWE-95", "LLM05") in hits  # eval(answer.content)
    assert ("AI002-tool-high-impact", "CWE-250", "LLM06") in hits  # @tool running a shell
    assert ("AI003-dynamic-system-prompt", "CWE-1427", "LLM01") in hits
    lines = [h.line for h in scan_source(AGENT) if h.rule_id.startswith("AI001")]
    assert lines == [13]  # only the eval, not the safe .strip() function


def test_scan_finds_classic_and_ai_issues_with_standards(repo):
    result = scan(str(repo))
    tools = {t.name: t for t in result.tools}
    assert tools["bandit"].status == "ran" and tools["heimdall_ai_rules"].status == "ran"
    assert tools["semgrep"].status in ("ran", "skipped", "failed")
    cwes = {f.cwe_id for f in result.findings}
    assert {"CWE-89", "CWE-78", "CWE-502", "CWE-798", "CWE-95", "CWE-250", "CWE-1427"} <= cwes
    assert not any(f.file_path.startswith("node_modules") for f in result.findings)
    sqli = _by(result, cwe_id="CWE-89")[0]
    assert sqli.owasp_top10 == ["A03:2021"]
    # the winning tool's own rating caps the pre-triage score: HIGH/ERROR -> 9.1, MEDIUM/WARNING -> 6.5
    assert sqli.source == ("semgrep" if tools["semgrep"].status == "ran" else "bandit")
    assert sqli.cvss_score in (9.1, 6.5) and sqli.severity.value in ("CRITICAL", "MEDIUM")
    assert sqli.cvss_basis == "default_for_cwe" and sqli.proof_tier.value == "HYPOTHESIS"
    secret_files = {f.file_path for f in _by(result, cwe_id="CWE-798")}
    assert {".env", "agent.py"} <= secret_files
    assert result.inventory["python_files"] == 2


def test_dedupe_merges_same_issue_from_two_tools(repo):
    result = scan(str(repo))
    eval_findings = [f for f in result.findings if f.file_path == "agent.py" and f.cwe_id == "CWE-95"]
    assert len(eval_findings) == 1  # bandit B307 and AI001 merged
    assert "Also reported by" in eval_findings[0].explanation


def test_reports_are_valid_and_never_contain_secret_values(repo, tmp_path):
    result = scan(str(repo))
    paths = write_reports(result, tmp_path / "out")
    for kind, p in paths.items():
        if kind == "pdf":
            continue  # binary; covered by test_pdf_report_has_all_sections_and_no_secrets
        text = p.read_text(encoding="utf-8")
        assert FAKE_KEY not in text and "SuperSecret123!" not in text
    sarif = json.loads(paths["sarif"].read_text())
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["tool"]["driver"]["name"] == "Heimdall"
    res = sarif["runs"][0]["results"]
    assert res and all(r["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1 for r in res)
    rule = sarif["runs"][0]["tool"]["driver"]["rules"][0]
    assert "security-severity" in rule["properties"] and any(t.startswith("CWE-") for t in rule["properties"]["tags"])
    md = paths["md"].read_text(encoding="utf-8")
    assert "OWASP LLM Top 10 (2025)" in md and "No code left this machine" in md


def test_triage_through_privacy_gate_masks_secrets_and_is_fail_closed(repo):
    seen = []

    def responder(user):
        seen.append(user)
        if "eval" in user:
            return Triage(verdict="TRUE_POSITIVE", confidence=9, explanation="model output is evaluated",
                          fix_hint="parse numbers instead", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H")
        return Triage(verdict="FALSE_POSITIVE", confidence=5, explanation="probably fine", fix_hint="")

    result = scan(str(repo), triage_model=StubModel({Triage: responder}, name="stub-triage"), triage_limit=50)
    assert all(FAKE_KEY not in u and "SuperSecret123!" not in u for u in seen)
    assert result.privacy["known_secrets_in_payloads"] == 0 and result.privacy["audit_chain_valid"]
    verdicts = {f.triage_verdict for f in result.findings}
    assert TriageVerdict.FALSE_POSITIVE not in verdicts  # low-confidence dismissals become UNCERTAIN
    assert TriageVerdict.PRIVACY_BLOCKED in verdicts  # .env is never disclosed
    ev = next(f for f in result.findings if f.cwe_id == "CWE-95")
    assert ev.triage_verdict is TriageVerdict.TRUE_POSITIVE and ev.cvss_basis == "triaged" and ev.cvss_score == 8.8
    assert result.privacy["lines_disclosed"] <= result.inventory["python_lines"]


def test_scanner_low_rating_is_not_inflated_by_cwe_default(repo):
    result = scan(str(repo))
    md5 = next(f for f in result.findings if f.cwe_id == "CWE-327")  # bandit rates weak hash per its own scale
    assert md5.cvss_score <= 7.5
    assert not any(f.line_range.start == 1 and f.severity.value == "CRITICAL" for f in result.findings), \
        "bare import lines must not be reported as critical"


def test_secret_scanner_ignores_enum_constants_but_keeps_real_values(tmp_path):
    from heimdall.code.scanners import run_builtin_secrets

    (tmp_path / "enums.py").write_text('FALSE_AUTHORITY = "FALSE_AUTHORITY"\nAUTH_MODE = "OAUTH_PKCE"\n'
                                       'auth_header = "auth_header"\n')
    (tmp_path / "conf.py").write_text('db_password = "hunter2-prod-2024"\n')
    _, hits = run_builtin_secrets(tmp_path)
    assert [(h.file_path, h.line) for h in hits] == [("conf.py", 1)]


def test_tool_medium_rating_caps_cwe_worst_case():
    from heimdall.code.scan import initial_vector
    from heimdall.code.scanners import RawHit

    sql = dict(source="bandit", rule_id="B608", file_path="a.py", line=1, end_line=1, cwe="CWE-89", title="t",
               detail="d", confidence=4)
    assert cvss_score(initial_vector(RawHit(**sql, tool_severity="MEDIUM"))) == 6.5
    assert cvss_score(initial_vector(RawHit(**sql, tool_severity="HIGH"))) == 9.1
    assert cvss_score(initial_vector(RawHit(**sql))) == 9.1  # unrated tools keep the CWE default


def test_failed_docker_tool_is_reported_failed_not_clean(tmp_path, monkeypatch):
    """Regression: an image that cannot be pulled printed nothing and was reported as 'ran, 0 findings'."""
    import subprocess as sp

    from heimdall.code import scanners

    monkeypatch.setattr(scanners, "_runner", lambda *a: (["docker", "run", "img"], "docker"))
    fail = sp.CompletedProcess([], 125, stdout="", stderr="docker: error getting credentials")
    monkeypatch.setattr(scanners.subprocess, "run", lambda *a, **k: fail)
    for runner in (scanners.run_semgrep, scanners.run_gitleaks):
        tool, hits = runner(tmp_path)
        assert tool.status == "failed" and "credentials" in tool.note and hits == []
    ok = sp.CompletedProcess([], 1, stdout='{"results": []}', stderr="")
    monkeypatch.setattr(scanners.subprocess, "run", lambda *a, **k: ok)
    assert scanners.run_semgrep(tmp_path)[0].status == "ran"


def test_triage_cannot_raise_score_above_cwe_worst_case():
    from heimdall.code.triage import apply_triage
    from heimdall.contracts import CodeFinding, LineRange

    base = dict(finding_id="x", source="semgrep", file_path="a.py", line_range=LineRange(start=1, end=1),
                confidence=6, title="t", explanation="e", fix_hint="f")
    sqli = CodeFinding(**base, cwe_id="CWE-89", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                       cvss_score=6.5)
    inflated = Triage(verdict="TRUE_POSITIVE", confidence=9, explanation="x", fix_hint="y",
                      cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")  # 10.0
    assert apply_triage(sqli, inflated, False).cvss_score == 9.1  # clamped to the CWE-89 worst case
    practice = CodeFinding(**base, cwe_id="CWE-668", cvss_vector=None)
    assert apply_triage(practice, inflated, False).cvss_score == 5.3  # "not recommended" cannot become 9.8
    lower = Triage(verdict="TRUE_POSITIVE", confidence=8, explanation="x", fix_hint="y",
                   cvss_vector="CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N")
    assert apply_triage(sqli, lower, False).cvss_score < 6.5  # lowering is always allowed


def test_pdf_report_has_all_sections_and_no_secrets(repo, tmp_path):
    pypdf = pytest.importorskip("pypdf")
    from heimdall.code.bench import Score

    card = [Score("baseline", ["bandit"], 9, 12, 7, 7, 2, 0, 0.583, 0.778, 0.778, 0.667,
                  {"classic": "5/7", "ai_agent": "2/5"})]
    paths = write_reports(scan(str(repo)), tmp_path / "out", scorecard=card, bench_name="seeded")
    text = "\n".join(p.extract_text() for p in pypdf.PdfReader(paths["pdf"]).pages)
    for section in ("Executive summary", "Scope and methodology", "Findings summary", "Detailed findings",
                    "Standards coverage", "Privacy receipt", "Benchmark scorecard", "NIST SSDF", "Limitations"):
        assert section in text
    assert FAKE_KEY not in text and "SuperSecret123!" not in text
    assert "CWE-89" in text and "A03:2021" in text and "LLM05" in text


OSV_SAMPLE = {"results": [{"source": {"path": "/src/requirements.txt", "type": "lockfile"}, "packages": [
    {"package": {"name": "jinja2", "version": "2.10", "ecosystem": "PyPI"},
     "vulnerabilities": [{"id": "GHSA-462w-v97r-4m45", "aliases": ["CVE-2019-10906"],
                          "summary": "Jinja2 sandbox escape via string formatting",
                          "affected": [{"package": {"name": "Jinja2", "ecosystem": "PyPI"},
                                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"},
                                                                                   {"fixed": "2.10.1"}]}]}]}],
     "groups": [{"ids": ["GHSA-462w-v97r-4m45"], "aliases": ["CVE-2019-10906", "GHSA-462w-v97r-4m45"],
                 "max_severity": "8.6"}]},
    {"package": {"name": "langchain", "version": "0.0.200", "ecosystem": "PyPI"},
     "vulnerabilities": [{"id": "PYSEC-2023-1", "aliases": [], "details": "Code injection.\nMore.", "affected": []}],
     "groups": [{"ids": ["PYSEC-2023-1"], "aliases": [], "max_severity": ""}]},
]}]}


def test_osv_parser_maps_advisories_to_findings(tmp_path):
    from heimdall.code.scanners import parse_osv

    (tmp_path / "requirements.txt").write_text("flask>=1.0\njinja2==2.10\nlangchain>=0.0.100\n")
    hits = parse_osv(OSV_SAMPLE, tmp_path, strip_prefix="/src/")
    jinja, lc = hits
    assert (jinja.file_path, jinja.line, jinja.cwe, jinja.rule_id) == ("requirements.txt", 2, "CWE-1395", "CVE-2019-10906")
    assert jinja.advisory_score == 8.6 and "2.10.1" in jinja.fix and jinja.owasp_llm is None
    assert "1 known advisory" in jinja.detail and "sandbox escape" in jinja.detail
    assert lc.owasp_llm == "LLM03" and lc.advisory_score is None and "not pinned" in lc.detail
    assert "No fixed version" in lc.fix


def test_one_finding_per_package_and_adjacent_packages_are_not_merged(tmp_path):
    from heimdall.code.scan import dedupe
    from heimdall.code.scanners import parse_osv

    sample = {"results": [{"source": {"path": "/src/requirements.txt"}, "packages": [
        {"package": {"name": "jinja2", "version": "2.10"}, "vulnerabilities": [],
         "groups": [{"ids": [f"GHSA-{i}"], "aliases": [f"CVE-2020-{i}"], "max_severity": str(5 + i)} for i in range(3)]},
        {"package": {"name": "requests", "version": "2.19.0"}, "vulnerabilities": [],
         "groups": [{"ids": ["GHSA-r"], "aliases": ["CVE-2018-18074"], "max_severity": "7.5"}]},
    ]}]}
    (tmp_path / "requirements.txt").write_text("jinja2==2.10\nrequests==2.19.0\n")
    hits = parse_osv(sample, tmp_path, strip_prefix="/src/")
    assert [(h.rule_id, h.advisory_score) for h in hits] == [("CVE-2020-2", 7.0), ("CVE-2018-18074", 7.5)]
    assert "3 known advisories" in hits[0].detail
    assert len(dedupe(hits)) == 2  # lines 1 and 2, same CWE, but different packages


def test_unversioned_requirements_are_counted_not_treated_as_clean(tmp_path):
    from heimdall.code.scanners import count_unversioned_requirements

    (tmp_path / "requirements.txt").write_text("Flask\nrequests==2.32.3\nPyJWT>=2.0\n# comment\n-r dev.txt\n"
                                               "jsonschema  # no version\nuvicorn[standard]\n")
    (tmp_path / "requirements-dev.txt").write_text("pytest\n")
    assert count_unversioned_requirements(tmp_path) == 4  # Flask, jsonschema, uvicorn[standard], pytest


def test_dependency_findings_use_advisory_score_and_skip_triage(tmp_path):
    from heimdall.code.scan import normalise
    from heimdall.code.scanners import parse_osv
    from heimdall.code.triage import triage_findings

    (tmp_path / "requirements.txt").write_text("jinja2==2.10\nlangchain>=0.0.100\n")
    jinja, lc = (normalise(h, []) for h in parse_osv(OSV_SAMPLE, tmp_path, strip_prefix="/src/"))
    assert jinja.owasp_top10 == ["A06:2021"] and jinja.cvss_basis == "advisory" and jinja.cvss_score == 8.6
    assert jinja.severity.value == "HIGH" and jinja.cvss_vector is None
    assert lc.cvss_basis == "default_for_cwe" and lc.cvss_score == 6.5 and lc.owasp_llm == ["LLM03"]

    class NeverCalled:
        name = "x"

        def invoke_structured(self, *a):
            raise AssertionError("dependency advisories must not be sent to triage")

    from heimdall.llm import GuardedLLM
    from heimdall.privacy import AuditLog, PrivacyGate
    out = triage_findings([jinja, lc], GuardedLLM(NeverCalled(), PrivacyGate(tmp_path), AuditLog(), run_id="r"))
    assert all(f.triage_verdict is TriageVerdict.NOT_TRIAGED for f in out)


def test_semgrep_and_gitleaks_parsers(tmp_path):
    sem = {"results": [{"check_id": "python.lang.security.audit.formatted-sql-query", "path": "/src/app.py",
                        "start": {"line": 10}, "end": {"line": 10},
                        "extra": {"message": "Detected possible SQL injection. Use params.",
                                  "metadata": {"cwe": ["CWE-89: Improper Neutralization"], "confidence": "HIGH"}}}]}
    sem["results"][0]["extra"]["severity"] = "WARNING"
    h = parse_semgrep(sem, tmp_path, strip_prefix="/src/")[0]
    assert (h.file_path, h.line, h.cwe, h.confidence, h.tool_severity) == ("app.py", 10, "CWE-89", 8, "MEDIUM")
    leaks = [{"RuleID": "openai-api-key", "File": "/repo/agent.py", "StartLine": 6, "EndLine": 6,
              "Description": "OpenAI API Key", "Secret": "REDACTED"}]
    g = parse_gitleaks(leaks, tmp_path, strip_prefix="/repo/")[0]
    assert (g.file_path, g.line, g.cwe) == ("agent.py", 6, "CWE-798") and g.secret_value is None
