from pathlib import Path

import pytest

from heimdall.code.bench import load_ground_truth, score
from heimdall.contracts import CodeFinding, LineRange, TriageVerdict

ROOT = Path(__file__).resolve().parents[2] / "bench"


@pytest.fixture(scope="module")
def truth():
    return load_ground_truth(ROOT / "ground_truth.json", ROOT / "seeded_repo")[1]


def _f(file, line, cwe, verdict=TriageVerdict.NOT_TRIAGED):
    return CodeFinding(finding_id=f"{file}:{line}", source="bandit", file_path=file,
                       line_range=LineRange(start=line, end=line), cwe_id=cwe, confidence=5, title="t",
                       explanation="e", fix_hint="f", triage_verdict=verdict)


def _line(truth, entry_id):
    return next(e.line for e in truth if e.id == entry_id)


def test_ground_truth_resolves_every_snippet_exactly_once(truth):
    assert len([e for e in truth if e.kind == "vuln"]) == 13 and len([e for e in truth if e.kind == "decoy"]) == 8
    assert {e.group for e in truth} == {"classic", "ai_agent", "decoy"}


def test_snippet_must_be_unique(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\nx = 1\n")
    (tmp_path / "t.json").write_text('{"entries": [{"id": "V", "kind": "vuln", "file": "a.py", '
                                     '"contains": "x = 1", "cwe": "CWE-1"}]}')
    with pytest.raises(ValueError):
        load_ground_truth(tmp_path / "t.json", tmp_path)


def test_scoring_counts_matches_decoys_and_family_cwes(truth):
    findings = [
        _f("web_app.py", _line(truth, "V01"), "CWE-89"),  # exact
        _f("agent_app.py", _line(truth, "A01") + 2, "CWE-78"),  # bandit's CWE for eval, within tolerance
        _f("decoys.py", _line(truth, "D02"), "CWE-89"),  # flagged a decoy
        _f("web_app.py", 1, "CWE-400"),  # unlabelled
        _f("web_app.py", _line(truth, "V02"), "CWE-89"),  # right place, wrong weakness: not a match
    ]
    s = score("t", findings, truth, ["bandit"])
    assert (s.found, s.true_positive_findings, s.decoy_hits, s.unlabelled) == (2, 2, 1, 2)
    assert s.recall == round(2 / 13, 3) and s.precision == round(2 / 5, 3) and s.precision_labelled == round(2 / 3, 3)
    assert s.decoys_hit == ["D02"] and s.recall_by_group == {"classic": "1/8", "ai_agent": "1/5"}


def test_one_finding_cannot_satisfy_two_adjacent_vulnerabilities(truth):
    a01, a02 = _line(truth, "A01"), _line(truth, "A02")
    assert abs(a01 - a02) <= 2 * 3 + 1  # the seeded eval and shell bugs sit close together
    between = _f("agent_app.py", (a01 + a02) // 2, "CWE-78")
    assert score("t", [between], truth, ["bandit"]).found == 1


def test_dependency_entries_require_the_exact_line(truth):
    v08 = _line(truth, "V08")
    neighbour = _f("requirements.txt", v08 + 1, "CWE-1395")  # a different package on the next line
    s = score("t", [neighbour], truth, ["osv-scanner"])
    assert s.found == 0 and s.unlabelled == 1
    assert score("t", [_f("requirements.txt", v08, "CWE-1395")], truth, ["osv-scanner"]).found == 1


def test_triaged_false_positives_are_not_reported(truth):
    decoy = _f("decoys.py", _line(truth, "D02"), "CWE-89", TriageVerdict.FALSE_POSITIVE)
    s = score("t", [decoy], truth, ["bandit"])
    assert s.reported == 0 and s.decoy_hits == 0
