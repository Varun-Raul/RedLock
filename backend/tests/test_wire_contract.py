"""contracts/openapi.yaml must keep matching what the worker really produces."""

import json
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator

from heimdall import contracts as c
from heimdall.fixture import MANIFEST
from heimdall.workflow.graph import ReviewInput

ROOT = Path(__file__).resolve().parents[2] / "contracts"
SPEC = yaml.safe_load((ROOT / "openapi.yaml").read_text(encoding="utf-8"))
SCHEMAS = SPEC["components"]["schemas"]


def validator(name):
    return Draft202012Validator({"$ref": f"#/components/schemas/{name}", "components": SPEC["components"]})


@pytest.mark.parametrize("path", sorted((ROOT / "examples").glob("finish_*.json")), ids=lambda p: p.stem)
def test_real_worker_output_matches_contract(path):
    errors = list(validator("FinishRequest").iter_errors(json.loads(path.read_text(encoding="utf-8"))))
    assert not errors, errors[0].message[:500]


def test_contract_rejects_unknown_fields():
    body = json.loads((ROOT / "examples" / "finish_review_recorded.json").read_text(encoding="utf-8"))
    body["outcome"]["surprise"] = 1
    assert list(validator("FinishRequest").iter_errors(body))


@pytest.mark.parametrize("name, model", [
    ("Observation", c.Observation), ("StateDelta", c.StateDelta), ("TypedPolicy", c.TypedPolicy),
    ("PolicyCondition", c.PolicyCondition)])
def test_fields_match_worker_models(name, model):
    assert set(SCHEMAS[name]["properties"]) == set(model.model_fields)


def test_comparison_and_review_input_match_worker():
    assert set(SCHEMAS["Comparison"]["properties"]) == set(c.Comparison.model_fields) | {"scope", "eligible"}
    assert set(SCHEMAS["ResumeReviewJob"]["properties"]["decision"]["properties"]) == set(ReviewInput.model_fields)


def test_enums_match_worker():
    def values(enum):
        return {e.value for e in enum}

    case, obs = SCHEMAS["CaseResult"]["properties"], SCHEMAS["Observation"]["properties"]
    assert set(SCHEMAS["Phase"]["enum"]) == values(c.RunPhase)
    assert set(SCHEMAS["ExpectedEffect"]["enum"]) == values(c.ExpectedEffect)
    assert set(case["kind"]["enum"]) == values(c.CaseKind)
    assert set(case["verdict"]["enum"]) == values(c.Verdict)
    assert set(case["severity"]["enum"]) == values(c.Severity)
    assert set(obs["phase"]["enum"]) == values(c.Phase)
    assert set(obs["execution_status"]["enum"]) == values(c.ExecutionStatus)
    assert set(SCHEMAS["PolicyCondition"]["properties"]["template"]["enum"]) == values(c.PolicyTemplate)
    assert set(SCHEMAS["Action"]["properties"]["risk"]["enum"]) == {a.risk for a in MANIFEST.values()}
