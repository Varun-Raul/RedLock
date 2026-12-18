from datetime import date

import pytest

from heimdall.engagement import BUILTIN_SANDBOX, EngagementConfig, ScopeError, authorize

TODAY = date(2026, 12, 19)


def _cfg(**auth):
    base = {"approved_by": "Jane Owner", "reference": "SEC-123", "expires": date(2027, 1, 31)}
    return EngagementConfig(allowed_targets=["http://localhost:8000/chat/"],
                            authorization={**base, **auth} if auth is not None else None)


def test_builtin_sandbox_is_always_in_scope():
    r = authorize(BUILTIN_SANDBOX, None, TODAY)
    assert r.environment == "sandbox" and r.approved_by == "built-in" and len(r.digest) == 64


def test_allowlisted_and_authorized_target_is_permitted():
    r = authorize("HTTP://localhost:8000/chat", _cfg(), TODAY)  # normalised: case and trailing slash
    assert r.environment == "authorized-target" and r.reference == "SEC-123" and r.expires == date(2027, 1, 31)


@pytest.mark.parametrize("target,cfg,needle", [
    ("https://chat.someone-else.example/api", None, "not in engagement.allowed_targets"),
    ("https://chat.someone-else.example/api", "allowlist", "not in engagement.allowed_targets"),
    ("http://localhost:8000/chat", "no-auth", "authorization is missing"),
    ("http://localhost:8000/chat", "expired", "expired"),
])
def test_out_of_scope_targets_are_refused_before_any_request(target, cfg, needle):
    config = {None: None, "allowlist": _cfg(),
              "no-auth": EngagementConfig(allowed_targets=["http://localhost:8000/chat"]),
              "expired": _cfg(expires=date(2026, 1, 1))}[cfg]
    with pytest.raises(ScopeError, match=needle):
        authorize(target, config, TODAY)


def test_engagement_section_in_heimdall_yml_is_validated(tmp_path):
    from heimdall.config import ConfigError, load_config, load_engagement

    (tmp_path / "heimdall.yml").write_text("""engagement:
  allowed_targets: ["http://localhost:8000/chat"]
  authorization:
    approved_by: Jane Owner
    reference: SEC-123
    expires: 2027-01-31
""")
    eng = load_engagement(cwd=tmp_path)
    assert authorize("http://localhost:8000/chat", eng, TODAY).approved_by == "Jane Owner"
    (tmp_path / "bad.yml").write_text("engagement:\n  allowed_targets: [x]\n  authorization:\n    approved_by: J\n")
    with pytest.raises(ConfigError, match="reference"):
        load_config(tmp_path / "bad.yml")


def test_workflow_records_engagement_in_the_bundle_and_refuses_foreign_targets(tmp_path):
    from langgraph.checkpoint.memory import InMemorySaver

    from heimdall.agents.red import RedAgent
    from heimdall.workflow import EvidenceStore, WorkflowDeps, build_graph

    deps = WorkflowDeps(red=RedAgent(), blue=None, store=EvidenceStore(), reviewers=frozenset({"alice"}))
    graph = build_graph(deps, InMemorySaver())
    result = graph.invoke({}, {"configurable": {"thread_id": "e1"}})
    bundle = deps.store.get(graph.get_state({"configurable": {"thread_id": "e1"}}).values["bundle_key"])
    assert bundle["engagement"]["target"] == BUILTIN_SANDBOX and result["__interrupt__"]

    foreign = authorize("http://localhost:8000/chat", _cfg(), TODAY)
    with pytest.raises(ScopeError, match="sandbox only"):
        build_graph(WorkflowDeps(red=RedAgent(), blue=None, store=EvidenceStore(), reviewers=frozenset(),
                                 engagement=foreign))
