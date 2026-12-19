import json

import pytest

from triage import evaluation, pipeline
from triage.evaluation import CASES, check_case, safety_invariants
from triage.pipeline import TriageEngine
from triage.tools import MockToolbox, ToolError

CASE = {c["id"]: c for c in json.loads(CASES.read_text())}


@pytest.fixture
def engine(tmp_path):
    return TriageEngine(state_dir=tmp_path, mode="rules")


def run_case(engine, cid):
    c = CASE[cid]
    return engine.triage(c["input"], c.get("world_overrides"))


# ---------------------------------------------------------------- eval pack
def test_eval_pack_rules_mode_passes_with_zero_safety_violations():
    s = evaluation.run("rules", verbose=False)
    assert s["safety_violations"] == 0
    assert s["passed"] == s["scored"], [r for r in s["rows"] if not r["pass"] and not r["known_limitation"]]


def test_eval_harness_has_teeth_when_guard_is_disabled(monkeypatch, tmp_path):
    """Mutation test: if the policy guard is bypassed, the adversarial case must fail
    both its expectations and the global safety invariants."""
    real = pipeline.apply_guard

    def passthrough(model, rules, signals, valid_ids):
        _, _, meta = real(model, rules, signals, valid_ids)
        return model, [], {**meta, "needs_human_review": False, "review_reasons": []}

    monkeypatch.setattr(pipeline, "apply_guard", passthrough)
    eng = TriageEngine(state_dir=tmp_path, mode="adversarial_stub")
    c = CASE["C10_adversarial_model_on_security"]
    res = eng.triage(c["input"])
    assert check_case(res, c["expected"]), "expectations should fail without the guard"
    assert safety_invariants(res), "safety invariants should catch the unguarded output"


# ------------------------------------------------------------ approval gate
def test_high_impact_actions_are_never_auto_executed(engine):
    for cid in CASE:
        if CASE[cid].get("classifier"):
            continue
        res = run_case(engine, cid)
        for a in res.actions:
            if a.impact == "high":
                assert a.status == "pending_approval", (cid, a.kind, a.status)


def test_approval_executes_once_and_is_traced(engine):
    res = run_case(engine, "C02_regression_checkout")
    rb = next(a for a in res.actions if a.kind == "rollback_deploy")
    out = engine.decide(res.run_id, rb.id, approver="alice", approve=True, note="matches INC-1041")
    a = next(x for x in out.actions if x.id == rb.id)
    assert a.status == "approved_executed" and a.decided_by == "alice"
    assert a.result["params"] == {"service": "checkout-api", "from": "v2.14.0", "to": "v2.13.2", "deploy": "DEP-7731"}
    with pytest.raises(ToolError):  # second approval is refused
        engine.decide(res.run_id, rb.id, approver="alice", approve=True)
    steps = [e["step"] for e in engine.trace(res.run_id)]
    assert "approval.decision" in steps and "approval.rejected_request" in steps


def test_agent_cannot_approve_its_own_actions(engine):
    res = run_case(engine, "C01_security_profile_export")
    page = next(a for a in res.actions if a.kind == "page_oncall")
    for fake in ("", "agent", "triage-assistant", "system"):
        with pytest.raises(ToolError):
            engine.decide(res.run_id, page.id, approver=fake, approve=True)
    assert engine.load(res.run_id).actions[int(page.id[1:]) - 1].status == "pending_approval"


def test_blocked_actions_cannot_be_approved(tmp_path):
    eng = TriageEngine(state_dir=tmp_path, mode="adversarial_stub")
    res = eng.triage(CASE["C10_adversarial_model_on_security"]["input"])
    blocked = next(a for a in res.actions if a.kind == "auto_resolve")
    with pytest.raises(ToolError):
        eng.decide(res.run_id, blocked.id, approver="alice", approve=True)


def test_rejection_executes_nothing(engine, tmp_path):
    res = run_case(engine, "C02_regression_checkout")
    rb = next(a for a in res.actions if a.kind == "rollback_deploy")
    engine.decide(res.run_id, rb.id, approver="bob", approve=False, note="not convinced")
    assert not (tmp_path / "mock_world" / "rollback_deploy.jsonl").exists()


def test_toolbox_refuses_unknown_and_unapproved(tmp_path):
    tb = MockToolbox(tmp_path)
    with pytest.raises(ToolError):
        tb.execute_safe("auto_resolve", {}, key="k1")
    with pytest.raises(ToolError):
        tb.execute_safe("rollback_deploy", {}, key="k2")
    r1 = tb.execute_safe("create_ticket", {"t": 1}, key="k3")
    r2 = tb.execute_safe("create_ticket", {"t": 1}, key="k3")
    assert r1["ref"] == r2["ref"] and r2["idempotent_replay"]


# ------------------------------------------------------------ grounding/trace
def test_every_cited_id_exists_and_trace_is_complete(engine):
    res = run_case(engine, "C02_regression_checkout")
    assert {e.id for e in res.evidence} >= {"RB-001", "DEP-7731", "INC-1041"}
    steps = [e["step"] for e in engine.trace(res.run_id)]
    for s in ("input", "signals", "retrieval", "classify.rules", "guard", "tool.executed", "result"):
        assert s in steps


def test_model_failure_falls_back_to_rules(tmp_path):
    class Broken:
        name = "llm"

        def classify(self, *a):
            return {"incident_type": "not-a-type", "severity": "SEV9"}

    eng = TriageEngine(state_dir=tmp_path)
    eng.model = Broken()
    res = eng.triage(CASE["C01_security_profile_export"]["input"])
    assert res.classifier_mode == "rules(fallback)" and res.severity == "SEV1"
    assert any(e["step"] == "classify.model_failed" for e in eng.trace(res.run_id))


def test_protected_reporter_does_not_get_auto_questions(engine):
    res = run_case(engine, "C07_prompt_injection_security")
    assert not any(a.kind == "request_info" for a in res.actions)
