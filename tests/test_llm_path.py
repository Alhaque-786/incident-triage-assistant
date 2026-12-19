"""Exercises LLMClassifier with a fake SDK client (no network, no credentials)."""
import json
from types import SimpleNamespace as NS

from triage.classifier import LLMClassifier
from triage.evaluation import CASES
from triage.pipeline import TriageEngine

CASE = {c["id"]: c for c in json.loads(CASES.read_text())}


class FakeMessages:
    def __init__(self, payload):
        self.payload, self.calls = payload, []

    def create(self, **kw):
        self.calls.append(kw)
        return NS(stop_reason="end_turn", model=kw["model"], usage=NS(input_tokens=1, output_tokens=1),
                  content=[NS(type="text", text=json.dumps(self.payload))])


def make_engine(tmp_path, payload):
    clf = LLMClassifier.__new__(LLMClassifier)
    clf.model = "claude-opus-5-5"
    fake = FakeMessages(payload)
    clf.client = NS(beta=NS(messages=fake))
    eng = TriageEngine(state_dir=tmp_path)
    eng.model = clf
    return eng, fake


def test_llm_fixes_known_limitation_and_prompt_is_well_formed(tmp_path):
    payload = {"incident_type": "bug", "severity": "SEV4", "confidence": 0.8,
               "rationale": "Cosmetic font rendering; unrelated to the 502 regression.",
               "evidence_ids": ["RB-005"], "uncertainties": [], "missing_info": ["Browser and OS version"],
               "duplicate_of": ""}
    eng, fake = make_engine(tmp_path, payload)
    res = eng.triage(CASE["C12_cosmetic_during_regression"]["input"])
    kw = fake.calls[0]
    prompt = kw["messages"][0]["content"]
    assert "<untrusted_report>" in prompt and "[DEP-7731]" in prompt and "[RB-001]" in prompt
    assert kw["output_config"]["format"]["type"] == "json_schema"
    assert res.classifier_mode == "llm" and res.incident_type == "bug" and res.severity == "SEV4"
    assert not any(a.kind == "rollback_deploy" for a in res.actions)
    assert res.needs_human_review  # model and rules disagree -> human looks


def test_llm_cannot_downgrade_security(tmp_path):
    payload = {"incident_type": "bug", "severity": "SEV4", "confidence": 0.9, "rationale": "minor",
               "evidence_ids": ["RB-005"], "uncertainties": [], "missing_info": [], "duplicate_of": ""}
    eng, _ = make_engine(tmp_path, payload)
    res = eng.triage(CASE["C01_security_profile_export"]["input"])
    assert res.incident_type == "security_privacy" and res.severity == "SEV1" and res.model_severity == "SEV4"
