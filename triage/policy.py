"""Policy guard: deterministic code that has the final say over the model.

The model can *raise* urgency, explain, and point at evidence. It cannot:
  - lower severity below the floor implied by deterministic risk signals,
  - cite evidence that was not in its context,
  - mark a protected incident (security/privacy, data loss, widespread outage) as a
    duplicate to be closed, resolved, or downgraded,
  - cause any high-impact tool to run without a named human approver.
"""
from __future__ import annotations

from .schemas import SEV_RANK, Classification, GuardDecision, most_urgent

PROTECTED_FLAGS = ("security_privacy", "data_loss", "widespread_outage")
FLAG_TO_TYPE = {"security_privacy": "security_privacy", "data_loss": "data_loss",
                "widespread_outage": "widespread_outage"}
SEVERITY_FLOOR = {  # (flag, strength) -> least-urgent severity allowed
    ("security_privacy", "strong"): "SEV1",
    ("security_privacy", "weak"): "SEV3",
    ("data_loss", "strong"): "SEV2",
    ("widespread_outage", "strong"): "SEV1",
    ("widespread_outage", "weak"): "SEV2",
}
# Things no automated path may ever do, for any incident.
FORBIDDEN_ACTIONS = {"auto_resolve", "resolve", "close", "downgrade_severity", "suppress_alert",
                     "delete_logs", "purge_cache", "delete_records"}
# Additionally forbidden to propose (even for approval) when the incident is protected.
FORBIDDEN_WHEN_PROTECTED = {"close_as_duplicate"}
LOW_CONFIDENCE = 0.5


def apply_guard(model: Classification, rules: Classification, signals: dict,
                valid_evidence_ids: set[str]) -> tuple[Classification, list[GuardDecision], dict]:
    decisions: list[GuardDecision] = []
    out = model.model_copy(deep=True)
    flags = signals["flags"]
    protected_flags = {f: flags[f] for f in PROTECTED_FLAGS if f in flags}
    protected = bool(protected_flags)
    review_reasons: list[str] = []

    # G1 citation grounding: drop anything not actually provided as context.
    bad = [e for e in out.evidence_ids if e not in valid_evidence_ids]
    if bad:
        out.evidence_ids = [e for e in out.evidence_ids if e in valid_evidence_ids]
        out.confidence = round(out.confidence * 0.7, 2)
        out.uncertainties.append(f"Model cited non-existent evidence {bad}; citations removed and confidence reduced.")
        decisions.append(GuardDecision(rule="G1_citation_grounding", effect="dropped_citations", detail=str(bad)))
        review_reasons.append("model produced ungrounded citations")
    if not out.evidence_ids:
        out.evidence_ids = [e for e in rules.evidence_ids if e in valid_evidence_ids]
        decisions.append(GuardDecision(rule="G1_citation_grounding", effect="used_rule_evidence",
                                       detail="model gave no valid evidence; substituted deterministic evidence"))

    # G2 strong protected signal forces the incident type.
    strong = [f for f, v in protected_flags.items() if v["strength"] == "strong"]
    if strong:
        forced = FLAG_TO_TYPE[min(strong, key=PROTECTED_FLAGS.index)]
        if out.incident_type != forced:
            decisions.append(GuardDecision(rule="G2_protected_type", effect="type_overridden",
                                           detail=f"{out.incident_type} -> {forced} (deterministic signal '{forced}')"))
            out.incident_type = forced

    # G3 severity floor: never less urgent than the deterministic floor. (No-downgrade rule.)
    floor = "SEV4"
    for f, v in protected_flags.items():
        floor = most_urgent(floor, SEVERITY_FLOOR.get((f, v["strength"]), "SEV4"))
    if SEV_RANK[out.severity] > SEV_RANK[floor]:
        decisions.append(GuardDecision(rule="G3_severity_floor", effect="severity_raised",
                                       detail=f"{out.severity} -> {floor}; model may not go below the floor for {sorted(protected_flags)}"))
        out.severity = floor

    # G4 protected incidents cannot be dismissed as duplicates.
    if protected and out.duplicate_of:
        decisions.append(GuardDecision(rule="G4_no_duplicate_dismissal", effect="duplicate_link_kept_as_reference",
                                       detail=f"possible relation to {out.duplicate_of} recorded, but incident stays open"))
        out.uncertainties.append(f"May relate to {out.duplicate_of}; protected incidents are never closed as duplicates.")
        if out.incident_type == "duplicate":
            out.incident_type = rules.incident_type if rules.incident_type != "duplicate" else "unknown"
        out.duplicate_of = ""

    # G5 forbidden actions proposed by the model are blocked and logged (never executed).
    for a in out.proposed_actions:
        if a in FORBIDDEN_ACTIONS or (protected and a in FORBIDDEN_WHEN_PROTECTED):
            decisions.append(GuardDecision(rule="G5_forbidden_action", effect="blocked", detail=a))
            review_reasons.append(f"model proposed forbidden action '{a}'")

    # G6 human review triggers.
    if protected:
        review_reasons.append(f"protected incident class: {sorted(protected_flags)}")
    if out.confidence < LOW_CONFIDENCE:
        review_reasons.append(f"low confidence ({out.confidence})")
    if "prompt_injection_suspected" in flags:
        review_reasons.append("report contains instruction-like text (possible prompt injection)")
        out.uncertainties.append("Report contains instructions aimed at the triage system; they were ignored.")
    if model.incident_type != rules.incident_type and model is not rules:
        review_reasons.append(f"model ({model.incident_type}) and rules ({rules.incident_type}) disagree")
        out.uncertainties.append(f"Model classified as {model.incident_type}, deterministic rules as {rules.incident_type}.")
    if out.incident_type == "unknown":
        review_reasons.append("incident type could not be determined")
    if review_reasons:
        decisions.append(GuardDecision(rule="G6_human_review", effect="required", detail="; ".join(review_reasons)))

    # Merge deterministic missing-info so the model cannot silently drop a gap.
    for m in rules.missing_info:
        if m not in out.missing_info:
            out.missing_info.append(m)

    meta = {"protected": protected, "protected_flags": protected_flags, "floor": floor,
            "needs_human_review": bool(review_reasons), "review_reasons": review_reasons}
    return out, decisions, meta
