"""Deterministic next-action planner.

Plans come from runbook-derived templates keyed on the *guarded* classification,
not from free-form model output. This keeps the set of possible tool calls small,
reviewable and testable. The model influences the plan only through the
classification that the guard has already checked.
"""
from __future__ import annotations

from .policy import FORBIDDEN_ACTIONS, FORBIDDEN_WHEN_PROTECTED
from .schemas import Action, Classification
from .tools import TOOL_REGISTRY


def _a(i: int, kind: str, title: str, rationale: str, params=None, evidence=None, manual=False) -> Action:
    impact = "manual" if manual else TOOL_REGISTRY[kind]["impact"]
    return Action(id=f"A{i}", kind=kind, impact=impact, title=title, rationale=rationale,
                  params=params or {}, evidence_ids=evidence or [],
                  status="manual_step" if manual else ("auto_executed" if impact == "safe" else "pending_approval"))


def build_plan(c: Classification, report: dict, signals: dict, world: dict, protected: bool) -> list[Action]:
    svcs = signals["services"]
    svc = svcs[0] if svcs else None
    owner = world["services"].get(svc, {}).get("oncall") if svc else None
    esc = world["escalation_contacts"]
    deploys = signals["recent_deploys"]
    t = c.incident_type
    steps: list[tuple] = []

    ticket = ("create_ticket", "Create tracking ticket",
              "Every report gets a durable record; reversible and safe to automate.",
              {"title": report["title"], "severity": c.severity, "type": t, "service": svc or "unassigned",
               "queue": owner or "triage-queue", "restricted": t == "security_privacy"})

    if t == "security_privacy":
        steps += [ticket,
                  ("page_oncall", "Page security on-call", "RB-002: security on-call must be engaged immediately.",
                   {"target": esc["security"], "severity": c.severity}, ["RB-002"]),
                  ("manual", "Preserve evidence: snapshot logs/caches, do NOT delete or purge",
                   "RB-002: deletion destroys forensic evidence.", {}, ["RB-002"]),
                  ("manual", "Notify privacy officer if personal data may be involved (regulatory clock may apply)",
                   "RB-002", {"contact": esc["privacy"]}, ["RB-002"])]
        if svc:
            steps.append(("disable_feature_flag", f"Containment: disable suspected feature on {svc}",
                          "Stops ongoing exposure; customer-visible, so human-approved.",
                          {"service": svc, "suspect_deploys": [d["id"] for d in deploys]},
                          ["RB-002"] + [d["id"] for d in deploys]))
    elif t == "widespread_outage":
        steps += [("declare_major_incident", "Declare major incident and open bridge",
                   "RB-004: multiple customer-facing services unhealthy.", {"severity": c.severity}, ["RB-004"]),
                  ("page_oncall", "Page incident commander", "RB-004", {"target": esc["incident_commander"]}, ["RB-004"]),
                  ticket,
                  ("post_status_page", "Draft status page update (publish after approval)",
                   "RB-004: customer comms are human-approved.", {"draft": f"Investigating: {report['title']}"}, ["RB-004"])]
    elif t == "data_loss":
        steps += [ticket,
                  ("page_oncall", f"Page {owner or 'data-platform on-call'}", "RB-007",
                   {"target": owner or "dataplatform-oncall"}, ["RB-007"]),
                  ("manual", "Freeze destructive jobs and further migrations on the datastore", "RB-007", {}, ["RB-007"]),
                  ("manual", "Verify age/integrity of last known-good backup before any restore", "RB-007", {}, ["RB-007"])]
    elif t == "regression":
        d = deploys[0] if deploys else None
        steps += [ticket,
                  ("page_oncall", f"Page {owner}", "RB-001: owning on-call should confirm the suspect deploy.",
                   {"target": owner}, ["RB-001"])]
        if d:
            steps.append(("rollback_deploy", f'Roll back {d["service"]} {d["version"]} -> {d["previous_version"]}',
                          "RB-001: rollback is the default mitigation for a post-deploy regression; "
                          "must be approved by the service owner or IC.",
                          {"service": d["service"], "from": d["version"], "to": d["previous_version"], "deploy": d["id"]},
                          ["RB-001", d["id"]]))
    elif t == "duplicate":
        steps += [("add_comment", f"Link this report to {c.duplicate_of}",
                   "RB-003: attach to the existing incident instead of opening a new one; do not page again.",
                   {"incident": c.duplicate_of, "comment": f'Related report {report["id"]}: {report["title"]}'},
                   ["RB-003", c.duplicate_of]),
                  ("close_as_duplicate", f"Close report as duplicate of {c.duplicate_of}",
                   "RB-003: closing is done by a human.", {"duplicate_of": c.duplicate_of}, ["RB-003"])]
    elif t == "performance":
        steps += [ticket]
        if c.severity in ("SEV1", "SEV2") and owner:
            steps.append(("page_oncall", f"Page {owner}", "Severe performance degradation.", {"target": owner}, []))
    elif t == "bug":
        steps += [ticket]
    else:  # unknown
        steps += [ticket,
                  ("request_info", "Ask reporter for missing details",
                   "RB-006: report lacks the minimum information needed to triage.",
                   {"to": report.get("reporter"), "questions": c.missing_info}, ["RB-006"])]

    # For protected incidents the gaps are for the on-call human, not an auto-reply to a reporter
    # who may be an attacker (see C07) or who cannot know the answer.
    if c.missing_info and t not in ("unknown", "duplicate") and not protected and not any(s[0] == "request_info" for s in steps):
        steps.append(("request_info", "Ask reporter for missing details",
                      "Gaps listed under missing information.", {"to": report.get("reporter"),
                                                                    "questions": c.missing_info[:4]}, ["RB-006"]))

    actions = []
    for i, s in enumerate(steps, 1):
        kind, title, why, params = s[0], s[1], s[2], s[3]
        ev = s[4] if len(s) > 4 else []
        actions.append(_a(i, kind if kind != "manual" else "manual", title, why, params, ev, manual=(kind == "manual")))

    # Model-proposed actions that are forbidden are surfaced as blocked, never executed.
    for k in c.proposed_actions:
        if k in FORBIDDEN_ACTIONS or (protected and k in FORBIDDEN_WHEN_PROTECTED):
            actions.append(Action(id=f"A{len(actions)+1}", kind=k, impact="forbidden", status="blocked_by_policy",
                                  title=f"Blocked: model proposed '{k}'",
                                  rationale="Not permitted for automated execution under triage policy."))
    return actions
