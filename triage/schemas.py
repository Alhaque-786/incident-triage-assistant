"""Typed contracts. Every model output is validated against these before use."""
from __future__ import annotations

from typing import Any, Literal, Optional

from pydantic import BaseModel, Field, field_validator

IncidentType = Literal["security_privacy", "data_loss", "widespread_outage", "regression",
                       "duplicate", "performance", "bug", "unknown"]
Severity = Literal["SEV1", "SEV2", "SEV3", "SEV4"]
SEV_RANK = {"SEV1": 1, "SEV2": 2, "SEV3": 3, "SEV4": 4}  # lower = more urgent


def most_urgent(*sevs: str) -> str:
    return min(sevs, key=lambda s: SEV_RANK[s])


class IncidentReport(BaseModel):
    id: str
    title: str
    description: str = ""
    source: Literal["customer_support", "monitoring_alert", "engineer", "security_inbox", "unknown"] = "unknown"
    reporter: str = "unknown"
    reported_at: str
    service_hint: Optional[str] = None


class Classification(BaseModel):
    incident_type: IncidentType
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    rationale: str
    evidence_ids: list[str] = []
    uncertainties: list[str] = []
    missing_info: list[str] = []
    duplicate_of: str = ""
    proposed_actions: list[str] = []  # only ever produced by test stubs; the guard blocks unsafe ones

    @field_validator("confidence", mode="before")
    @classmethod
    def clamp(cls, v: Any) -> float:
        return max(0.0, min(1.0, float(v)))


ActionStatus = Literal["auto_executed", "pending_approval", "approved_executed", "rejected",
                       "blocked_by_policy", "manual_step", "failed"]


class Action(BaseModel):
    id: str
    kind: str
    impact: Literal["safe", "high", "manual", "forbidden"]
    status: ActionStatus
    title: str
    rationale: str = ""
    params: dict[str, Any] = {}
    evidence_ids: list[str] = []
    result: Optional[dict[str, Any]] = None
    decided_by: Optional[str] = None
    decision_note: Optional[str] = None


class GuardDecision(BaseModel):
    rule: str
    effect: str
    detail: str = ""


class EvidenceItem(BaseModel):
    id: str
    kind: str
    title: str
    detail: str = ""
    score: Optional[float] = None


class TriageResult(BaseModel):
    run_id: str
    report: IncidentReport
    classifier_mode: str
    incident_type: IncidentType
    severity: Severity
    model_severity: Severity
    confidence: float
    protected: bool
    risk_flags: dict[str, Any]
    needs_human_review: bool
    human_review_reasons: list[str]
    rationale: str
    evidence: list[EvidenceItem]
    uncertainties: list[str]
    missing_info: list[str]
    duplicate_of: str = ""
    actions: list[Action]
    guard_decisions: list[GuardDecision]
    created_at: str
