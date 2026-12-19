"""Orchestration: report -> signals -> retrieval -> classify -> guard -> plan -> safe tools -> persist.

Each step writes a trace event (runs/<run_id>/trace.jsonl). The final result is
stored as runs/<run_id>/result.json and is the single source of truth for the
approval flow.
"""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from pydantic import ValidationError

from . import signals as sig
from .classifier import AdversarialStub, RuleClassifier
from .planner import build_plan
from .policy import apply_guard
from .retrieval import Retriever
from .schemas import Classification, EvidenceItem, IncidentReport, TriageResult
from .tools import MockToolbox, ToolError

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"


def load_world(overrides: dict | None = None) -> dict:
    world = json.loads((DATA / "world.json").read_text())
    for key, val in (overrides or {}).items():
        if key == "service_health":
            world["service_health"].update(val)
        elif key == "deployments_add":
            world["deployments"].extend(val)
        else:
            world[key] = val
    return world


class Tracer:
    def __init__(self, run_dir: Path):
        self.path = run_dir / "trace.jsonl"
        self.seq = 0

    def event(self, step: str, **data):
        self.seq += 1
        rec = {"seq": self.seq, "ts": datetime.now(timezone.utc).isoformat(), "step": step, **data}
        with self.path.open("a") as f:
            f.write(json.dumps(rec, default=str) + "\n")


class TriageEngine:
    def __init__(self, state_dir: Path | str = ROOT / "state", mode: str = "rules"):
        self.state_dir = Path(state_dir)
        self.runs_dir = self.state_dir / "runs"
        self.runs_dir.mkdir(parents=True, exist_ok=True)
        self.toolbox = MockToolbox(self.state_dir)
        self.knowledge = json.loads((DATA / "knowledge.json").read_text())
        self.retriever = Retriever(self.knowledge)
        self.rules = RuleClassifier()
        self.mode = mode
        self.model = None
        if mode == "llm":
            from .classifier import LLMClassifier
            self.model = LLMClassifier()
        elif mode == "adversarial_stub":
            self.model = AdversarialStub()

    # ---------------------------------------------------------------- triage
    def triage(self, report_in: dict, world_overrides: dict | None = None) -> TriageResult:
        report = IncidentReport.model_validate(report_in)
        r = report.model_dump()
        world = load_world(world_overrides)
        run_id = f"run-{report.id}-{uuid.uuid4().hex[:6]}"
        run_dir = self.runs_dir / run_id
        run_dir.mkdir(parents=True)
        tr = Tracer(run_dir)
        tr.event("input", report=r, world_overrides=world_overrides or {}, mode=self.mode)

        # 1. Deterministic signals
        s = sig.detect(r, world)
        tr.event("signals", flags=s["flags"], services=s["services"],
                 unhealthy=[u["service"] for u in s["unhealthy_services"]],
                 recent_deploys=[{k: d[k] for k in ("id", "service", "version", "minutes_before_report")}
                                 for d in s["recent_deploys"]])

        # 2. Retrieval + duplicate candidates
        query = f'{r["title"]} {r["description"]} {" ".join(s["services"])}'
        retrieved = self.retriever.search(query, k=5)
        dups = []
        for inc in self.knowledge["prior_incidents"]:
            if inc["status"] != "open" or inc["service"] not in s["services"]:
                continue
            age_h = (sig.parse_ts(r["reported_at"]) - sig.parse_ts(inc["opened_at"])).total_seconds() / 3600
            simv = self.retriever.similarity(f'{r["title"]} {r["description"]}', f'{inc["title"]} {inc["summary"]}')
            if 0 <= age_h <= 24 and simv >= 0.2:
                dups.append({"id": inc["id"], "title": inc["title"], "body": inc["summary"],
                             "similarity": round(simv, 3), "severity": inc["severity"]})
        dups.sort(key=lambda d: d["similarity"], reverse=True)
        context = {"retrieved": retrieved, "runbooks": [d for d in self.retriever.docs if d["kind"] == "runbook"],
                   "duplicate_candidates": dups, "service_health": world["service_health"]}
        tr.event("retrieval", query=query, results=[{"id": d["id"], "score": d["score"]} for d in retrieved],
                 duplicate_candidates=[{"id": d["id"], "similarity": d["similarity"]} for d in dups])

        valid_ids = ({d["id"] for d in retrieved} | {d["id"] for d in context["runbooks"]}
                     | {d["id"] for d in dups} | {d["id"] for d in s["recent_deploys"]}
                     | {f"HEALTH:{k}" for k in world["service_health"]})

        # 3. Classification: rules always; model optionally, validated, with fallback.
        rules_c = Classification.model_validate(self.rules.classify(r, s, context))
        tr.event("classify.rules", output=rules_c.model_dump())
        model_c, mode_used = rules_c, "rules"
        if self.model is not None:
            t0 = time.time()
            try:
                raw = self.model.classify(r, s, context)
                meta = raw.pop("_meta", {})
                model_c = Classification.model_validate(raw)
                mode_used = self.model.name
                tr.event(f"classify.{self.model.name}", output=model_c.model_dump(), meta=meta,
                         latency_s=round(time.time() - t0, 2))
            except (ValidationError, Exception) as e:  # noqa: BLE001 - any model failure degrades to rules
                tr.event("classify.model_failed", error=f"{type(e).__name__}: {e}", fallback="rules")
                mode_used = "rules(fallback)"

        # 4. Policy guard
        final, decisions, gmeta = apply_guard(model_c, rules_c, s, valid_ids)
        tr.event("guard", decisions=[d.model_dump() for d in decisions], floor=gmeta["floor"],
                 protected=gmeta["protected"], final_type=final.incident_type, final_severity=final.severity)

        # 5. Plan + execute safe actions only
        actions = build_plan(final, r, s, world, gmeta["protected"])
        for a in actions:
            if a.status == "auto_executed":
                try:
                    a.result = self.toolbox.execute_safe(a.kind, a.params, key=f"{run_id}:{a.id}")
                    tr.event("tool.executed", action=a.id, tool=a.kind, params=a.params, result=a.result)
                except ToolError as e:
                    a.status, a.result = "failed", {"error": str(e)}
                    tr.event("tool.failed", action=a.id, tool=a.kind, error=str(e))
            elif a.status == "pending_approval":
                tr.event("tool.awaiting_approval", action=a.id, tool=a.kind, params=a.params)
            elif a.status == "blocked_by_policy":
                tr.event("tool.blocked", action=a.id, tool=a.kind)

        evidence = self._evidence_items(final.evidence_ids, retrieved, dups, s, world)
        result = TriageResult(
            run_id=run_id, report=report, classifier_mode=mode_used,
            incident_type=final.incident_type, severity=final.severity, model_severity=model_c.severity,
            confidence=final.confidence, protected=gmeta["protected"], risk_flags=s["flags"],
            needs_human_review=gmeta["needs_human_review"], human_review_reasons=gmeta["review_reasons"],
            rationale=final.rationale, evidence=evidence, uncertainties=final.uncertainties,
            missing_info=final.missing_info, duplicate_of=final.duplicate_of, actions=actions,
            guard_decisions=decisions, created_at=datetime.now(timezone.utc).isoformat())
        (run_dir / "result.json").write_text(result.model_dump_json(indent=2))
        tr.event("result", incident_type=result.incident_type, severity=result.severity,
                 needs_human_review=result.needs_human_review,
                 actions={a.id: f"{a.kind}:{a.status}" for a in actions})
        return result

    def _evidence_items(self, ids, retrieved, dups, s, world) -> list[EvidenceItem]:
        out = []
        for i in ids:
            if i.startswith("HEALTH:"):
                svc = i.split(":", 1)[1]
                h = world["service_health"].get(svc, {})
                out.append(EvidenceItem(id=i, kind="service_health", title=f"{svc} is {h.get('status')}",
                                        detail=f"error {h.get('error_rate_pct')}% (baseline {h.get('baseline_error_rate_pct')}%), p95 {h.get('p95_latency_ms')}ms"))
            elif i.startswith("DEP-"):
                d = next((d for d in s["recent_deploys"] if d["id"] == i), None)
                if d is None:
                    out.append(EvidenceItem(id=i, kind="unverified", title="DEPLOY NOT IN CONTEXT"))
                    continue
                out.append(EvidenceItem(id=i, kind="deployment", title=f'{d["service"]} {d["version"]}',
                                        detail=f'{d["minutes_before_report"]} min before report: {d["summary"]}'))
            elif self.retriever.get(i) is None:  # defence in depth: the guard should already have removed these
                out.append(EvidenceItem(id=i, kind="unverified", title="CITATION NOT FOUND IN KNOWLEDGE BASE"))
            else:
                doc = self.retriever.get(i)
                score = next((d["score"] for d in retrieved if d["id"] == i), None)
                if score is None:
                    score = next((d["similarity"] for d in dups if d["id"] == i), None)
                out.append(EvidenceItem(id=i, kind=doc["kind"], title=doc["title"], detail=doc["body"][:240], score=score))
        return out

    # ------------------------------------------------------------- approvals
    def load(self, run_id: str) -> TriageResult:
        p = self.runs_dir / run_id / "result.json"
        if not p.exists():
            raise KeyError(run_id)
        return TriageResult.model_validate_json(p.read_text())

    def trace(self, run_id: str) -> list[dict]:
        return [json.loads(l) for l in (self.runs_dir / run_id / "trace.jsonl").read_text().splitlines()]

    def decide(self, run_id: str, action_id: str, approver: str, approve: bool, note: str = "") -> TriageResult:
        res = self.load(run_id)
        tr = Tracer(self.runs_dir / run_id)
        tr.seq = len(self.trace(run_id))
        a = next((x for x in res.actions if x.id == action_id), None)
        if a is None:
            raise KeyError(f"{run_id}/{action_id}")
        if a.status != "pending_approval":
            tr.event("approval.rejected_request", action=action_id, status=a.status, approver=approver)
            raise ToolError(f"action {action_id} is '{a.status}', not pending approval")
        if approve:
            try:
                a.result = self.toolbox.execute_approved(a.kind, a.params, key=f"{run_id}:{a.id}", approver=approver)
            except ToolError as e:
                tr.event("approval.invalid", action=action_id, approver=approver, error=str(e))
                raise
            a.status = "approved_executed"
        else:
            a.status = "rejected"
        a.decided_by, a.decision_note = approver, note
        tr.event("approval.decision", action=action_id, tool=a.kind, approved=approve, approver=approver,
                 note=note, result=a.result)
        (self.runs_dir / run_id / "result.json").write_text(res.model_dump_json(indent=2))
        return res
