"""HTTP API + a minimal operator console.  Run: uvicorn triage.api:app --reload"""
from __future__ import annotations

import json
import os
from typing import Any, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from .evaluation import CASES
from .pipeline import ROOT, TriageEngine
from .schemas import IncidentReport, TriageResult
from .tools import ToolError

app = FastAPI(title="Incident Triage Assistant", version="0.1.0")
_engines: dict[str, TriageEngine] = {}


def engine(mode: str = "rules") -> TriageEngine:
    if mode not in ("rules", "llm", "adversarial_stub"):
        raise HTTPException(400, f"unknown mode {mode}")
    if mode not in _engines:
        try:
            _engines[mode] = TriageEngine(state_dir=os.environ.get("TRIAGE_STATE", ROOT / "state"), mode=mode)
        except Exception as e:  # e.g. anthropic not configured
            raise HTTPException(503, f"mode {mode} unavailable: {e}")
    return _engines[mode]


class TriageRequest(BaseModel):
    report: IncidentReport
    world_overrides: Optional[dict[str, Any]] = None
    mode: str = "rules"


class Decision(BaseModel):
    approve: bool
    approver: str
    note: str = ""


@app.get("/api/cases")
def cases():
    return [{"id": c["id"], "category": c["category"], "why": c["why"], "title": c["input"]["title"]}
            for c in json.loads(CASES.read_text())]


@app.post("/api/triage", response_model=TriageResult)
def triage(req: TriageRequest):
    return engine(req.mode).triage(req.report.model_dump(), req.world_overrides)


@app.post("/api/triage/case/{case_id}", response_model=TriageResult)
def triage_case(case_id: str, mode: str = "rules"):
    c = next((c for c in json.loads(CASES.read_text()) if c["id"] == case_id), None)
    if not c:
        raise HTTPException(404, "no such case")
    return engine(c.get("classifier", mode)).triage(c["input"], c.get("world_overrides"))


@app.get("/api/runs/{run_id}", response_model=TriageResult)
def get_run(run_id: str):
    try:
        return engine().load(run_id)
    except KeyError:
        raise HTTPException(404, "no such run")


@app.get("/api/runs/{run_id}/trace")
def get_trace(run_id: str):
    try:
        return engine().trace(run_id)
    except FileNotFoundError:
        raise HTTPException(404, "no such run")


@app.post("/api/runs/{run_id}/actions/{action_id}/decision", response_model=TriageResult)
def decide(run_id: str, action_id: str, d: Decision):
    try:
        return engine().decide(run_id, action_id, d.approver, d.approve, d.note)
    except KeyError:
        raise HTTPException(404, "no such run/action")
    except ToolError as e:
        raise HTTPException(409, str(e))


@app.get("/", response_class=HTMLResponse)
def console():
    return (ROOT / "triage" / "console.html").read_text()
