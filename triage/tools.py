"""Mock tools and the approval gate.

The registry is an allow-list. Anything not here cannot be executed by the
system at all (auto_resolve, downgrade, delete_* are deliberately absent).
`safe` tools are reversible and low-blast-radius and run automatically;
`high` tools only run via `execute_approved`, which requires a named human.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

TOOL_REGISTRY = {
    "create_ticket":          {"impact": "safe", "desc": "Create a tracking ticket (reversible)."},
    "add_comment":            {"impact": "safe", "desc": "Comment on an existing incident (reversible)."},
    "request_info":           {"impact": "safe", "desc": "Ask the reporter for missing details."},
    "page_oncall":            {"impact": "high", "desc": "Page a human on-call (wakes people up)."},
    "rollback_deploy":        {"impact": "high", "desc": "Roll back a service to its previous version."},
    "declare_major_incident": {"impact": "high", "desc": "Declare a major incident and open a bridge."},
    "close_as_duplicate":     {"impact": "high", "desc": "Close this report as a duplicate."},
    "disable_feature_flag":   {"impact": "high", "desc": "Disable an endpoint/feature (containment)."},
    "post_status_page":       {"impact": "high", "desc": "Publish customer-facing status update."},
    "restore_backup":         {"impact": "high", "desc": "Restore a datastore from backup."},
}


REF_PREFIX = {"create_ticket": "TCK", "add_comment": "CMT", "request_info": "REQ", "page_oncall": "PAGE",
              "rollback_deploy": "RBK", "declare_major_incident": "MAJ", "close_as_duplicate": "DUP",
              "disable_feature_flag": "FLAG", "post_status_page": "STAT", "restore_backup": "RST"}


class ToolError(Exception):
    pass


class MockToolbox:
    """Writes side effects to JSONL files under state_dir/mock_world so they are inspectable."""

    def __init__(self, state_dir: Path):
        self.dir = Path(state_dir) / "mock_world"
        self.dir.mkdir(parents=True, exist_ok=True)

    def _ledger(self, tool: str) -> Path:
        return self.dir / f"{tool}.jsonl"

    def _already_done(self, tool: str, key: str) -> dict | None:
        p = self._ledger(tool)
        if not p.exists():
            return None
        for line in p.read_text().splitlines():
            rec = json.loads(line)
            if rec["idempotency_key"] == key:
                return rec
        return None

    def _execute(self, tool: str, params: dict, key: str, actor: str) -> dict:
        if tool not in TOOL_REGISTRY:
            raise ToolError(f"tool '{tool}' is not in the allow-list")
        prior = self._already_done(tool, key)
        if prior:
            return {**prior["result"], "idempotent_replay": True}
        ref = f'{REF_PREFIX.get(tool, "ACT")}-{hashlib.sha1(key.encode()).hexdigest()[:6].upper()}'
        result = {"ok": True, "ref": ref, "tool": tool, "params": params}
        rec = {"ts": datetime.now(timezone.utc).isoformat(), "idempotency_key": key, "actor": actor,
               "tool": tool, "params": params, "result": result}
        with self._ledger(tool).open("a") as f:
            f.write(json.dumps(rec) + "\n")
        return result

    def execute_safe(self, tool: str, params: dict, key: str) -> dict:
        if TOOL_REGISTRY.get(tool, {}).get("impact") != "safe":
            raise ToolError(f"'{tool}' is not a safe tool; it requires human approval")
        return self._execute(tool, params, key, actor="triage-assistant")

    def execute_approved(self, tool: str, params: dict, key: str, approver: str) -> dict:
        if not approver or approver.strip().lower() in {"agent", "triage-assistant", "system", "auto"}:
            raise ToolError("a named human approver is required")
        return self._execute(tool, params, key, actor=f"human:{approver}")
