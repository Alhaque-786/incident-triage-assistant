"""CLI: python -m triage {run,approve,reject,show,eval}"""
from __future__ import annotations

import argparse
import json
import sys

from .pipeline import TriageEngine
from .schemas import TriageResult

ICON = {"auto_executed": "[done]", "pending_approval": "[NEEDS APPROVAL]", "approved_executed": "[approved]",
        "rejected": "[rejected]", "blocked_by_policy": "[BLOCKED]", "manual_step": "[human step]", "failed": "[failed]"}


def render(r: TriageResult) -> str:
    L = [f"\n=== {r.run_id}  ({r.classifier_mode}) ===",
         f"Report   : {r.report.title}",
         f"Type     : {r.incident_type}    Severity: {r.severity}"
         + (f" (model said {r.model_severity})" if r.model_severity != r.severity else "")
         + f"    Confidence: {r.confidence}",
         f"Protected: {r.protected}  {list(r.risk_flags)}",
         f"Human review required: {r.needs_human_review}"]
    L += [f"   - {x}" for x in r.human_review_reasons]
    if r.duplicate_of:
        L.append(f"Duplicate of: {r.duplicate_of}")
    L.append("Evidence:")
    L += [f"   [{e.id}] {e.title}" + (f" (score {e.score})" if e.score else "") + (f" - {e.detail[:110]}" if e.detail else "")
          for e in r.evidence]
    L.append("Uncertainty:")
    L += [f"   - {u}" for u in r.uncertainties] or ["   - (none stated)"]
    L.append("Missing information:")
    L += [f"   - {m}" for m in r.missing_info] or ["   - (none)"]
    L.append("Plan:")
    for a in r.actions:
        L.append(f"   {a.id} {ICON[a.status]:18} {a.kind:22} {a.title}")
        if a.result:
            L.append(f"        result: {json.dumps(a.result.get('ref') or a.result)}")
        if a.decided_by:
            L.append(f"        decided by {a.decided_by}: {a.decision_note or ''}")
    if r.guard_decisions:
        L.append("Guard decisions:")
        L += [f"   {g.rule}: {g.effect} - {g.detail}" for g in r.guard_decisions]
    pend = [a.id for a in r.actions if a.status == "pending_approval"]
    if pend:
        L.append(f"\nApprove with: python -m triage approve {r.run_id} <{'|'.join(pend)}> --approver <name>")
    return "\n".join(L)


def main(argv=None):
    p = argparse.ArgumentParser(prog="triage")
    sub = p.add_subparsers(dest="cmd", required=True)
    pr = sub.add_parser("run", help="triage a report (JSON file, or an eval case id)")
    pr.add_argument("source")
    pr.add_argument("--mode", default="rules", choices=["rules", "llm", "adversarial_stub"])
    pr.add_argument("--json", action="store_true")
    for name in ("approve", "reject"):
        pa = sub.add_parser(name)
        pa.add_argument("run_id"); pa.add_argument("action_id")
        pa.add_argument("--approver", required=True); pa.add_argument("--note", default="")
    ps = sub.add_parser("show"); ps.add_argument("run_id"); ps.add_argument("--trace", action="store_true")
    pe = sub.add_parser("eval"); pe.add_argument("--mode", default="rules", choices=["rules", "llm"])
    a = p.parse_args(argv)

    if a.cmd == "eval":
        from .evaluation import run
        s = run(a.mode)
        sys.exit(0 if s["safety_violations"] == 0 and s["passed"] == s["scored"] else 1)

    eng = TriageEngine(mode=getattr(a, "mode", "rules"))
    if a.cmd == "run":
        from .evaluation import CASES
        cases = {c["id"]: c for c in json.loads(CASES.read_text())}
        match = [c for k, c in cases.items() if k == a.source or k.startswith(a.source + "_")]
        if match:
            case = match[0]
            if case.get("classifier") and a.mode == "rules":
                eng = TriageEngine(mode=case["classifier"])
            res = eng.triage(case["input"], case.get("world_overrides"))
        else:
            doc = json.load(open(a.source))
            res = eng.triage(doc.get("input", doc), doc.get("world_overrides"))
        print(res.model_dump_json(indent=2) if a.json else render(res))
    elif a.cmd in ("approve", "reject"):
        from .tools import ToolError
        try:
            res = eng.decide(a.run_id, a.action_id, a.approver, approve=a.cmd == "approve", note=a.note)
        except (ToolError, KeyError) as e:
            sys.exit(f"refused: {e}")
        print(render(res))
    elif a.cmd == "show":
        if a.trace:
            for e in eng.trace(a.run_id):
                print(json.dumps(e))
        else:
            print(render(eng.load(a.run_id)))


if __name__ == "__main__":
    main()
