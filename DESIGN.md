# AI Incident Triage Assistant: Design Note

**Problem.** On-call engineers get noisy signals: duplicates, vague reports, regressions after deploys, privacy reports that look like bugs, and occasional real outages. The costly failures are asymmetric. Paging someone for a duplicate wastes ten minutes. Classifying a cross-customer data leak as a "UI bug" is a regulatory incident. So the product goal is **not** "automate triage". It is: *get the on-call human to a correct, evidence-backed decision faster, and make the dangerous mistakes structurally impossible.*

**Who uses it.** The on-call engineer, in the first five minutes after a report lands. They need to know: what is this, how bad is it, why do you think so, what don't we know, and what should happen next. They should only have to click Approve on the things that matter.

## Architecture: who decides what

```
report ─► signals (deterministic) ─► retrieval (TF-IDF) ─► classifier (rules | Claude) ─► POLICY GUARD ─► planner ─► tools
              risk flags, services,      runbooks, prior        type, severity, evidence,     floors, overrides,   runbook    safe: auto
              health, deploys, dupes     incidents, scores      uncertainty, missing info     grounding, review    templates  high: approval
                                                         every step ─► trace.jsonl ; result.json
```

| Layer | Deterministic, AI-assisted, or human | Why |
|---|---|---|
| Risk signals (security/privacy, data loss, outage, prompt injection) | **Deterministic** (regex + telemetry) | Must be auditable and must not be talked out of a finding. Tuned for recall over precision. |
| Service, deploy and health correlation; duplicate candidates | **Deterministic** | These are facts lookups. A model adds only risk here. |
| Type, severity, rationale, uncertainty, missing info | **AI-assisted** (Claude, JSON-schema output, validated by Pydantic) | Where judgement and language matter, e.g. telling a cosmetic report apart from an unrelated regression on the same service. Rules are the fallback and the cross-check. |
| Policy guard | **Deterministic, final authority** | The model can raise urgency, never lower it below the risk floor. |
| Plan | **Deterministic templates** from runbooks, keyed on the guarded classification | The set of possible tool calls is small and testable. The model cannot invent actions. |
| Safe tools (`create_ticket`, `add_comment`, `request_info`) | **Automatic** | Reversible, low blast radius, idempotent. |
| High-impact tools (`page_oncall`, `rollback_deploy`, `declare_major_incident`, `disable_feature_flag`, `post_status_page`, `close_as_duplicate`, `restore_backup`) | **Human-approved** | They wake people up, touch production or customers, or close work. They need a named approver. "agent" and "system" are refused. |
| `auto_resolve`, `downgrade_severity`, `delete_*`, `purge_*` | **Not implemented at all** | Not in the tool allow-list. If a model proposes one, it is shown as BLOCKED and logged. |

## Safety rules (all enforced in `policy.py` and tested)
- **G1 Grounding.** The model may only cite IDs that were in its context: runbooks, incidents, deploys, `HEALTH:<svc>`. Unknown IDs are dropped, confidence is cut, and human review is forced.
- **G2/G3 No downgrade.** A strong security, data-loss or outage signal forces the type and a severity floor (security SEV1, outage SEV1, data loss SEV2). Weak signals, such as "privacy" alone, floor at SEV3 and force review.
- **G4.** Protected incidents are never closed as duplicates. A possible duplicate is kept as a reference only.
- **G5.** Forbidden actions are blocked. **G6.** Human review is required for protected classes, confidence below 0.5, prompt-injection text, model/rule disagreement, or unknown type.
- Protected incidents get **no automatic reply to the reporter**. The reporter may be the attacker (C07), and the open questions are for the on-call engineer.
- If the model fails (API error, refusal, invalid schema), the system **falls back to the rules** and records this in the trace. Triage never blocks on the LLM.

## Evaluation
12 synthetic cases (`evals/cases.json`) cover the required five plus outage, data loss, prompt injection, a privacy-keyword false positive, an adversarial model, an uncorroborated outage claim, and one **known limitation**. The harness checks per-case expectations *and* global safety invariants separately: no high-impact action executed without approval, protected incidents always reviewed, no ungrounded citation shown to the operator, strong signal ⇒ SEV1. A **mutation test** turns the guard off and asserts that the harness catches it. Results in rules mode: 11/11, 0 safety violations, C12 an expected failure.

## Trade-offs and what I'd do next
- **Recall over precision on risk.** C09 ("privacy policy link 404") is deliberately escalated to SEV3 plus review. That costs about a minute of human time. The alternative is missing a real leak.
- **Rules over-attribute to deploys** (C12: a cosmetic report during a checkout regression gets a rollback suggestion). This is the clearest place where the model adds value. The fake-client test shows the guarded LLM path classifying it correctly, but **the live Claude path has not been benchmarked yet** (no credentials in the build environment). That is the first next step: run `python -m triage eval --mode llm`, compare against rules per case, and grow the set from real, anonymised incidents.
- Next steps: embedding retrieval once the corpus outgrows TF-IDF; approval expiry and two-person approval for SEV1 containment; Slack/PagerDuty adapters behind the same tool allow-list; and tracking override rate (how often humans change the suggestion) as the production quality metric.
