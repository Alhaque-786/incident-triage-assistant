# AI Incident Triage Assistant

A working vertical slice of an incident triage assistant for an on-call human. It classifies the report, cites evidence, states uncertainty and missing information, proposes a runbook-based plan, runs only safe mock tools, and waits for a named human before any high-impact action. Every step is traced.

- Design note: [DESIGN.md](DESIGN.md)
- Evaluation pack: [EVAL_PACK.md](EVAL_PACK.md) (cases in [evals/cases.json](evals/cases.json))

## Run

Requires Python 3.11+.

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 1. Evaluation pack (deterministic, offline, ~0.2s)
python -m triage eval

# 2. Tests (policy guard, approval gate, mutation test, API, LLM path with a fake client)
pytest -q

# 3. Triage one case from the CLI, then approve a high-impact action
python -m triage run C02            # likely regression: ticket auto-created, rollback awaits approval
python -m triage approve <run_id> A3 --approver alice --note "onset matches DEP-7731"
python -m triage show <run_id> --trace   # full JSONL trace

python -m triage run C10            # adversarial model: guard blocks auto_resolve/downgrade, restores SEV1

# 4. Operator console + HTTP API
uvicorn triage.api:app --reload     # open http://localhost:8000  (API docs at /docs)
```

### Optional: Claude mode
Rules mode needs no credentials. To use Claude for classification (the guard and rules still apply):

```bash
export ANTHROPIC_API_KEY=...                 # or: ant auth login
python -m triage run C12 --mode llm          # default model claude-opus-5-5; override with TRIAGE_MODEL
python -m triage eval --mode llm
```
If the API call fails, is refused, or returns invalid JSON, the run falls back to rules and the trace records `classify.model_failed`.

## Layout
```
data/world.json        mock service health, deployments, owners ("now" = 2026-12-19T10:00Z)
data/knowledge.json    7 runbooks + 5 prior incidents (the only citable sources)
triage/signals.py      deterministic risk flags, service, deploy and health correlation
triage/retrieval.py    TF-IDF retrieval with scores
triage/classifier.py   RuleClassifier, LLMClassifier (Claude, JSON schema), AdversarialStub
triage/policy.py       policy guard G1-G6: final authority over the model
triage/planner.py      runbook-based action templates
triage/tools.py        tool allow-list, mock tools (JSONL ledger, idempotent), approval gate
triage/pipeline.py     orchestration, trace, persistence, approve/reject
triage/evaluation.py   per-case checks + global safety invariants
triage/api.py          FastAPI + console.html
```
Run state (results, traces, mock tool ledgers) is written to `state/`.
