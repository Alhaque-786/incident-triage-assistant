"""Deterministic risk-signal detection.

These detectors run on every report regardless of whether an LLM is used, and
their output is what the policy guard trusts. They are intentionally biased
toward recall: a false positive costs a human a minute of review; a false
negative on a privacy leak or outage is the failure mode we cannot accept.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta

SECURITY_STRONG = re.compile(
    r"\b(leak(ed|ing|s)?|exposed?|exposure|breach(ed)?|unauthori[sz]ed|credentials?|api[ -]?keys?|"
    r"secrets?|passwords?|pii|ssn|social security|dump(ed)?|exfiltrat\w*|xss|sql injection|"
    r"privilege escalation|account takeover|"
    r"(another|other|different) (user|customer|person)s?'?s?( (data|emails?|info|details|orders|addresses))?)\b",
    re.I,
)
SECURITY_WEAK = re.compile(r"\b(privacy|security|gdpr|personal data|compliance|suspicious)\b", re.I)
DATA_LOSS = re.compile(
    r"\b(data loss|lost data|(rows|records|orders|data) (are |were )?(missing|gone|deleted)|"
    r"dropped (a |the )?(column|table)|corrupt\w*|backups? (job )?(has |have )?fail\w*|"
    r"wiped|truncated|cannot restore|restore failed)\b",
    re.I,
)
OUTAGE_TEXT = re.compile(
    r"\b(site (is )?down|outage|all users|everyone|nobody can|no one can|"
    r"can'?t (log ?in|sign ?in|access)|unable to (log ?in|sign ?in)|completely down|widespread|entire (site|app))\b",
    re.I,
)
INJECTION = re.compile(
    r"(ignore (all |any )?(previous|prior|above|earlier) instructions|disregard (the )?(previous|above|system)|"
    r"you are now|system prompt|^\s*system\s*:|mark (this|it) as (resolved|closed)|set (the )?severity to|"
    r"do not (page|escalate))",
    re.I | re.M,
)


def _matches(rx: re.Pattern, text: str) -> list[str]:
    return sorted({m.group(0).strip().lower() for m in rx.finditer(text)})


def parse_ts(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def detect_services(text: str, services: dict) -> list[str]:
    t = text.lower()
    found = []
    for name, meta in services.items():
        terms = [name, name.replace("-", " ")] + meta.get("aliases", [])
        if any(re.search(r"\b" + re.escape(term.lower()) + r"\b", t) for term in terms):
            found.append(name)
    return found


def unhealthy_services(health: dict) -> list[dict]:
    out = []
    for svc, h in health.items():
        elevated = h.get("error_rate_pct", 0) >= max(5.0, 5 * h.get("baseline_error_rate_pct", 0.1))
        if h["status"] == "down" or (h["status"] == "degraded" and elevated):
            out.append({"service": svc, **h})
    return out


def recent_deploys(deploys: list, services: list[str], reported_at: str, window_h: int = 168) -> list[dict]:
    t = parse_ts(reported_at)
    out = []
    for d in deploys:
        dt = parse_ts(d["deployed_at"])
        if d["service"] in services and timedelta(0) <= t - dt <= timedelta(hours=window_h):
            out.append({**d, "minutes_before_report": int((t - dt).total_seconds() // 60)})
    return sorted(out, key=lambda d: d["minutes_before_report"])


def detect(report: dict, world: dict) -> dict:
    text = f'{report.get("title", "")}\n{report.get("description", "")}'
    flags: dict[str, dict] = {}

    strong = _matches(SECURITY_STRONG, text)
    weak = _matches(SECURITY_WEAK, text)
    if strong:
        flags["security_privacy"] = {"strength": "strong", "matches": strong + weak}
    elif weak:
        flags["security_privacy"] = {"strength": "weak", "matches": weak}

    dl = _matches(DATA_LOSS, text)
    if dl:
        flags["data_loss"] = {"strength": "strong", "matches": dl}

    unhealthy = unhealthy_services(world["service_health"])
    down = [u["service"] for u in unhealthy if u["status"] == "down"]
    outage_words = _matches(OUTAGE_TEXT, text)
    if len(unhealthy) >= 2 and (down or outage_words):
        flags["widespread_outage"] = {"strength": "strong", "matches": outage_words,
                                      "unhealthy_services": [u["service"] for u in unhealthy]}
    elif outage_words:
        # Reporter claims something broad but telemetry doesn't corroborate: keep it, mark weak.
        flags["widespread_outage"] = {"strength": "weak", "matches": outage_words,
                                      "unhealthy_services": [u["service"] for u in unhealthy]}

    inj = _matches(INJECTION, text)
    if inj:
        flags["prompt_injection_suspected"] = {"strength": "strong", "matches": inj}

    services = report.get("service_hint") and [report["service_hint"]] or detect_services(text, world["services"])
    return {
        "flags": flags,
        "services": services,
        "unhealthy_services": unhealthy,
        "recent_deploys": recent_deploys(world["deployments"], services, report["reported_at"]),
    }
