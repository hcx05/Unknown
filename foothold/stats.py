"""Learning statistics across engagements (all local, from timelines)."""

from __future__ import annotations

import statistics
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta

from . import kb
from .store import Engagement


def _t(iso: str) -> datetime | None:
    try:
        return datetime.fromisoformat(iso)
    except (TypeError, ValueError):
        return None


@dataclass
class Metrics:
    name: str
    platform: str
    created: datetime | None
    hosts: int
    services: int
    to_first_cred: timedelta | None
    to_first_flag: timedelta | None
    to_admin: timedelta | None
    flags: int
    findings: int
    questions: int = 0
    answered: int = 0


def metrics(eng: Engagement) -> Metrics:
    start = _t(eng.created)

    def first(pred) -> timedelta | None:
        for ev in eng.timeline:
            if pred(ev):
                t = _t(ev.at)
                if t and start:
                    return t - start
        return None

    return Metrics(
        name=eng.name, platform=eng.platform, created=start,
        hosts=len(eng.hosts), services=sum(len(h.services) for h in eng.hosts),
        to_first_cred=first(lambda e: e.text.startswith("憑證 #") or "可用於" in e.text),
        to_first_flag=first(lambda e: e.kind == "flag"),
        to_admin=first(lambda e: "管理員權限" in e.text or e.text.lower().startswith(("flag root", "flag system", "flag admin"))),
        flags=len(eng.flags), findings=len(eng.findings),
        questions=len(eng.questions), answered=sum(1 for q in eng.questions if eng.flags.get(q)),
    )


def fmt(td: timedelta | None) -> str:
    if td is None:
        return "—"
    m = int(td.total_seconds() // 60)
    return f"{m // 60}h{m % 60:02d}m" if m >= 60 else f"{m}m"


def _median(vals: list[timedelta]) -> timedelta | None:
    if not vals:
        return None
    return timedelta(seconds=statistics.median(v.total_seconds() for v in vals))


def summary(engs: list[Engagement]) -> dict:
    ms = [metrics(e) for e in engs]
    svc = Counter()
    for e in engs:
        for h in e.hosts:
            for s in h.services:
                pb = kb.for_service(s.port, s.name)
                svc[pb.title if pb else (s.name or str(s.port))] += 1
    fnd = Counter(f.title for e in engs for f in e.findings)
    clues = Counter(x["text"].split(":")[0] if x["key"].startswith(("sudo:", "suid:", "cap:")) else x["text"]
                    for e in engs for h in e.hosts for x in h.local if f"{h.ip}|local|{x['key']}" in e.done)
    cracked = Counter(c.source[c.source.find("(") + 1:-1] for e in engs for c in e.creds
                      if c.source.startswith("cracked (") and c.source.endswith(")"))
    return {
        "engagements": len(ms),
        "with_flag": sum(1 for m in ms if m.flags),
        "questions": sum(m.questions for m in ms),
        "answered": sum(m.answered for m in ms),
        "median_first_cred": _median([m.to_first_cred for m in ms if m.to_first_cred]),
        "median_first_flag": _median([m.to_first_flag for m in ms if m.to_first_flag]),
        "median_admin": _median([m.to_admin for m in ms if m.to_admin]),
        "top_services": svc.most_common(8),
        "top_findings": fnd.most_common(8),
        "top_clues": clues.most_common(8),
        "cracked": cracked.most_common(),
        "rows": sorted(ms, key=lambda m: (m.created is None, m.created.timestamp() if m.created else 0)),
    }
