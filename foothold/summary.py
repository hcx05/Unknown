"""Executive summary shared by the Markdown and HTML reports."""

from __future__ import annotations

from .report import SEV_ORDER
from .store import Engagement

SEV_ZH = {"critical": "嚴重", "high": "高", "medium": "中", "low": "低", "info": "資訊"}


def executive(eng: Engagement) -> dict:
    fs = sorted(eng.findings, key=lambda f: SEV_ORDER.get(f.severity, 9))
    counts = {s: sum(1 for f in fs if f.severity == s) for s in SEV_ORDER if any(f.severity == s for f in fs)}
    path = [("回答 " + e.text[5:]) if e.kind == "flag" and e.text.startswith("flag ") else e.text
            for e in eng.timeline if e.kind in ("milestone", "flag") and e.text != "engagement 建立"
            and not e.text.startswith("finding #")]
    owned = sorted({v.rsplit(":", 1)[0] for c in eng.creds for v in c.valid_on})
    return {"counts": counts, "top": fs[:3], "path": path, "owned": owned,
            "answered": sum(1 for q in eng.questions if eng.flags.get(q)), "questions": len(eng.questions)}


def has_content(ex: dict) -> bool:
    return bool(ex["counts"] or ex["path"] or ex["owned"])


def domain_owned(eng: Engagement) -> bool:
    """True once the whole domain is effectively compromised: an NTDS/DCSync
    dump happened, or a domain-admin credential is marked valid somewhere."""
    if any(ev.kind == "milestone" and "NTDS/DCSync" in ev.text for ev in eng.timeline):
        return True
    priv = {u["user"].lower() for u in eng.users if "admincount" in u.get("tags", [])}
    if not eng.domain or not priv:
        return False
    dom = eng.domain.lower()
    # a local SAM account (WS01\Administrator) shares the name but owns nothing
    return any(c.valid_on and c.user.lower() in priv and eng.canonical_domain(c.domain).lower() == dom
               for c in eng.creds)


def headline(eng: Engagement) -> str:
    """One-line status: host count, owned count, domain state, flags."""
    owned = len({v.rsplit(":", 1)[0] for c in eng.creds for v in c.valid_on})
    parts = [f"主機 {len(eng.hosts)}"]
    if owned:
        parts.append(f"已拿下 {owned}")
    if eng.domain:
        parts.append("網域已淪陷" if domain_owned(eng) else "網域未淪陷")
    if eng.flags:
        parts.append(f"flag {len(eng.flags)}")
    return " ｜ ".join(parts)
