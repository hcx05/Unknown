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
    owned = sorted({v.split(":")[0] for c in eng.creds for v in c.valid_on})
    return {"counts": counts, "top": fs[:3], "path": path, "owned": owned,
            "answered": sum(1 for q in eng.questions if eng.flags.get(q)), "questions": len(eng.questions)}


def has_content(ex: dict) -> bool:
    return bool(ex["counts"] or ex["path"] or ex["owned"])
