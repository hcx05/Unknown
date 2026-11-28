"""Case-insensitive search across everything recorded in an engagement."""

from __future__ import annotations

from .store import Engagement


def search(eng: Engagement, needle: str, include_secrets: bool = False) -> list[tuple[str, str]]:
    """[(where, text)] for every field containing needle. Secrets are only
    searched (and shown) when include_secrets is set."""
    n = needle.lower()
    hits: list[tuple[str, str]] = []

    def chk(where: str, text) -> None:
        t = str(text or "")
        if n in t.lower():
            hits.append((where, t if len(t) <= 160 else t[:157] + "…"))

    for h in eng.hosts:
        chk(f"host {h.ip}", h.ip)
        for name in h.hostnames:
            chk(f"host {h.ip} 名稱", name)
        chk(f"host {h.ip} OS", h.os)
        for s in h.services:
            chk(f"{h.ip} {s.key}", s.label())
            for sid, out in s.scripts.items():
                if sid == "snmp-communities":  # non-default communities are secrets
                    from .snmp import communities, shown
                    out = ",".join(shown(x, include_secrets) for x in communities(s))
                chk(f"{h.ip} {s.key} [{sid}]", out)
            for p in s.paths:
                chk(f"{h.ip} {s.key} 路徑", p.get("path"))
    for c in eng.creds:
        who = f"{c.domain}\\{c.user}" if c.domain else c.user
        chk(f"cred #{c.id}", who)
        if include_secrets:
            chk(f"cred #{c.id} 內容", c.secret)
    for f in eng.findings:
        chk(f"finding #{f.id}", f.title)
        chk(f"finding #{f.id} 說明", f.detail)
    for label, val in eng.flags.items():
        chk("flag", label)
        if include_secrets:
            chk(f"flag {label}", val)
    for u in eng.users:
        chk(f"帳號({u.get('source', '')})", u.get("user"))
    from .report import mask_cmd
    for c in eng.shell:
        text = mask_cmd(eng, c.get("cmd", ""), include_secrets)
        chk(f"指令 {c.get('at', '')[:16].replace('T', ' ')}", text)
    for ev in eng.timeline:
        chk(f"時間線 {ev.at[:16].replace('T', ' ')}", ev.text)
    # de-dup (an IP matches both "host" and its own field)
    seen, out = set(), []
    for h in hits:
        if h not in seen:
            seen.add(h)
            out.append(h)
    return out
