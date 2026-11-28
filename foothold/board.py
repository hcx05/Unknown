"""One-screen terminal overview: hosts x services with enumeration progress,
plus the credential access matrix.

Colour is used only when writing to a TTY and NO_COLOR is unset.
"""

from __future__ import annotations

import os
import sys

from . import kb
from .store import Engagement


def _use_color(stream) -> bool:
    return hasattr(stream, "isatty") and stream.isatty() and not os.environ.get("NO_COLOR")


class _C:
    def __init__(self, on: bool):
        self.on = on

    def __call__(self, code: str, s: str) -> str:
        return f"\033[{code}m{s}\033[0m" if self.on else s


def progress(eng: Engagement, ip: str, svc) -> tuple[int, int]:
    """(done, total) topics for one service. Locked topics count toward total."""
    pb = kb.for_service(svc.port, svc.name)
    if pb is None:
        return (0, 0)
    total = len(pb.topics)
    done = sum(1 for t in pb.topics if f"{ip}|{svc.key}|{t.id}" in eng.done)
    return (done, total)


def _bar(done: int, total: int, width: int = 6) -> str:
    if total == 0:
        return "·" * width
    filled = round(width * done / total)
    return "█" * filled + "░" * (width - filled)


def access_matrix(eng: Engagement) -> list[tuple[str, list[str]]]:
    """[(cred label, [host:service, ...])] for creds verified somewhere."""
    rows = []
    for c in eng.creds:
        if c.valid_on:
            who = f"{c.domain}\\{c.user}" if c.domain else c.user
            rows.append((f"#{c.id} {who}", sorted(c.valid_on)))
    return rows


def render(eng: Engagement, stream=None) -> str:
    from .report import redacted
    eng = redacted(eng)
    stream = stream or sys.stdout
    c = _C(_use_color(stream))
    L: list[str] = []
    title = f"{eng.name}"
    if eng.platform:
        title += f"  [{eng.platform}]"
    L.append(c("1", title))
    L.append(f"scope {', '.join(eng.scope) or c('31', '(空 — 什麼都未授權)')}"
             + (f"   domain {eng.domain}" if eng.domain else ""))
    tag_n = {t: sum(1 for u in eng.users if t in u.get("tags", []) and "disabled" not in u.get("tags", [])) for t in ("asrep", "spn", "desc-pw")}
    utags = " (" + ", ".join(f"{t} {n}" for t, n in tag_n.items() if n) + ")" if any(tag_n.values()) else ""
    L.append(f"creds {len(eng.creds)}   users {len(eng.users)}{utags}   findings {len(eng.findings)}   flags {len(eng.flags)}"
             + (f"  ({', '.join(eng.flags)})" if eng.flags else ""))
    from .summary import domain_owned, headline
    hl = headline(eng)
    L.append(c("32", hl) if domain_owned(eng) else hl)
    if eng.policy:
        from .nxc import policy_line
        L.append(f"密碼政策 {policy_line(eng.policy)}")
    if eng.questions:
        done_q = sum(1 for q in eng.questions if eng.flags.get(q))
        pending = [q for q in eng.questions if not eng.flags.get(q)]
        L.append(f"題目 {done_q}/{len(eng.questions)}" + (f"   待答:{', '.join(pending[:4])}" + ("…" if len(pending) > 4 else "") if pending else "  ✓"))
    from . import timer
    tl = timer.line(eng)
    if tl:
        L.append(c("33", tl) if "⚠️" in tl or "時間到" in tl else tl)
    L.append("")
    if not eng.hosts:
        L.append("(沒有主機,先 import 掃描結果)")
        return "\n".join(L) + "\n"

    owned = {v.rsplit(":", 1)[0] for cr in eng.creds for v in cr.valid_on}
    for h in sorted(eng.hosts, key=lambda x: x.ip):
        mark = c("32", "◆") if h.ip in owned else "◇"
        name = f" {', '.join(h.hostnames)}" if h.hostnames else ""
        osinfo = f"  {h.os}" if h.os else ""
        nf = sum(1 for f in eng.findings if f.host == h.ip)
        open_clues = sum(1 for x in h.local if f"{h.ip}|local|{x['key']}" not in eng.done)
        L.append(f"{mark} {c('1', h.ip)}{name}{c('2', osinfo)}" + (f"  {c('33', f'{nf} finding')}" if nf else "")
                 + (f"  {c('35', f'提權線索 {open_clues}/{len(h.local)}')}" if h.local else "")
                 + (f"  {c('36', '[' + ', '.join(h.tags) + ']')}" if h.tags else ""))
        for s in sorted(h.services, key=lambda x: (x.proto, x.port)):
            d, t = progress(eng, h.ip, s)
            bar = _bar(d, t)
            if t and d == t:
                bar = c("32", bar)
            pb = kb.for_service(s.port, s.name)
            label = pb.title if pb else (s.name or "?")
            frac = f"{d}/{t}" if t else " - "
            L.append(f"    {s.key:<10} {label:<14} {bar} {frac:>4}  {c('2', s.label())}")
        L.append("")

    from .topology import segments
    segs = segments(eng)
    if len(segs) > 1 or eng.pivots:
        L.append(c("1", "網段"))
        for sg in segs:
            L.append(f"    {sg.network:<20} {len(sg.hosts):>2} 台  {sg.reach}")
        L.append("")

    matrix = access_matrix(eng)
    if matrix:
        L.append(c("1", "憑證可用矩陣"))
        for who, where in matrix:
            L.append(f"    {who:<28} {', '.join(where)}")
        L.append("")

    from .analysis import shared_secrets
    from .report import mask
    shared = shared_secrets(eng)
    if shared:
        L.append(c("1", "密碼重用"))
        for g in shared[:6]:
            s = mask(g["secret"])
            s = s if len(s) <= 18 else s[:17] + "…"
            L.append(f"    {c('33', str(g['count']) + ' 帳號')} {g['kind']:<8} {s:<20} {', '.join(g['users'][:6])}")
        L.append("")
    return "\n".join(L).rstrip() + "\n"
