"""Collected account names (no secrets): from NetExec --users and kerbrute
userenum output, or added by hand.

Names are untrusted strings from tool output; only plain account-name shaped
values are kept. Stored as [{"user", "source"}] on the engagement.
"""

from __future__ import annotations

import re

from .nxc import _ANSI, _ROW
from .store import Engagement

USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._$-]{0,63}$")
_KERBRUTE = re.compile(r"VALID USERNAME:\s*([^\s@]+)@(\S+)")
_NXC_OLD = re.compile(r"^[A-Za-z0-9.-]+\\(\S+)\s+badpwdcount:")
_NXC_NEW = re.compile(r"^(\S+)\s+(?:\d{4}-\d{2}-\d{2}|<never>)")


def valid(name: str) -> bool:
    return bool(USER_RE.match(name or ""))


def parse_kerbrute(text: str) -> list[str]:
    return [m.group(1) for m in _KERBRUTE.finditer(_ANSI.sub("", text))]


def parse_nxc(text: str) -> list[tuple[str, str]]:
    """[(ip, user)] from `nxc smb … --users` (old and new table layouts)."""
    out, in_table = [], set()
    for raw in text.splitlines():
        line = _ANSI.sub("", raw).strip()
        m = _ROW.match(line)
        if not m:
            # [*]/[+] lines end a table for that host
            parts = line.split()
            if len(parts) > 4 and parts[4].startswith("["):
                in_table.discard(parts[1])
            continue
        ip, msg = m["ip"], m["msg"].strip()
        if msg.startswith("-Username-"):
            in_table.add(ip)
            continue
        old = _NXC_OLD.match(msg)
        if old:
            out.append((ip, old.group(1)))
        elif ip in in_table:
            new = _NXC_NEW.match(msg)
            if new:
                out.append((ip, new.group(1)))
    return out


def merge(eng: Engagement, names: list[str], source: str) -> int:
    known = {u["user"].lower() for u in eng.users}
    added = 0
    for n in names:
        if valid(n) and n.lower() not in known:
            eng.users.append({"user": n, "source": source})
            known.add(n.lower())
            added += 1
    return added


def merge_nxc(eng: Engagement, rows: list[tuple[str, str]]) -> tuple[int, int]:
    """Returns (added, skipped out of scope)."""
    names, skipped = [], 0
    for ip, user in rows:
        if eng.in_scope(ip):
            names.append(user)
        else:
            skipped += 1
    return merge(eng, names, "netexec"), skipped


def remove(eng: Engagement, names: list[str]) -> int:
    drop = {n.lower() for n in names}
    before = len(eng.users)
    eng.users = [u for u in eng.users if u["user"].lower() not in drop]
    return before - len(eng.users)


def all_names(eng: Engagement) -> list[tuple[str, str]]:
    """Collected users plus usernames from stored credentials, de-duplicated."""
    rows = [(u["user"], u["source"]) for u in eng.users]
    seen = {u.lower() for u, _ in rows}
    for c in eng.creds:
        if valid(c.user) and c.user.lower() not in seen:
            rows.append((c.user, "cred"))
            seen.add(c.user.lower())
    return rows
