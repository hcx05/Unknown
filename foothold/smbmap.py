"""smbmap share listing -> SMB share permissions on the host's SMB service.

Handles both the older layout (`[+] Guest session  IP: 10.0.0.5:445  Name: …`)
and smbmap 1.10+ (`[+] IP: 10.0.0.5:445  Name: …  Status: Authenticated`),
followed by the `Disk / Permissions / Comment` table. Recursive file
listings (-R) are ignored. Shares are stored in the same place as NetExec
`--shares` so `show`, `observe` and reports treat them the same.
"""

from __future__ import annotations

import ipaddress
import re

from .nxc import _ANSI, ANON, add_shares
from .store import Engagement

_HEAD = re.compile(r"IP:\s*(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})")
_ROW = re.compile(r"^\s*(\S(?:[^\t]{0,78}?\S)?)\s*(?:\t|\s{2,})\s*(NO ACCESS|READ ONLY|WRITE ONLY|READ, WRITE)\b")
_SAFE = re.compile(r"^[^\x00-\x1f\x7f]{1,80}$")  # share names end up in terminal output and reports
_PERM = {"NO ACCESS": "", "READ ONLY": "READ", "WRITE ONLY": "WRITE", "READ, WRITE": "READ,WRITE"}


def _who(line: str) -> str:
    low = line.lower()
    if "guest" in low:
        return "guest"
    if "null" in low or "anonymous" in low:
        return ANON
    return "?"  # authenticated; smbmap does not print which account


def parse(text: str) -> list[dict]:
    """[{ip, port, shares: [(name, perm, who)]}] per host block."""
    out: list[dict] = []
    cur: dict | None = None
    in_table = False
    for raw in text.splitlines():
        line = _ANSI.sub("", raw).rstrip()
        m = _HEAD.search(line)
        if m:
            try:
                ipaddress.ip_address(m.group(1))
            except ValueError:
                cur = None
                continue
            cur = {"ip": m.group(1), "port": int(m.group(2)), "who": _who(line), "shares": []}
            out.append(cur)
            in_table = False
            continue
        if cur is None:
            continue
        s = line.strip()
        if s.startswith("Disk") and "Permissions" in s:
            in_table = True
            continue
        if not in_table or s.startswith("----"):
            continue
        rm = _ROW.match(line)
        if rm and _SAFE.match(rm.group(1)):
            cur["shares"].append((rm.group(1), _PERM[rm.group(2)], cur["who"]))
        elif not s:
            in_table = False
    return [b for b in out if b["shares"]]


def looks_like(text: str) -> bool:
    return "Permissions" in text and bool(_HEAD.search(text)) and bool(parse(text))


def merge(eng: Engagement, blocks: list[dict]) -> dict:
    st = {"shares": 0, "skipped_scope": 0, "unknown": []}
    for b in blocks:
        if not eng.in_scope(b["ip"]):
            st["skipped_scope"] += 1
            continue
        h = eng.host(b["ip"])
        if h is None:
            st["unknown"].append(b["ip"])
            continue
        st["shares"] += add_shares(h, b["shares"], b["port"])
    return st
