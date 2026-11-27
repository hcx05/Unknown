"""`showmount -e <ip>` output -> NFS exports on the host's 2049/tcp service.

Stored under scripts["nfs-showmount"] in the same shape nmap's nfs-showmount
script uses, so the existing observe rule ("exported to any host") applies.
"""

from __future__ import annotations

import ipaddress
import re

from .nxc import _ANSI
from .store import Engagement, Service

_HEAD = re.compile(r"^Export list for (\S+?):?\s*$")
_ROW = re.compile(r"^(/[^\s\x00-\x1f]{0,200})\s+(\S.{0,200})$")


def parse(text: str) -> list[tuple[str, list[str]]]:
    """[(server ip, ["/path clients", …])]"""
    out: list[tuple[str, list[str]]] = []
    cur: list[str] | None = None
    for raw in text.splitlines():
        line = _ANSI.sub("", raw).strip()
        m = _HEAD.match(line)
        if m:
            try:
                ipaddress.ip_address(m.group(1))
            except ValueError:
                cur = None
                continue
            cur = []
            out.append((m.group(1), cur))
            continue
        if cur is not None:
            r = _ROW.match(line)
            if r:
                cur.append(f"{r.group(1)} {r.group(2)}")
    return [(ip, rows) for ip, rows in out if rows]


def looks_like(text: str) -> bool:
    return "Export list for" in text and bool(parse(text))


def merge(eng: Engagement, servers: list[tuple[str, list[str]]]) -> dict:
    st = {"exports": 0, "skipped_scope": 0, "unknown": []}
    for ip, rows in servers:
        if not eng.in_scope(ip):
            st["skipped_scope"] += 1
            continue
        h = eng.host(ip)
        if h is None:
            st["unknown"].append(ip)
            continue
        svc = h.service(2049)
        if svc is None:
            svc = Service(port=2049, name="nfs")
            h.services.append(svc)
            h.services.sort(key=lambda x: (x.proto, x.port))
        have = svc.scripts.get("nfs-showmount", "").splitlines()
        new = [r for r in rows if r not in have]
        if new:
            svc.scripts["nfs-showmount"] = "\n".join(have + new)
            st["exports"] += len(new)
    return st
