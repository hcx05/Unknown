"""onesixtyone results -> SNMP community strings that answered.

Line format: `10.129.14.128 [public] Linux host 5.11.0-34-generic …`.
The community names are stored on the host's 161/udp service (created if
missing) under scripts["snmp-communities"]; the sysDescr text is not kept.
"""

from __future__ import annotations

import ipaddress
import re

from .nxc import _ANSI
from .store import Engagement, Service

_LINE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})\s+\[([\x21-\x7e]{1,64})\]\s")


def parse(text: str) -> list[tuple[str, str]]:
    out = []
    for raw in text.splitlines():
        m = _LINE.match(_ANSI.sub("", raw).strip() + " ")
        if not m:
            continue
        try:
            ipaddress.ip_address(m.group(1))
        except ValueError:
            continue
        if (m.group(1), m.group(2)) not in out:
            out.append((m.group(1), m.group(2)))
    return out


def looks_like(text: str) -> bool:
    lines = [l for l in text.splitlines() if l.strip() and not l.startswith(("Scanning", "Logging"))]
    hits = parse(text)
    return bool(hits) and len(hits) * 2 >= len(lines)


DEFAULTS = {"public", "private", "manager", "cisco", "community", "snmp", "admin"}


def shown(community: str, reveal: bool = False) -> str:
    """Well-known defaults are printed as-is; anything else is a secret."""
    from .report import mask
    return community if reveal or community.lower() in DEFAULTS else mask(community)


def communities(svc: Service) -> list[str]:
    return [x for x in (svc.scripts or {}).get("snmp-communities", "").split(",") if x]


def merge(eng: Engagement, rows: list[tuple[str, str]]) -> dict:
    st = {"added": 0, "skipped_scope": 0, "unknown": []}
    for ip, community in rows:
        if not eng.in_scope(ip):
            st["skipped_scope"] += 1
            continue
        h = eng.host(ip)
        if h is None:
            if ip not in st["unknown"]:
                st["unknown"].append(ip)
            continue
        svc = h.service(161, "udp")
        if svc is None:
            svc = Service(port=161, proto="udp", name="snmp")
            h.services.append(svc)
            h.services.sort(key=lambda x: (x.proto, x.port))
        have = communities(svc)
        if community not in have:
            svc.scripts["snmp-communities"] = ",".join(have + [community])
            st["added"] += 1
    return st
