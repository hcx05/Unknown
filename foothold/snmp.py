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


# ---- snmpwalk ----
# "iso.3.6.1.2.1.1.1.0 = STRING: "Linux host 5.4.0"" or "SNMPv2-MIB::sysDescr.0 = STRING: ..."
_WALK = re.compile(r"^(\S{1,200})\s+=\s+([A-Za-z0-9 -]{1,30}):\s?(.{0,1000})$")
_SYS = {"sysdescr": (".3.6.1.2.1.1.1.0", "sysDescr.0"), "sysname": (".3.6.1.2.1.1.5.0", "sysName.0"),
        "contact": (".3.6.1.2.1.1.4.0", "sysContact.0")}
_SECRETISH = re.compile(r"(?i)\b(pass(?:word|wd)?|pwd|secret|token|api[_-]?key)\b\s*[:=]?|\s-p\s?\S|--pass(?:word)?[= ]\S")
_PLAIN = re.compile(r"^[\x20-\x7e]{1,120}$")


def parse_walk(text: str) -> dict:
    out = {"rows": 0, "sysdescr": "", "sysname": "", "contact": "", "secretish": 0}
    for raw in text.splitlines():
        m = _WALK.match(_ANSI.sub("", raw).strip())
        if not m:
            continue
        out["rows"] += 1
        oid, value = m.group(1), m.group(3).strip().strip('"')
        for key, ends in _SYS.items():
            if any(oid.endswith(e) for e in ends) and not out[key] and _PLAIN.match(value):
                out[key] = value
        if _SECRETISH.search(value):
            out["secretish"] += 1
    return out


def looks_like_walk(text: str) -> bool:
    lines = [ln for ln in text.splitlines()[:500] if ln.strip()]  # a sample is enough to decide
    p = parse_walk("\n".join(lines))
    return p["rows"] >= 3 and p["rows"] * 2 >= len(lines) and (p["sysdescr"] or "= STRING:" in text)


def merge_walk(eng: Engagement, ip: str, p: dict) -> dict:
    st = {"skipped_scope": False, "unknown": False}
    if not eng.in_scope(ip):
        st["skipped_scope"] = True
        return st
    h = eng.host(ip)
    if h is None:
        st["unknown"] = True
        return st
    svc = h.service(161, "udp")
    if svc is None:
        svc = Service(port=161, proto="udp", name="snmp")
        h.services.append(svc)
        h.services.sort(key=lambda x: (x.proto, x.port))
    lines = [f"{k} {p[k]}" for k in ("sysdescr", "sysname", "contact") if p[k]]
    lines.append(f"{p['rows']} rows walked")
    if p["secretish"]:
        lines.append(f"{p['secretish']} values look like they carry credentials (content not stored)")
    svc.scripts["snmpwalk"] = "\n".join(lines)
    if p["sysname"] and re.fullmatch(r"[A-Za-z0-9.-]{1,253}", p["sysname"]) and p["sysname"].lower() not in (n.lower() for n in h.hostnames):
        h.hostnames.append(p["sysname"].lower())
    return st
