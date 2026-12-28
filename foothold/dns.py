"""`dig axfr <zone> @<server>` output -> host names and a zone-transfer marker.

A records whose address is a known in-scope host add the name to that host;
in-scope addresses not yet in the engagement are only reported (no host is
created from DNS alone). A successful transfer is recorded on the server's
53/tcp service so `observe` proposes the finding.
"""

from __future__ import annotations

import ipaddress
import re

from .nxc import _ANSI
from .store import Engagement, Service

_RR = re.compile(r"^(\S{1,253}?)\.?\s+\d+\s+IN\s+(A|AAAA|SOA|NS|CNAME|MX|TXT|PTR|SRV)\s+(\S.*)$")
_SERVER = re.compile(r"^;;\s*SERVER:\s*([0-9a-fA-F.:]+)#\d+")
_SERVER_PORT = re.compile(r"^;;\s*SERVER:\s*[0-9a-fA-F.:]+#(\d{1,5})\b")
_AT = re.compile(r"<<>>.*\baxfr\b.*@(\d{1,3}(?:\.\d{1,3}){3})", re.I)
_NAME = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9_-]{1,63}(?:\.[A-Za-z0-9_-]{1,63})+$")


def parse(text: str) -> dict:
    """{server, zone, records: n, a: [(name, ip)]}"""
    out = {"server": "", "zone": "", "records": 0, "a": [], "port": 53}
    for raw in text.splitlines():
        line = _ANSI.sub("", raw).strip()
        mp = _SERVER_PORT.match(line)
        if mp and 0 < int(mp.group(1)) < 65536:
            out["port"] = int(mp.group(1))   # `dig -p 5353 …` answers from a non-standard port
        m = _AT.search(line) or _SERVER.match(line)
        if m and not out["server"]:
            out["server"] = m.group(1)
            continue
        r = _RR.match(line)
        if not r:
            continue
        out["records"] += 1
        name, rtype, data = r.group(1).lower(), r.group(2), r.group(3).strip()
        if rtype == "SOA" and not out["zone"]:
            out["zone"] = name
        if rtype == "A" and _NAME.match(name):
            try:
                ip = str(ipaddress.ip_address(data.split()[0]))
            except ValueError:
                continue
            if (name, ip) not in out["a"]:
                out["a"].append((name, ip))
    return out


def looks_like(text: str) -> bool:
    p = parse(text)
    return p["records"] >= 2 and bool(p["zone"]) and "IN" in text


def looks_like_dnsenum(text: str) -> bool:
    return bool(re.search(r"(?m)^dnsenum(?:\.pl)? VERSION:", text[:2000])) and bool(parse(text)["a"])


def parse_dnsenum(text: str) -> dict:
    """dnsenum prints dig-style records; the zone-transfer section is only
    trusted when dnsenum reports records under it (no SOA bookkeeping here)."""
    p = parse(text)
    p["zone"] = ""          # never mark a zone transfer from dnsenum output
    p["server"] = ""
    p["names"] = []
    return p


# gobuster dns: "Found: dev.example.htb" or, with --show-ips, "Found: dev.example.htb [10.0.0.5, ::1]"
_GB = re.compile(r"^Found:\s+([A-Za-z0-9_.-]{1,253}?)\.?(?:\s+\[([0-9a-fA-F.:, ]{1,400})\])?$")


def parse_gobuster(text: str) -> dict:
    """Same shape as parse() plus `names` (found names without an address)."""
    out = {"server": "", "zone": "", "records": 0, "a": [], "names": []}
    for raw in text.splitlines():
        m = _GB.match(_ANSI.sub("", raw).strip())
        if not m or not _NAME.match(m.group(1)):
            continue
        name = m.group(1).lower()
        out["records"] += 1
        ips = []
        for part in (m.group(2) or "").split(","):
            try:
                ips.append(str(ipaddress.ip_address(part.strip())))
            except ValueError:
                continue
        for ip in ips:
            if ipaddress.ip_address(ip).version == 4 and (name, ip) not in out["a"]:
                out["a"].append((name, ip))
        if not ips and name not in out["names"]:
            out["names"].append(name)
    return out


def merge(eng: Engagement, p: dict) -> dict:
    st = {"names": 0, "unscanned": [], "out_of_scope": 0, "server_marked": False}
    for name, ip in p["a"]:
        if ipaddress.ip_address(ip).is_loopback:
            continue
        if not eng.in_scope(ip):
            st["out_of_scope"] += 1
            continue
        h = eng.host(ip)
        if h is None:
            if ip not in st["unscanned"]:
                st["unscanned"].append(ip)
            continue
        if name not in h.hostnames:
            h.hostnames.append(name)
            st["names"] += 1
    srv = p["server"]
    if srv and p["zone"] and eng.in_scope(srv) and eng.host(srv) is not None:
        h = eng.host(srv)
        port = p.get("port", 53)
        svc = h.service(port) or h.service(port, "udp")
        if svc is None:
            svc = Service(port=port, name="domain")
            h.services.append(svc)
            h.services.sort(key=lambda x: (x.proto, x.port))
        svc.scripts["dns-zone-transfer"] = f"AXFR {p['zone']}: {p['records']} records (SOA/NS/A …)"
        st["server_marked"] = True
    return st
