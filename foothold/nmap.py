"""Parse nmap output (XML via -oX, or greppable via -oG) into hosts/services.

Scan output is untrusted data: banners and script output are stored as text and
never interpreted as instructions or executed.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from .store import Engagement, Host, Service

MAX_SCRIPT_OUTPUT = 4000  # keep the JSON readable; full output stays in the scan file


def _clip(s: str) -> str:
    s = (s or "").strip()
    return s if len(s) <= MAX_SCRIPT_OUTPUT else s[:MAX_SCRIPT_OUTPUT] + " …[truncated]"


def parse_xml(text: str) -> list[Host]:
    # nmap XML never needs DTD/entity expansion; refuse it to avoid entity bombs.
    if "<!ENTITY" in text:
        raise ValueError("refusing XML with entity declarations")
    root = ET.fromstring(text)
    hosts: list[Host] = []
    for h in root.iter("host"):
        status = h.find("status")
        if status is not None and status.get("state") not in (None, "up"):
            continue
        ip = ""
        for a in h.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                ip = a.get("addr", "")
                break
        if not ip:
            continue
        host = Host(ip=ip)
        for hn in h.iter("hostname"):
            name = hn.get("name")
            if name and name not in host.hostnames:
                host.hostnames.append(name)
        osmatch = h.find("os/osmatch")
        if osmatch is not None:
            host.os = osmatch.get("name", "")
        for p in h.iter("port"):
            state = p.find("state")
            if state is None or state.get("state") not in ("open", "open|filtered"):
                continue
            svc_el = p.find("service")
            svc = Service(port=int(p.get("portid")), proto=p.get("protocol", "tcp"))
            if svc_el is not None:
                svc.name = svc_el.get("name", "")
                svc.product = svc_el.get("product", "")
                svc.version = svc_el.get("version", "")
                svc.extra = svc_el.get("extrainfo", "")
                if svc.name == "http" and svc_el.get("tunnel") == "ssl":
                    svc.name = "https"
                if not host.os and svc_el.get("ostype"):
                    host.os = svc_el.get("ostype")
            for sc in p.findall("script"):
                svc.scripts[sc.get("id", "?")] = _clip(sc.get("output", ""))
            host.services.append(svc)
        # host-level scripts (smb-os-discovery etc.) are attached to a pseudo key
        hs = h.find("hostscript")
        if hs is not None:
            for sc in hs.findall("script"):
                for s in host.services:
                    if s.port in (445, 139):
                        s.scripts[sc.get("id", "?")] = _clip(sc.get("output", ""))
                        break
        hosts.append(host)
    return hosts


_GREP_HOST = re.compile(r"^Host:\s+(\S+)\s+\(([^)]*)\)\s+Ports:\s+(.*?)(?:\t|$)")


def parse_greppable(text: str) -> list[Host]:
    hosts: dict[str, Host] = {}
    for line in text.splitlines():
        m = _GREP_HOST.match(line)
        if not m:
            continue
        ip, hn, ports = m.groups()
        host = hosts.setdefault(ip, Host(ip=ip))
        if hn and hn not in host.hostnames:
            host.hostnames.append(hn)
        for entry in ports.split(","):
            f = entry.strip().split("/")
            if len(f) < 5 or f[1] not in ("open", "open|filtered"):
                continue
            host.services.append(
                Service(port=int(f[0]), proto=f[2] or "tcp", name=f[4], product=(f[6] if len(f) > 6 else "").strip())
            )
    return list(hosts.values())


def parse_file(path: str | Path) -> list[Host]:
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    head = text.lstrip()[:200]
    if head.startswith("<?xml") or "<nmaprun" in head:
        return parse_xml(text)
    if "Ports:" in text:
        return parse_greppable(text)
    raise ValueError("unrecognised nmap output; use -oX (XML) or -oG (greppable)")


def merge(eng: Engagement, hosts: list[Host]) -> dict:
    """Merge scanned hosts into the engagement. Returns counts for reporting."""
    stats = {"hosts_new": 0, "services_new": 0, "services_updated": 0, "out_of_scope": []}
    for h in hosts:
        if not eng.in_scope(h.ip):  # empty scope authorises nothing
            stats["out_of_scope"].append(h.ip)
            continue
        existing = eng.host(h.ip)
        if existing is None:
            existing = eng.host(h.ip, create=True)
            stats["hosts_new"] += 1
        for n in h.hostnames:
            if n not in existing.hostnames:
                existing.hostnames.append(n)
        if h.os and not existing.os:
            existing.os = h.os
        for s in h.services:
            cur = existing.service(s.port, s.proto)
            if cur is None:
                existing.services.append(s)
                stats["services_new"] += 1
            else:
                changed = False
                for attr in ("name", "product", "version", "extra"):
                    val = getattr(s, attr)
                    if val and val != getattr(cur, attr):
                        setattr(cur, attr, val)
                        changed = True
                if s.scripts:
                    cur.scripts.update(s.scripts)
                    changed = True
                stats["services_updated"] += int(changed)
        existing.services.sort(key=lambda x: (x.proto, x.port))
    return stats
