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
            portid = p.get("portid") or ""
            if not portid.isdigit() or not 0 < int(portid) < 65536:
                continue
            svc_el = p.find("service")
            svc = Service(port=int(portid), proto=p.get("protocol", "tcp"))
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
            if len(f) < 5 or f[1] not in ("open", "open|filtered") or not f[0].isdigit() or not 0 < int(f[0]) < 65536:
                continue
            host.services.append(
                Service(port=int(f[0]), proto=f[2] or "tcp", name=f[4], product=(f[6] if len(f) > 6 else "").strip())
            )
    return list(hosts.values())


_N_REPORT = re.compile(r"^Nmap scan report for (?:(\S+) \(([0-9a-fA-F:.]+)\)|([0-9a-fA-F:.]+))\s*$")
_N_PORT = re.compile(r"^(\d{1,5})/(tcp|udp)\s+(open|open\|filtered)\s+(\S+)(?:\s+(.*))?$")
_N_SCRIPT = re.compile(r"^\|[_ ]?\s?([A-Za-z0-9-]+):\s?(.*)$")
_N_HOSTSCRIPT = "Host script results:"


def parse_normal(text: str) -> list[Host]:
    """nmap -oN (the human-readable format). Script output lines (`| id: ...`)
    are attached to the preceding port; host-script results go to 445/139."""
    hosts: list[Host] = []
    cur: Host | None = None
    svc: Service | None = None
    script_id = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        m = _N_REPORT.match(line)
        if m:
            name, ip_paren, ip_bare = m.groups()
            cur = Host(ip=ip_paren or ip_bare)
            if name:
                cur.hostnames.append(name)
            hosts.append(cur)
            svc, script_id = None, ""
            continue
        if cur is None:
            continue
        if line.startswith(_N_HOSTSCRIPT):
            script_id = ""
            svc = next((s for s in cur.services if s.port in (445, 139)), None)
            continue
        pm = _N_PORT.match(line)
        if pm:
            port, proto, _state, name, ver = pm.groups()
            svc = Service(port=int(port), proto=proto, name=name)
            if name == "ssl/http":
                svc.name = "https"
            if ver:
                svc.product = _clip(ver)
            cur.services.append(svc)
            script_id = ""
            continue
        if line.startswith("|") and svc is not None:
            sm = _N_SCRIPT.match(line)
            if sm and not line.startswith("|   ") and not line.startswith("|     "):
                script_id = sm.group(1)
                svc.scripts[script_id] = _clip(sm.group(2))
            elif script_id:
                body = line.lstrip("|_ ").rstrip()
                svc.scripts[script_id] = _clip((svc.scripts[script_id] + "\n" + body).strip())
            continue
        if line.startswith("Service Info:") and "OS:" in line and not cur.os:
            cur.os = line.split("OS:", 1)[1].split(";")[0].strip()
            continue
        if not line.strip():
            script_id = ""
    return [h for h in hosts if h.services or h.hostnames]


def parse_file(path: str | Path) -> list[Host]:
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    head = text.lstrip()[:200]
    if head.startswith("<?xml") or "<nmaprun" in head:
        return parse_xml(text)
    if "Ports:" in text:
        return parse_greppable(text)
    if "Nmap scan report for" in text:
        return parse_normal(text)
    raise ValueError("unrecognised nmap output; use -oX (XML), -oG (greppable) or -oN (normal)")


_HOSTNAME = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9_-]{1,63}(?:\.[A-Za-z0-9_-]{1,63})*\.?$")


def _sanitize(h: Host) -> None:
    """Banners and NSE output are attacker-controlled and get printed to the
    terminal later: drop escape sequences and control characters. Hostnames
    must look like DNS names (no Markdown, spaces or paths)."""
    from .nxc import _ANSI
    h.hostnames = [x for x in (_ANSI.sub("", n).strip() for n in h.hostnames) if x and _HOSTNAME.match(x)]
    h.os = _ANSI.sub("", h.os or "")
    for s in h.services:
        for attr in ("name", "product", "version", "extra"):
            setattr(s, attr, _ANSI.sub("", getattr(s, attr) or ""))
        s.scripts = {_ANSI.sub("", k): _ANSI.sub("", v) for k, v in (s.scripts or {}).items() if isinstance(v, str)}


def _is_text_form(val: str, new: Service, cur: Service) -> bool:
    """-oN 與 -oG 沒有分開的 version 欄位，整個 VERSION 欄（例如 "vsftpd 3.0.3"、
    "OpenSSH 8.9p1 Ubuntu 3ubuntu0.10 (Ubuntu Linux; protocol 2.0)"）都放進 product。
    同一個服務已經從 -oX 拿到 product="vsftpd"、version="3.0.3" 時，這段文字只是同一筆
    資料的另一種寫法；拿它蓋掉 product 會讓畫面與報告變成 "vsftpd 3.0.3 3.0.3"。"""
    if not val or new.version or not cur.product or not cur.version:
        return False
    return val == f"{cur.product} {cur.version}" or val.startswith(f"{cur.product} {cur.version} ")


def merge(eng: Engagement, hosts: list[Host]) -> dict:
    """Merge scanned hosts into the engagement. Returns counts for reporting."""
    stats = {"hosts_new": 0, "services_new": 0, "services_updated": 0, "out_of_scope": []}
    import ipaddress
    for h in hosts:
        try:  # the address must be an IP; a crafted one would break every view
            h.ip = str(ipaddress.ip_address(h.ip.strip()))
        except ValueError:
            stats.setdefault("bad_address", 0)
            stats["bad_address"] += 1
            continue
        _sanitize(h)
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
                    if attr == "product" and _is_text_form(val, s, cur):
                        continue  # -oN/-oG 的 VERSION 欄，不蓋掉 -oX 拆好的 product/version
                    if attr == "product" and val and val != cur.product and not s.version and not s.extra:
                        # 文字格式的 product 已經含版本與括號裡的說明；舊的 version/extra 不再對得上
                        cur.version = cur.extra = ""
                    if val and val != getattr(cur, attr):
                        setattr(cur, attr, val)
                        changed = True
                if any(cur.scripts.get(k) != v for k, v in s.scripts.items()):
                    cur.scripts.update(s.scripts)
                    changed = True
                stats["services_updated"] += int(changed)
        existing.services.sort(key=lambda x: (x.proto, x.port))
    return stats
