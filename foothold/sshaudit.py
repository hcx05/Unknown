"""ssh-audit console output -> software, failing algorithms and CVE count
on the host's SSH service. The output carries no target address, so the
caller supplies one (--url ssh://IP or an IP in the file name).

    (gen) banner: SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.3
    (kex) diffie-hellman-group1-sha1 -- [fail] removed (in server) since OpenSSH 6.7
    (cve) CVE-2021-41617 -- (CVSSv2: 7.0) privilege escalation via supplemental groups
"""

from __future__ import annotations

import re

from .nxc import _ANSI
from .store import Engagement, Service

_LINE = re.compile(r"^\((gen|kex|key|enc|mac|cve|fin|rec)\)\s+(\S{1,120})(?:\s+--\s+(.*))?$")
_TARGET_PORT = re.compile(r"^\(gen\)\s+target:\s+\S+?:(\d{1,5})")


def parse(text: str) -> dict:
    # ssh-audit 3.x 的一般輸出沒有 target 行，連到非 22 埠時 port 要靠 --url 補（見 ingest）
    out = {"banner": "", "software": "", "fail": [], "cves": [], "port": 22, "port_in_output": False}
    for raw in text.splitlines():
        line = _ANSI.sub("", raw).strip()
        m = _TARGET_PORT.match(line)
        if m:
            out["port"] = int(m.group(1))
            out["port_in_output"] = True
            continue
        if line.startswith("(gen) banner:"):
            out["banner"] = line.split(":", 1)[1].strip()[:120]
            continue
        if line.startswith("(gen) software:"):
            out["software"] = line.split(":", 1)[1].strip()[:80]
            continue
        m = _LINE.match(line)
        if not m:
            continue
        kind, name, rest = m.group(1), m.group(2), m.group(3) or ""
        if kind == "cve" and re.fullmatch(r"CVE-\d{4}-\d{4,7}", name) and name not in out["cves"]:
            out["cves"].append(name)
        elif kind in ("kex", "key", "enc", "mac") and rest.startswith("[fail]") and re.fullmatch(r"[A-Za-z0-9@._+-]{1,120}", name):
            if f"{kind} {name}" not in out["fail"]:
                out["fail"].append(f"{kind} {name}")
    return out


def looks_like(text: str) -> bool:
    return "(gen) banner:" in text and bool(re.search(r"(?m)^\((kex|key|enc|mac)\) ", _ANSI.sub("", text)))


def merge(eng: Engagement, ip: str, p: dict) -> dict:
    st = {"skipped_scope": False, "unknown": False}
    if not eng.in_scope(ip):
        st["skipped_scope"] = True
        return st
    h = eng.host(ip)
    if h is None:
        st["unknown"] = True
        return st
    svc = h.service(p["port"])
    if svc is None:
        svc = Service(port=p["port"], name="ssh")
        h.services.append(svc)
        h.services.sort(key=lambda x: (x.proto, x.port))
    lines = []
    if p["software"] or p["banner"]:
        lines.append(f"software {p['software'] or p['banner']}")
    if p["fail"]:
        lines.append(f"{len(p['fail'])} failing algorithms: " + ", ".join(p["fail"][:8]) + ("…" if len(p["fail"]) > 8 else ""))
    if p["cves"]:
        lines.append(f"{len(p['cves'])} CVEs listed: " + ", ".join(p["cves"][:6]) + ("…" if len(p["cves"]) > 6 else ""))
    if lines:
        svc.scripts["ssh-audit"] = "\n".join(lines)
    return st
