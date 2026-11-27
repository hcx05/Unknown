"""ODAT (`odat all` / `sidguesser` / `passwordguesser`) console output ->
valid Oracle SIDs and working credentials on the host's TNS listener.

    [2] (10.0.0.5:1521): Searching valid SIDs
    [+] 'XE' is a valid SID. Continue...
    [+] Valid credentials found: scott/tiger. Continue...
"""

from __future__ import annotations

import ipaddress
import re

from .nxc import _ANSI
from .store import Credential, Engagement, Service

_TARGET = re.compile(r"\((\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})\)|target\s+(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})")
_SID = re.compile(r"\[\+\]\s+'([A-Za-z0-9_$#.]{1,30})'\s+is a valid SID")
_CRED = re.compile(r"\[\+\]\s+Valid credentials found:\s+([A-Za-z0-9_$#.]{1,30})/(\S{0,128}?)\.?\s+Continue")
_USER = re.compile(r"^[A-Za-z][A-Za-z0-9_$#]{0,29}$")


def parse(text: str) -> dict:
    out = {"ip": "", "port": 1521, "sids": [], "creds": []}
    for raw in text.splitlines():
        line = _ANSI.sub("", raw).strip()
        m = _TARGET.search(line)
        if m and not out["ip"]:
            ip, port = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
            try:
                out["ip"], out["port"] = str(ipaddress.ip_address(ip)), int(port)
            except ValueError:
                pass
        m = _SID.search(line)
        if m and m.group(1).upper() not in out["sids"]:
            out["sids"].append(m.group(1).upper())
        m = _CRED.search(line)
        if m and _USER.match(m.group(1)) and (m.group(1), m.group(2)) not in out["creds"]:
            out["creds"].append((m.group(1), m.group(2)))
    return out


def looks_like(text: str) -> bool:
    p = parse(text)
    return bool(p["ip"]) and bool(p["sids"] or p["creds"])


def merge(eng: Engagement, p: dict) -> dict:
    st = {"skipped_scope": False, "unknown": False, "new_creds": 0, "sids": 0}
    ip = p["ip"]
    if not eng.in_scope(ip):
        st["skipped_scope"] = True
        return st
    h = eng.host(ip)
    if h is None:
        st["unknown"] = True
        return st
    svc = h.service(p["port"])
    if svc is None:
        svc = Service(port=p["port"], name="oracle-tns")
        h.services.append(svc)
        h.services.sort(key=lambda x: (x.proto, x.port))
    have = [x for x in svc.scripts.get("oracle-sids", "").split(",") if x]
    new = [s for s in p["sids"] if s not in have]
    if new:
        svc.scripts["oracle-sids"] = ",".join(have + new)
        st["sids"] = len(new)
    for user, pw in p["creds"]:
        before = len(eng.creds)
        c = eng.add_cred(Credential(user=user, secret=pw, kind="password", source="odat"))
        st["new_creds"] += len(eng.creds) - before
        where = f"{ip}:oracle"
        if where not in c.valid_on:
            c.valid_on.append(where)
    return st
