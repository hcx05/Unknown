"""IPMI 2.0 RAKP hashes from Metasploit's ipmi_dumphashes output.

  [+] 10.0.0.9:623 - IPMI - Hash found: ADMIN:<salt hex>:<sha1 hex>
  [+] 10.0.0.9:623 - IPMI - Hash for user 'ADMIN' matches password 'ADMIN'
Hashes become credentials of kind "ipmi" (crack offline, then import the
hashcat potfile: mode 7300 lines are "salt:hash:plain"). A reported password
match becomes a password credential. Foothold never contacts the BMC.
"""

from __future__ import annotations

import ipaddress
import re

from .nxc import _ANSI
from .store import Credential, Engagement

_HASH = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}):623 - IPMI - Hash found:\s*([^:\s]{1,64}):([0-9a-fA-F]{40,1024}):([0-9a-fA-F]{40})\s*$")
_MATCH = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}):623 - IPMI - Hash for user '([^'\s]{1,64})' matches password '([^'\n]{0,128})'")
_USER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@$-]{0,63}$")


def parse(text: str) -> list[dict]:
    out = []
    for raw in text.splitlines():
        line = _ANSI.sub("", raw).strip()
        m = _HASH.search(line)
        if m and _USER.match(m.group(2)):
            out.append({"ip": m.group(1), "user": m.group(2), "kind": "ipmi", "secret": f"{m.group(3).lower()}:{m.group(4).lower()}"})
            continue
        m = _MATCH.search(line)
        if m and _USER.match(m.group(2)):
            out.append({"ip": m.group(1), "user": m.group(2), "kind": "password", "secret": m.group(3)})
    return out


def looks_like(text: str) -> bool:
    return "- IPMI -" in text and bool(parse(text))


def merge(eng: Engagement, rows: list[dict]) -> dict:
    st = {"hashes": 0, "passwords": 0, "skipped_scope": 0, "hosts": []}
    for r in rows:
        try:
            ipaddress.ip_address(r["ip"])
        except ValueError:
            continue
        if not eng.in_scope(r["ip"]):
            st["skipped_scope"] += 1
            continue
        before = len(eng.creds)
        eng.add_cred(Credential(user=r["user"], secret=r["secret"], kind=r["kind"],
                                source=f"ipmi {r['ip']}" + (" (matched)" if r["kind"] == "password" else "")))
        if len(eng.creds) > before:
            st["hashes" if r["kind"] == "ipmi" else "passwords"] += 1
        h = eng.host(r["ip"])
        if h is not None and r["kind"] == "ipmi":
            svc = h.service(623, "udp")
            if svc is not None:
                svc.scripts["ipmi-hashes"] = "RAKP hash retrieved"
            if r["ip"] not in st["hosts"]:
                st["hosts"].append(r["ip"])
    return st
