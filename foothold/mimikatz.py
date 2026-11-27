"""mimikatz console output -> credentials.

`sekurlsa::logonpasswords` blocks:
     * Username : bob
     * Domain   : LAB
     * NTLM     : 31d6cfe0d16ae931b73c59d7e0c089c0
     * Password : (null)
`lsadump::sam`:
    User : Administrator
      Hash NTLM: 31d6cfe0d16ae931b73c59d7e0c089c0

Machine accounts (`WS01$`), empty and `(null)` values are skipped. The output
names no target address, so nothing is marked as valid anywhere.
"""

from __future__ import annotations

import re

from .nxc import _ANSI
from .store import Credential, Engagement

_FIELD = re.compile(r"^\*\s*(Username|Domain|NTLM|Password)\s*:\s?(.*)$")
_SAM_USER = re.compile(r"^User\s*:\s*(\S{1,64})\s*$")
_SAM_HASH = re.compile(r"^Hash NTLM:\s*([0-9a-fA-F]{32})\s*$")
_NT = re.compile(r"^[0-9a-fA-F]{32}$")
_USER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,63}$")
_DOMAIN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
EMPTY_NT = "31d6cfe0d16ae931b73c59d7e0c089c0"


def parse(text: str) -> list[dict]:
    """[{user, domain, kind: hash|password, secret}] unique, in order."""
    out: list[dict] = []
    cur: dict = {}
    sam_user = ""

    def add(user: str, domain: str, kind: str, secret: str) -> None:
        user, domain, secret = user.strip(), domain.strip(), secret.strip()
        if not user or user.endswith("$") or not _USER.match(user) or user.lower() == "(null)":
            return
        if domain and (domain.lower() == "(null)" or not _DOMAIN.match(domain)):
            domain = ""
        if not secret or secret.lower() == "(null)" or len(secret) > 256 or (kind == "hash" and secret.lower() == EMPTY_NT):
            return
        row = {"user": user, "domain": domain, "kind": kind, "secret": secret}
        if row not in out:
            out.append(row)

    for raw in text.splitlines():
        line = _ANSI.sub("", raw).strip()
        m = _FIELD.match(line)
        if m:
            key, val = m.group(1), m.group(2)
            if key == "Username":
                cur = {"user": val}
            elif key == "Domain":
                cur["domain"] = val
            elif key == "NTLM" and _NT.match(val.strip()):
                add(cur.get("user", ""), cur.get("domain", ""), "hash", val.lower())
            elif key == "Password":
                add(cur.get("user", ""), cur.get("domain", ""), "password", val)
            continue
        m = _SAM_USER.match(line)
        if m:
            sam_user = m.group(1)
            continue
        m = _SAM_HASH.match(line)
        if m and sam_user:
            add(sam_user, "", "hash", m.group(1).lower())
            sam_user = ""
    return out


def looks_like(text: str) -> bool:
    return ("mimikatz" in text.lower() or "* Username :" in text or "Hash NTLM:" in text) and bool(parse(text))


def merge(eng: Engagement, rows: list[dict]) -> dict:
    st = {"new": 0, "passwords": 0, "hashes": 0}
    for r in rows:
        before = len(eng.creds)
        eng.add_cred(Credential(user=r["user"], secret=r["secret"], kind=r["kind"], domain=r["domain"], source="mimikatz"))
        if len(eng.creds) > before:
            st["new"] += 1
            st["passwords" if r["kind"] == "password" else "hashes"] += 1
    return st
