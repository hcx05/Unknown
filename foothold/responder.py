"""Responder captures -> NetNTLM hash credentials (to crack offline).

Accepts the console output (`[SMB] NTLMv2-SSP Hash : user::DOMAIN:...`) and
the per-protocol log files (`logs/SMB-NTLMv2-SSP-<ip>.txt`, one hash per
line). Only the first capture per account is kept: Responder logs many
challenges for the same user. Hashes are stored like any secret (masked in
output). Clients outside scope are skipped when the client IP is known.
"""

from __future__ import annotations

import ipaddress
import re

from .nxc import _ANSI
from .store import Credential, Engagement

CRACK_NOTE = "08-Password-Attacks/Hashcat-and-CeWL.md"
_V2 = re.compile(r"^([^:\s]{1,128})::([^:\s]{1,253}):[0-9a-fA-F]{16}:[0-9a-fA-F]{32}:[0-9a-fA-F]{20,}$")
_V1 = re.compile(r"^([^:\s]{1,128})::([^:\s]{1,253}):[0-9a-fA-F]{48}:[0-9a-fA-F]{48}:[0-9a-fA-F]{16}$")
_CONSOLE = re.compile(r"NTLMv[12](?:-SSP)?\s+Hash\s*:\s*(\S+)")
_CLIENT = re.compile(r"NTLMv[12](?:-SSP)?\s+Client\s*:\s*(\S+)")
_USER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._$-]{0,127}$")


def parse(text: str) -> list[dict]:
    """[{user, domain, hash, kind, client}] in order of appearance."""
    out = []
    client = ""
    for raw in text.splitlines():
        line = _ANSI.sub("", raw).strip()
        m = _CLIENT.search(line)
        if m:
            client = m.group(1)
            continue
        m = _CONSOLE.search(line)
        candidate = m.group(1) if m else line
        for kind, rx in (("netntlmv2", _V2), ("netntlmv1", _V1)):
            hm = rx.match(candidate)
            if hm and _USER.match(hm.group(1)):
                out.append({"user": hm.group(1), "domain": hm.group(2), "hash": candidate,
                            "kind": kind, "client": client if m else ""})
                break
    return out


def looks_like(text: str) -> bool:
    if "NTLMv" in text and _CONSOLE.search(_ANSI.sub("", text)):
        return True
    lines = [l for l in text.splitlines() if l.strip()]
    return bool(lines) and sum(1 for l in lines if _V2.match(l.strip()) or _V1.match(l.strip())) * 2 >= len(lines)


def merge(eng: Engagement, rows: list[dict]) -> dict:
    st = {"new": 0, "dup": 0, "skipped_scope": 0, "users": []}
    have = {(c.user.lower(), eng.canonical_domain(c.domain).lower()) for c in eng.creds if c.kind.startswith("netntlm")}
    for r in rows:
        if r["client"]:
            try:
                ipaddress.ip_address(r["client"])
                if not eng.in_scope(r["client"]):
                    st["skipped_scope"] += 1
                    continue
            except ValueError:
                pass
        key = (r["user"].lower(), eng.canonical_domain(r["domain"]).lower())
        if key in have:
            st["dup"] += 1
            continue
        have.add(key)
        eng.add_cred(Credential(user=r["user"], secret=r["hash"], kind=r["kind"], domain=r["domain"],
                                source="responder" + (f" ({r['client']})" if r["client"] else "")))
        st["new"] += 1
        st["users"].append(r["user"])
    return st


CRACKABLE = ("netntlm", "krb5", "ipmi", "crypt")  # captured challenge/ticket hashes: useless until cracked


def uncracked(eng: Engagement) -> list[str]:
    """Accounts with a captured NetNTLM / Kerberos roast hash but no password yet (unique, in order)."""
    pw = {(c.user.lower(), eng.canonical_domain(c.domain).lower()) for c in eng.creds if c.kind == "password"}
    out: list[str] = []
    for c in eng.creds:
        if c.kind.startswith(CRACKABLE) and (c.user.lower(), eng.canonical_domain(c.domain).lower()) not in pw and c.user not in out:
            out.append(c.user)
    return out
