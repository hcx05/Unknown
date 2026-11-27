"""Uncracked Kerberos roast hashes -> credentials to crack offline.

Recognises hashcat-format lines anywhere in a line (so GetUserSPNs /
GetNPUsers output files, their console output, and NetExec `--kerberoasting`
/ `--asreproast` rows all work):
  $krb5tgs$23$*user$REALM$spn*$<hex>$<hex>
  $krb5tgs$17|18$user$REALM$*spn*$<hex>$<hex>
  $krb5asrep$23$user@REALM:<hex>$<hex>
Lines with a trailing ':plaintext' are cracked results and belong to potfile.
One hash per account and kind is kept. Hashes are masked in output like any
secret. Foothold never requests tickets itself.
"""

from __future__ import annotations

import ipaddress
import re

from .nxc import _ANSI
from .store import Credential, Engagement

_TOKEN = re.compile(r"\$krb5(?:tgs|asrep)\$\S+")
_TGS23 = re.compile(r"^\$krb5tgs\$23\$\*([^$*:]{1,128})\$([^$*:]{1,253})\$[^*]{0,512}\*\$[0-9a-fA-F]{16,}\$[0-9a-fA-F]{16,}$")
_TGSAES = re.compile(r"^\$krb5tgs\$(?:17|18)\$([^$*:]{1,128})\$([^$*:]{1,253})\$\*[^*]{0,512}\*\$[0-9a-fA-F]{16,}\$[0-9a-fA-F]{16,}$")
_ASREP = re.compile(r"^\$krb5asrep\$(?:\d+\$)?([^@:$]{1,128})@([^:$]{1,253}):[0-9a-fA-F]{16,}\$[0-9a-fA-F]{16,}$")
_USER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._$-]{0,127}$")
_NXC_IP = re.compile(r"^[A-Z]{2,6}\s+(\d{1,3}(?:\.\d{1,3}){3})\s+\d{1,5}\s")
KINDS = ("krb5tgs", "krb5asrep")


def parse(text: str) -> list[dict]:
    """[{user, domain, hash, kind, ip}] in order of appearance."""
    out = []
    for raw in text.splitlines():
        line = _ANSI.sub("", raw).strip()
        m = _TOKEN.search(line)
        if not m:
            continue
        tok = m.group(0)
        ipm = _NXC_IP.match(line)
        for kind, rx in (("krb5tgs", _TGS23), ("krb5tgs", _TGSAES), ("krb5asrep", _ASREP)):
            hm = rx.match(tok)
            if hm and _USER.match(hm.group(1)):
                out.append({"user": hm.group(1), "domain": hm.group(2), "hash": tok, "kind": kind,
                            "ip": ipm.group(1) if ipm else ""})
                break
    return out


_ENC = re.compile(r"^\$krb5(?:tgs|asrep)\$(\d{1,2})\$")
_ENC_NAME = {"23": "RC4", "17": "AES128", "18": "AES256"}


def enc_label(secret: str) -> str:
    """Encryption type of a Kerberos roast hash from its hashcat prefix
    ('RC4', 'AES128', 'AES256'), or '' if not a roast hash. RC4 (etype 23)
    cracks far faster offline than AES (17/18)."""
    m = _ENC.match(secret or "")
    return _ENC_NAME.get(m.group(1), "") if m else ""


def crack_hint(secret: str) -> str:
    enc = enc_label(secret)
    if enc == "RC4":
        return "RC4,離線破解較快"
    if enc.startswith("AES"):
        return f"{enc},較慢,需較強字典/算力"
    return ""


def looks_like(text: str) -> bool:
    return ("$krb5" in text and bool(parse(text))) or bool(parse_tables(text))


_DASHES = re.compile(r"-{2,}")


def parse_tables(text: str) -> list[tuple[str, str]]:
    """[(user, tag)] from impacket's account tables printed without -request:
    GetUserSPNs (ServicePrincipalName / Name columns -> "spn") and
    GetNPUsers (Name / MemberOf / … / UAC columns -> "asrep")."""
    lines = [_ANSI.sub("", l.rstrip()) for l in text.splitlines()]
    out: list[tuple[str, str]] = []
    for i in range(len(lines) - 1):
        head, dash = lines[i], lines[i + 1]
        if not dash.strip() or set(dash.strip()) - {"-", " "}:
            continue
        cols = [(m.start(), m.end()) for m in _DASHES.finditer(dash)]
        names = [head[s:e + 2].strip() for s, e in cols]
        if "Name" not in names:
            continue
        if "ServicePrincipalName" in names:
            tag = "spn"
        elif "UAC" in names or names[:2] == ["Name", "MemberOf"]:
            tag = "asrep"
        else:
            continue
        ci = names.index("Name")
        s = cols[ci][0]
        e = cols[ci + 1][0] if ci + 1 < len(cols) else None
        for row in lines[i + 2:]:
            if not row.strip() or row.startswith(("[", "$")):
                break
            name = row[s:e].strip() if e else row[s:].split()[0] if row[s:].split() else ""
            if _USER.match(name) and (name, tag) not in out:
                out.append((name, tag))
    return out


def merge(eng: Engagement, rows: list[dict]) -> dict:
    from . import users
    st = {"new": 0, "dup": 0, "skipped_scope": 0, "users": []}
    have = {(c.user.lower(), eng.canonical_domain(c.domain).lower(), c.kind) for c in eng.creds if c.kind in KINDS}
    for r in rows:
        if r["ip"]:
            try:
                ipaddress.ip_address(r["ip"])
                if not eng.in_scope(r["ip"]):
                    st["skipped_scope"] += 1
                    continue
            except ValueError:
                pass
        # a roastable hash proves the account property, so tag the user list too
        users.merge(eng, [(r["user"], ["spn" if r["kind"] == "krb5tgs" else "asrep"])], "kerberos roast")
        key = (r["user"].lower(), eng.canonical_domain(r["domain"]).lower(), r["kind"])
        if key in have:
            st["dup"] += 1
            continue
        have.add(key)
        eng.add_cred(Credential(user=r["user"], secret=r["hash"], kind=r["kind"], domain=r["domain"],
                                source="kerberoast" if r["kind"] == "krb5tgs" else "as-rep roast"))
        st["new"] += 1
        st["users"].append(r["user"])
    return st
