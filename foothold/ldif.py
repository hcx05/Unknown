"""ldapsearch / windapsearch LDIF output -> user list with tags.

Reads user entries (`sAMAccountName` present, objectClass user/person or a
userAccountControl value) and derives the same tags as BloodHound:
  asrep       userAccountControl has DONT_REQ_PREAUTH (0x400000)
  disabled    userAccountControl has ACCOUNTDISABLE (0x2)
  spn         servicePrincipalName present (krbtgt excluded)
  admincount  adminCount: 1
  desc-pw     description looks like it holds a password (text not stored)
Base64 values (`attr:: …`) are decoded; folded lines are joined.
"""

from __future__ import annotations

import base64
import binascii
import re

from .users import desc_has_password, valid

_ATTR = re.compile(r"^([A-Za-z][A-Za-z0-9-]{0,63})(::?)\s?(.*)$")
UAC_DISABLED = 0x2
UAC_NO_PREAUTH = 0x400000


def _entries(text: str):
    cur: dict[str, list[str]] = {}
    last = ""
    for raw in text.splitlines() + [""]:
        if raw.startswith(" ") and last:  # RFC 2849 continuation line
            cur[last][-1] += raw[1:]
            continue
        line = raw.rstrip("\r")
        if not line.strip():
            if cur:
                yield cur
            cur, last = {}, ""
            continue
        if line.startswith("#"):
            continue
        m = _ATTR.match(line)
        if not m:
            last = ""
            continue
        key, sep, val = m.group(1).lower(), m.group(2), m.group(3)
        if sep == "::":
            try:
                val = base64.b64decode(val, validate=True).decode("utf-8", errors="replace")
            except (binascii.Error, ValueError):
                val = ""
        cur.setdefault(key, []).append(val)
        last = key


def parse(text: str) -> list[tuple[str, list[str]]]:
    out = []
    for e in _entries(text):
        name = (e.get("samaccountname") or [""])[0].strip()
        classes = {c.strip().lower() for c in e.get("objectclass", [])}
        if not valid(name) or name.endswith("$") or "computer" in classes:
            continue
        if classes and not classes & {"user", "person"}:
            continue
        tags = []
        try:
            uac = int((e.get("useraccountcontrol") or ["0"])[0].strip())
        except ValueError:
            uac = 0
        if uac & UAC_NO_PREAUTH:
            tags.append("asrep")
        if e.get("serviceprincipalname") and name.lower() != "krbtgt":
            tags.append("spn")
        if uac & UAC_DISABLED:
            tags.append("disabled")
        if (e.get("admincount") or [""])[0].strip() == "1":
            tags.append("admincount")
        if any(desc_has_password(d) for d in e.get("description", [])):
            tags.append("desc-pw")
        out.append((name, tags))
    return out


def looks_like(text: str) -> bool:
    return bool(re.search(r"(?im)^samaccountname::?\s", text)) and bool(re.search(r"(?im)^dn::?\s", text))
