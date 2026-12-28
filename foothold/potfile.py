"""Link cracked results (hashcat potfile / --show output) back to accounts.

Recognised lines (hash:plaintext):
  NT hash            <32 hex>:<plain>             -> matches a stored hash credential
  Kerberoast (TGS)   $krb5tgs$<etype>$*user$realm$spn*$...:<plain>
  AS-REP             $krb5asrep$<etype>$user@realm:...:<plain>
  NetNTLMv2          user::domain:<challenge>:<proof>:<blob>:<plain>
  crypt (shadow)     $6$salt$hash:<plain>          -> matches a stored crypt credential (john.pot too)

Each result becomes a password credential with source "cracked (<type>)".
Plaintexts are stored like any other secret (masked in output by default).
"""

from __future__ import annotations

import re

from .store import Credential, Engagement

_NT = re.compile(r"^([0-9a-fA-F]{32}):(.*)$")
_TGS = re.compile(r"^\$krb5tgs\$\d+\$\*([^$*:]{1,128})\$([^$*:]{1,253})\$[^*]*\*\$[0-9a-fA-F]+\$[0-9a-fA-F]+:(.*)$")
_ASREP = re.compile(r"^\$krb5asrep\$\d+\$([^@:$]{1,128})@([^:$]{1,253}):[0-9a-fA-F]+\$[0-9a-fA-F]+:(.*)$")
_NETNTLM = re.compile(r"^([^:\s]{1,128})::([^:\s]{1,253}):[0-9a-fA-F]{16}:[0-9a-fA-F]{32}:[0-9a-fA-F]+:(.*)$")
_IPMI = re.compile(r"^([0-9a-fA-F]{40,1024}:[0-9a-fA-F]{40}):(.*)$")  # hashcat -m 7300: salt:hash:plain
_CRYPT = re.compile(r"^(\$(?:1|5|6|y|gy|7|2[abxy])\$[^\s:;*!\\]{8,400}):(.*)$")  # crypt(5): never ':' ';' '*' '!' '\\'
_DES = re.compile(r"^([./0-9A-Za-z]{13}):(.*)$")  # traditional DES crypt, hashcat -m 1500
_HEXPLAIN = re.compile(r"^\$HEX\[([0-9a-fA-F]*)\]$")
_USER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._$-]{0,127}$")


def _plain(s: str) -> str:
    """hashcat writes plaintexts containing ':' or non-ASCII as $HEX[..]."""
    m = _HEXPLAIN.match(s)
    if m and len(m.group(1)) % 2 == 0:
        from .nxc import _CTRL  # a decoded $HEX[] can hold any byte; never keep control chars
        return _CTRL.sub("", bytes.fromhex(m.group(1)).decode("utf-8", errors="replace"))
    return s


_DOMAIN_OK = re.compile(r"^[A-Za-z0-9.-]{0,253}$")


def parse(text: str) -> list[tuple[str, str, str, str]]:
    """[(type, user or nt-hash, domain, plaintext)]."""
    out = []
    from .nxc import _ANSI
    for raw in text.splitlines():
        line = _ANSI.sub("", raw).strip()
        for kind, rx in (("kerberoast", _TGS), ("asrep", _ASREP), ("netntlmv2", _NETNTLM), ("ipmi", _IPMI), ("crypt", _CRYPT), ("crypt", _DES), ("nt", _NT)):
            m = rx.match(line)
            if m:
                if kind == "ipmi":
                    out.append((kind, m.group(1).lower(), "", _plain(m.group(2))))
                elif kind == "crypt":
                    out.append((kind, m.group(1), "", _plain(m.group(2))))  # case matters in crypt hashes
                elif kind == "nt":
                    if re.fullmatch(r"[0-9a-fA-F]{32}", m.group(2)):
                        break  # an LM:NT pair, not a cracked result
                    out.append((kind, m.group(1).lower(), "", _plain(m.group(2))))
                elif _USER.match(m.group(1)) and _DOMAIN_OK.match(m.group(2) or ""):
                    out.append((kind, m.group(1), m.group(2), _plain(m.group(3))))
                break
    return out


def looks_like(text: str) -> bool:
    lines = [l for l in text.splitlines() if l.strip()]
    if not lines:
        return False
    hits = len(parse(text))
    return hits > 0 and hits * 2 >= len(lines)


def merge(eng: Engagement, rows: list[tuple[str, str, str, str]]) -> dict:
    st = {"new": 0, "unmatched": 0, "users": []}
    for kind, who, domain, plain in rows:
        if not plain:
            continue
        if kind in ("nt", "ipmi", "crypt"):
            if kind == "crypt":
                owners = [c for c in eng.creds if c.kind == "crypt" and c.secret == who]
            elif kind == "nt":
                owners = [c for c in eng.creds if c.kind == "hash" and c.secret.lower().rsplit(":", 1)[-1] == who]
            else:
                owners = [c for c in eng.creds if c.kind == "ipmi" and c.secret.lower() == who]
            if not owners:
                st["unmatched"] += 1
                continue
            targets = [(c.user, c.domain) for c in owners]
        else:
            targets = [(who, domain)]
        for user, dom in targets:
            before = len(eng.creds)
            eng.add_cred(Credential(user=user, secret=plain, kind="password", domain=dom, source=f"cracked ({kind})"))
            if len(eng.creds) > before:
                st["new"] += 1
                st["users"].append(user)
    return st
