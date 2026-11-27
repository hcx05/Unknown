"""secretsdump / hashdump style lines -> hash credentials (bookkeeping only).

  [DOMAIN\\]user:RID:LMHASH:NTHASH:::

Machine accounts (ending in $) are skipped unless keep_machine is set.
"""

from __future__ import annotations

import re

from .store import Credential, Engagement

_LINE = re.compile(r"^(?:([A-Za-z0-9.-]{1,64})\\)?([^:\\\s]{1,128}):(\d{1,10}):([0-9a-fA-F]{32}):([0-9a-fA-F]{32}):::\s*$")
_USER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._$-]{0,127}$")
EMPTY_NT = "31d6cfe0d16ae931b73c59d7e0c089c0"
# NetExec --sam / --ntds prints the same lines behind "SMB  <ip>  445  <name>"
_NXC_PREFIX = re.compile(r"^[A-Z][A-Z0-9]{1,9}\s+\S+\s+\d{1,5}\s+\S+\s+")


def parse(text: str) -> list[dict]:
    out = []
    for raw in text.splitlines():
        line = re.sub(r"\x1b\[[0-9;]*m", "", raw).strip()
        m = _LINE.match(_NXC_PREFIX.sub("", line, count=1))
        if m and _USER.match(m.group(2)):
            out.append({"domain": m.group(1) or "", "user": m.group(2), "rid": int(m.group(3)),
                        "lm": m.group(4).lower(), "nt": m.group(5).lower()})
    return out


_NTDS = re.compile(r"(?i)\b(?:DRSUAPI|NTDS\.dit|just[- ]dc|dumping domain credentials|domain credentials \(domain|using the dcsync method)\b")
_SAM = re.compile(r"(?i)dumping (?:local )?sam hashes")


def source_of(text: str) -> str:
    """Label the dump by where it came from: domain NTDS/DCSync vs a local SAM,
    else a generic secretsdump. Only affects bookkeeping, not scope."""
    if _NTDS.search(text):
        return "secretsdump-ntds"
    if _SAM.search(text):
        return "secretsdump-sam"
    return "secretsdump"


def looks_like(text: str) -> bool:
    lines = [l for l in text.splitlines() if l.strip()]
    hits = len(parse(text))
    return hits > 0 and hits * 3 >= len(lines)   # dumps carry banner lines around the hashes


def merge(eng: Engagement, rows: list[dict], keep_machine: bool = False, source: str = "secretsdump") -> dict:
    st = {"new": 0, "machine": 0, "empty": 0, "source": source}
    for r in rows:
        if r["user"].endswith("$") and not keep_machine:
            st["machine"] += 1
            continue
        if r["nt"] == EMPTY_NT:
            st["empty"] += 1   # blank password / disabled; not useful
            continue
        before = len(eng.creds)
        eng.add_cred(Credential(user=r["user"], secret=f"{r['lm']}:{r['nt']}", kind="hash",
                                domain=r["domain"], source=source))
        st["new"] += len(eng.creds) - before
    return st
