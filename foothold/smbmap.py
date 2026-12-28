"""smbmap share listing -> SMB share permissions on the host's SMB service.

Handles both the older layout (`[+] Guest session  IP: 10.0.0.5:445  Name: …`)
and smbmap 1.10+ (`[+] IP: 10.0.0.5:445  Name: …  Status: Authenticated`),
followed by the `Disk / Permissions / Comment` table. Recursive file
listings (-R) are ignored. Shares are stored in the same place as NetExec
`--shares` so `show`, `observe` and reports treat them the same.
"""

from __future__ import annotations

import ipaddress
import re

from .nxc import _ANSI, ANON, add_shares
from .store import Engagement

_HEAD = re.compile(r"IP:\s*(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})")
_ROW = re.compile(r"^\s*(\S(?:[^\t]{0,78}?\S)?)\s*(?:\t|\s{2,})\s*(NO ACCESS|READ ONLY|WRITE ONLY|READ, WRITE)\b")
_SAFE = re.compile(r"^[^\x00-\x1f\x7f]{1,80}$")  # share names end up in terminal output and reports
_PERM = {"NO ACCESS": "", "READ ONLY": "READ", "WRITE ONLY": "WRITE", "READ, WRITE": "READ,WRITE"}


def _who(line: str) -> str:
    low = line.lower()
    if "guest" in low:
        return "guest"
    if "null" in low or "anonymous" in low:
        return ANON
    return "?"  # authenticated; smbmap does not print which account


def parse(text: str) -> list[dict]:
    """[{ip, port, shares: [(name, perm, who)]}] per host block."""
    out: list[dict] = []
    cur: dict | None = None
    in_table = False
    for raw in text.splitlines():
        line = _ANSI.sub("", raw).rstrip()
        m = _HEAD.search(line)
        if m:
            try:
                ipaddress.ip_address(m.group(1))
            except ValueError:
                cur = None
                continue
            cur = {"ip": m.group(1), "port": int(m.group(2)), "who": _who(line), "shares": []}
            out.append(cur)
            in_table = False
            continue
        if cur is None:
            continue
        s = line.strip()
        if s.startswith("Disk") and "Permissions" in s:
            in_table = True
            continue
        if not in_table or s.startswith("----"):
            continue
        rm = _ROW.match(line)
        if rm and _SAFE.match(rm.group(1)):
            cur["shares"].append((rm.group(1), _PERM[rm.group(2)], cur["who"]))
        elif not s:
            in_table = False
    return [b for b in out if b["shares"]]


def looks_like(text: str) -> bool:
    return "Permissions" in text and bool(_HEAD.search(text)) and bool(parse(text))


def merge(eng: Engagement, blocks: list[dict]) -> dict:
    st = {"shares": 0, "skipped_scope": 0, "unknown": []}
    for b in blocks:
        if not eng.in_scope(b["ip"]):
            st["skipped_scope"] += 1
            continue
        h = eng.host(b["ip"])
        if h is None:
            st["unknown"].append(b["ip"])
            continue
        st["shares"] += add_shares(h, b["shares"], b["port"])
    return st


# ---- smbclient -L //<host> ----
_SMBC_HEAD = re.compile(r"^\s*Sharename\s+Type\s+Comment\s*$")
_SMBC_ROW = re.compile(r"^\s+(\S(?:.{0,78}?\S)?)\s{2,}(Disk|IPC|Printer)\b")


def parse_smbclient(text: str) -> list[str]:
    """Share names from `smbclient -L` (the listing has no permissions and no target)."""
    out, inside = [], False
    for raw in text.splitlines():
        line = _ANSI.sub("", raw).rstrip()
        if _SMBC_HEAD.match(line):
            inside = True
            continue
        if not inside or re.match(r"^\s*-{4,}", line):
            continue
        m = _SMBC_ROW.match(line)
        if not m:
            if line.strip() and not line.startswith((" ", "\t")):
                inside = False
            continue
        if _SAFE.match(m.group(1)) and m.group(1) not in out:
            out.append(m.group(1))
    return out


def target_from_name(name: str) -> str:
    """An IPv4 address embedded in a file name ("snmpwalk_10.0.0.5.txt"), or ""."""
    m = re.search(r"(?<![\d.])(\d{1,3}(?:[._-]\d{1,3}){3})(?!\d|[._-]\d)", name)
    if not m:
        return ""
    try:
        return str(ipaddress.ip_address(re.sub(r"[_-]", ".", m.group(1))))
    except ValueError:
        return ""


def port_from(base: str | None) -> int | None:
    """`--url ssh://10.0.0.5:2222`, `10.0.0.5:2222` or `[dead::beef]:2222` -> 2222, else None."""
    s = (base or "").strip()
    s = re.sub(r"^(?:[a-z]{2,8}:)?//", "", s).split("/")[0]
    m = re.fullmatch(r"\[[^\]]+\]:(\d{1,5})", s) or (re.fullmatch(r"[^:\[\]]+:(\d{1,5})", s))
    if not m:
        return None
    port = int(m.group(1))
    return port if 0 < port < 65536 else None


def target_from(base: str | None) -> str:
    """`--url smb://10.0.0.5`, `//10.0.0.5` or a bare IP -> IP, else ""."""
    s = (base or "").strip()
    s = re.sub(r"^(?:[a-z]{2,8}:)?//", "", s).split("/")[0]
    if s.startswith("["):  # [dead::beef]:22
        s = s[1:].split("]")[0]
    elif s.count(":") == 1:  # 10.0.0.5:445
        s = s.split(":")[0]
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return ""


def merge_smbclient(eng: Engagement, ip: str, names: list[str], port: int = 445) -> dict:
    st = {"shares": 0, "skipped_scope": False, "unknown": False}
    if not eng.in_scope(ip):
        st["skipped_scope"] = True
        return st
    h = eng.host(ip)
    if h is None:
        st["unknown"] = True
        return st
    st["shares"] = add_shares(h, [(n, "LIST", "smbclient -L") for n in names], port)
    return st
