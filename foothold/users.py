"""Collected account names (no secrets): from NetExec --users and kerbrute
userenum output, or added by hand.

Names are untrusted strings from tool output; only plain account-name shaped
values are kept. Stored as [{"user", "source"}] on the engagement.
"""

from __future__ import annotations

import json
import re

from .nxc import _ANSI, _ROW
from .store import Engagement

USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._$-]{0,63}$")
_KERBRUTE = re.compile(r"VALID USERNAME:\s*([^\s@]+)@(\S+)")
_NXC_OLD = re.compile(r"^[A-Za-z0-9.-]+\\(\S+)\s+badpwdcount:")
_NXC_NEW = re.compile(r"^(\S+)\s+(?:\d{4}-\d{2}-\d{2}|<never>)")


def valid(name: str) -> bool:
    return bool(USER_RE.match(name or ""))


def parse_kerbrute(text: str) -> list[str]:
    return [m.group(1) for m in _KERBRUTE.finditer(_ANSI.sub("", text))]


def parse_nxc(text: str) -> list[tuple[str, str]]:
    """[(ip, user)] from `nxc smb … --users` (old and new table layouts)."""
    out, in_table = [], set()
    for raw in text.splitlines():
        line = _ANSI.sub("", raw).strip()
        m = _ROW.match(line)
        if not m:
            # [*]/[+] lines end a table for that host
            parts = line.split()
            if len(parts) > 4 and parts[4].startswith("["):
                in_table.discard(parts[1])
            continue
        ip, msg = m["ip"], m["msg"].strip()
        if msg.startswith("-Username-"):
            in_table.add(ip)
            continue
        old = _NXC_OLD.match(msg)
        if old:
            out.append((ip, old.group(1)))
        elif ip in in_table:
            new = _NXC_NEW.match(msg)
            if new:
                out.append((ip, new.group(1)))
    return out


TAGS = ("asrep", "spn", "disabled", "admincount")


def parse_bloodhound(text: str) -> list[tuple[str, list[str]]]:
    """[(sAMAccountName, tags)] from a BloodHound users.json (legacy or CE)."""
    data = json.loads(text)
    if not isinstance(data, dict) or not isinstance(data.get("data"), list):
        raise ValueError("不是 BloodHound JSON")
    meta = data.get("meta") if isinstance(data.get("meta"), dict) else {}
    if meta.get("type") not in ("users", None):
        raise ValueError(f"BloodHound {meta.get('type')} 檔;目前只讀 users.json")
    out = []
    for obj in data["data"]:
        props = obj.get("Properties") if isinstance(obj, dict) else None
        if not isinstance(props, dict):
            continue
        name = props.get("samaccountname") or str(props.get("name", "")).split("@")[0]
        if not isinstance(name, str) or not valid(name):
            continue
        tags = []
        if props.get("dontreqpreauth") is True:
            tags.append("asrep")
        if props.get("hasspn") is True:
            tags.append("spn")
        if props.get("enabled") is False:
            tags.append("disabled")
        if props.get("admincount") is True:
            tags.append("admincount")
        out.append((name, tags))
    return out


def looks_like_bloodhound(text: str) -> bool:
    head = text.lstrip()[:2000]
    return head.startswith("{") and '"data"' in text[:200000] and ('"meta"' in text or '"Properties"' in head)


def merge(eng: Engagement, names: list, source: str) -> int:
    """names: [str] or [(str, tags)]. Tags are merged into existing entries."""
    by = {u["user"].lower(): u for u in eng.users}
    added = 0
    for item in names:
        n, tags = (item, []) if isinstance(item, str) else item
        if not valid(n):
            continue
        cur = by.get(n.lower())
        if cur is None:
            cur = {"user": n, "source": source}
            eng.users.append(cur)
            by[n.lower()] = cur
            added += 1
        for t in tags:
            if t in TAGS and t not in cur.setdefault("tags", []):
                cur["tags"].append(t)
    return added


def tagged(eng: Engagement, tag: str) -> list[str]:
    return [u["user"] for u in eng.users if tag in u.get("tags", []) and "disabled" not in u.get("tags", [])]


def merge_nxc(eng: Engagement, rows: list[tuple[str, str]]) -> tuple[int, int]:
    """Returns (added, skipped out of scope)."""
    names, skipped = [], 0
    for ip, user in rows:
        if eng.in_scope(ip):
            names.append(user)
        else:
            skipped += 1
    return merge(eng, names, "netexec"), skipped


def remove(eng: Engagement, names: list[str]) -> int:
    drop = {n.lower() for n in names}
    before = len(eng.users)
    eng.users = [u for u in eng.users if u["user"].lower() not in drop]
    return before - len(eng.users)


def all_names(eng: Engagement) -> list[tuple[str, str]]:
    """Collected users plus usernames from stored credentials, de-duplicated."""
    rows = [(u["user"], u["source"]) for u in eng.users]
    seen = {u.lower() for u, _ in rows}
    for c in eng.creds:
        if valid(c.user) and c.user.lower() not in seen:
            rows.append((c.user, "cred"))
            seen.add(c.user.lower())
    return rows
