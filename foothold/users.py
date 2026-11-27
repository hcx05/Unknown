"""Collected account names (no secrets): from NetExec --users and kerbrute
userenum output, or added by hand.

Names are untrusted strings from tool output; only plain account-name shaped
values are kept. Stored as [{"user", "source"}] on the engagement.
"""

from __future__ import annotations

import json
import re

from .nxc import _ANSI, _LINE, _ROW
from .store import Engagement

USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._$-]{0,63}$")
_KERBRUTE = re.compile(r"VALID USERNAME:\s*([^\s@]+)@(\S+)")
_NXC_OLD = re.compile(r"^[A-Za-z0-9.-]+\\(\S+)\s+badpwdcount:")
_NXC_NEW = re.compile(r"^(\S+)\s+(?:\d{4}-\d{2}-\d{2}|<never>)")
_NXC_NEW_DESC = re.compile(r"^\S+\s+(?:\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}|<never>)\s+\d+\s+(.+)$")
_NXC_OLD_DESC = re.compile(r"\bdesc:\s*(.+)$")
_RPC_ENUM = re.compile(r"^user:\[([^\]\s]{1,64})\]\s+rid:\[0x[0-9a-fA-F]{1,8}\]")
_RPC_DISP = re.compile(r"\bAccount:\s*(\S{1,64})\s+Name:.*?\bDesc:\s*(.*)$")
# descriptions that look like they carry a password ("Password: …", "pwd=…", "password set to …")
_DESC_PW = re.compile(r"(?i)\b(?:pass(?:word|wd)?|pwd|pw)\b\s*(?:is\b|[:=]|set\s+to\b)|密碼\s*(?:[:=:]|是)")


def desc_has_password(desc: str) -> bool:
    return bool(_DESC_PW.search(desc or ""))


def valid(name: str) -> bool:
    return bool(USER_RE.match(name or ""))


def parse_kerbrute(text: str) -> list[str]:
    return [m.group(1) for m in _KERBRUTE.finditer(_ANSI.sub("", text))]


_KB_LOGIN = re.compile(r"VALID LOGIN:\s*([^\s@]{1,64})@([A-Za-z0-9.-]{1,253}):(.{0,300})$")


def parse_kerbrute_logins(text: str) -> dict:
    """kerbrute passwordspray / bruteuser: {kdc, logins: [(user, domain, password)]}."""
    out = {"kdc": "", "logins": []}
    for raw in text.splitlines():
        line = _ANSI.sub("", raw).rstrip()
        if not out["kdc"]:
            m = re.search(r"(?:Using KDC\(s\):|^\S+ \S+ >)\s+(\d{1,3}(?:\.\d{1,3}){3}):88\s*$", line)
            if m:
                out["kdc"] = m.group(1)
        m = _KB_LOGIN.search(line)
        if m and valid(m.group(1)) and (m.group(1), m.group(2), m.group(3)) not in out["logins"]:
            out["logins"].append((m.group(1), m.group(2).lower(), m.group(3)))
    return out


def parse_nxc(text: str) -> list[tuple[str, str]]:
    """[(ip, user)] from `nxc smb … --users` (old and new table layouts)."""
    return [(ip, user) for ip, user, _ in parse_nxc_tagged(text)]


# `nxc smb … --loggedon-users` / `--sessions`: rows carry DOMAIN\user, sometimes
# followed by "logon_server:" / "Users:". Machine accounts (trailing $) are dropped.
_LOGGEDON_MARK = re.compile(r"(?i)enumerated (?:loggedon users|sessions|logged on users)")
_LOGGEDON_ROW = re.compile(r"^(?:(?P<dom>[A-Za-z0-9.-]{1,64})\\)?(?P<user>[A-Za-z0-9][A-Za-z0-9._-]{0,63})(?:\s+(?:logon_server|Users|Logon Time|Session):.*)?$")


def parse_nxc_loggedon(text: str) -> list[tuple[str, str]]:
    """[(ip, user)] from --loggedon-users / --sessions; names only, no host\\$ accounts."""
    out, active = [], set()
    for raw in text.splitlines():
        line = _ANSI.sub("", raw).strip()
        lm = _LINE.match(line)  # a "[mark] msg" status line
        if lm:
            if _LOGGEDON_MARK.search(lm["msg"]):
                active.add(lm["ip"])
            else:
                active.discard(lm["ip"])  # any other status line ends the section
            continue
        m = _ROW.match(line)
        if not m or m["ip"] not in active:
            continue
        rm = _LOGGEDON_ROW.match(m["msg"].strip())
        if rm and not rm["user"].endswith("$"):
            out.append((m["ip"], rm["user"]))
    return out


def parse_nxc_tagged(text: str) -> list[tuple[str, str, list[str]]]:
    """[(ip, user, tags)]; tags holds "desc-pw" when the description looks like it holds a password."""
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
            d = _NXC_OLD_DESC.search(msg)
            out.append((ip, old.group(1), ["desc-pw"] if d and desc_has_password(d.group(1)) else []))
        elif ip in in_table:
            new = _NXC_NEW.match(msg)
            if new:
                d = _NXC_NEW_DESC.match(msg)
                out.append((ip, new.group(1), ["desc-pw"] if d and desc_has_password(d.group(1)) else []))
    return out


_SMTP_ENUM = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):\s+(\S{1,64})\s+exists\s*$")


def parse_smtp_enum(text: str) -> list[tuple[str, str]]:
    """[(ip, user)] from smtp-user-enum ("10.0.0.1: robin exists"); addresses become the local part."""
    out = []
    for raw in text.splitlines():
        m = _SMTP_ENUM.match(_ANSI.sub("", raw).strip())
        if m:
            name = m.group(2).split("@", 1)[0]
            if valid(name) and (m.group(1), name) not in out:
                out.append((m.group(1), name))
    return out


def parse_netuser(text: str) -> list[str]:
    """Account names from Windows `net user` / `net user /domain` (columns after the dashed line)."""
    out: list[str] = []
    inside = False
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.startswith("User accounts for"):
            inside = False
            continue
        if re.fullmatch(r"-{20,}", line.strip()):
            inside = True
            continue
        if not inside:
            continue
        if line.startswith("The command completed") or not line.strip():
            inside = False
            continue
        for name in re.split(r"\s{2,}", line.strip()):
            if valid(name) and name not in out:
                out.append(name)
    return out


_RID = re.compile(r"(?:^|\s)(\d{3,7}):\s+([A-Za-z0-9._-]{1,64})\\([^\s\\]{1,64})\s+\(SidTypeUser\)")


def parse_ridbrute(text: str) -> list[str]:
    """NetExec --rid-brute / impacket lookupsid: `1103: LAB\\jdoe (SidTypeUser)`.
    Groups, aliases and machine accounts are skipped."""
    out = []
    for raw in text.splitlines():
        m = _RID.search(_ANSI.sub("", raw))
        if not m:
            continue
        name = m.group(3)
        if name.endswith("$") or not valid(name) or name in out:
            continue
        out.append(name)
    return out


def parse_getadusers(text: str) -> list[str]:
    """impacket GetADUsers table: header `Name  Email  PasswordLastSet  LastLogon`,
    a dashes row, then one account per line (first column)."""
    out, inside = [], False
    for raw in text.splitlines():
        line = _ANSI.sub("", raw).rstrip()
        if re.match(r"^Name\s+Email\s+PasswordLastSet\s+LastLogon\b", line):
            inside = False
            continue
        if re.match(r"^-{4,}(\s+-{4,}){2,}\s*$", line):
            inside = True
            continue
        if not inside:
            continue
        if not line.strip():
            inside = False
            continue
        name = line.split()[0]
        if valid(name) and not name.endswith("$") and name not in out:
            out.append(name)
    return out


def parse_rpcclient(text: str) -> list[tuple[str, list[str]]]:
    """[(user, tags)] from rpcclient `enumdomusers` and `querydispinfo` output."""
    out: dict[str, list[str]] = {}
    for raw in text.splitlines():
        line = _ANSI.sub("", raw).strip()
        m = _RPC_ENUM.match(line)
        if m:
            out.setdefault(m.group(1), [])
            continue
        m = _RPC_DISP.search(line)
        if m:
            tags = out.setdefault(m.group(1), [])
            if desc_has_password(m.group(2)) and "desc-pw" not in tags:
                tags.append("desc-pw")
    return [(n, t) for n, t in out.items() if valid(n)]


TAGS = ("asrep", "spn", "disabled", "admincount", "desc-pw")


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
        if isinstance(props.get("description"), str) and desc_has_password(props["description"]):
            tags.append("desc-pw")
        out.append((name, tags))
    return out


def _first(attrs: dict, key: str):
    v = attrs.get(key)
    return v[0] if isinstance(v, list) and v else v


def parse_ldapdomaindump(text: str) -> list[tuple[str, list[str]]]:
    """[(sAMAccountName, tags)] from ldapdomaindump domain_users.json
    (a list of {"attributes": {name: [values]}, "dn": ...}). Groups and
    computer objects are skipped; descriptions are only checked, not stored."""
    try:
        data = json.loads(text)
    except ValueError:
        return []
    if not isinstance(data, list):
        return []
    out = []
    for obj in data[:100000]:
        attrs = obj.get("attributes") if isinstance(obj, dict) else None
        if not isinstance(attrs, dict):
            continue
        classes = attrs.get("objectClass") or []
        if not isinstance(classes, list) or "user" not in classes or "computer" in classes:
            continue
        name = _first(attrs, "sAMAccountName")
        if not isinstance(name, str) or not valid(name) or name.endswith("$"):
            continue
        tags = []
        uac = _first(attrs, "userAccountControl")
        uac = uac if isinstance(uac, int) else 0
        if uac & 0x400000:
            tags.append("asrep")
        if attrs.get("servicePrincipalName"):
            tags.append("spn")
        if uac & 0x2:
            tags.append("disabled")
        if _first(attrs, "adminCount") == 1:
            tags.append("admincount")
        desc = _first(attrs, "description")
        if isinstance(desc, str) and desc_has_password(desc):
            tags.append("desc-pw")
        out.append((name, tags))
    return out


def looks_like_ldapdomaindump(text: str) -> bool:
    head = text.lstrip()[:3000]
    return head.startswith("[") and '"attributes"' in head and '"sAMAccountName"' in text[:200000] and bool(parse_ldapdomaindump(text))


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


def merge_nxc(eng: Engagement, rows: list[tuple]) -> tuple[int, int]:
    """Returns (added, skipped out of scope)."""
    names, skipped = [], 0
    for row in rows:
        ip, user = row[0], row[1]
        if eng.in_scope(ip):
            names.append((user, row[2]) if len(row) > 2 else user)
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
