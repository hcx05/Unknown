"""Import NetExec / CrackMapExec console output.

Typical lines (whitespace-aligned, optional ANSI colour):
  SMB  10.10.10.5  445  DC01  [*] Windows Server 2019 Build 17763 x64 (name:DC01) (domain:corp.local) (signing:True) (SMBv1:False)
  SMB  10.10.10.5  445  DC01  [+] corp.local\\svc_sql:Pass123 (Pwn3d!)
  WINRM 10.10.10.5 5985 DC01  [-] corp.local\\bob:wrong

Share tables from `--shares` (rows without a [mark]) are attached to the SMB
service as "share<TAB>perm<TAB>who", where who is the account of the last [+]
line for that host (or "(匿名)" for a null session).

Only lines for in-scope IPs are used. `[+]` lines become credentials with
valid_on = "<ip>:<protocol>"; `[*]` lines add hostname/domain/signing facts.
The log is untrusted text: values are validated, nothing is executed.
"""

from __future__ import annotations

import ipaddress
import re

from .store import Credential, Engagement, Service

# colour codes, other escape sequences and stray control characters (tab/newline kept):
# tool output is untrusted and parts of it are echoed back to the terminal
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07\n]*\x07|[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_LINE = re.compile(r"^(?P<proto>[A-Z][A-Z0-9]{1,9})\s+(?P<ip>\S+)\s+(?P<port>\d{1,5})\s+(?P<name>\S+)\s+\[(?P<mark>[*+\-!])\]\s+(?P<msg>.*)$")
_ROW = re.compile(r"^(?P<proto>[A-Z][A-Z0-9]{1,9})\s+(?P<ip>\S+)\s+(?P<port>\d{1,5})\s+(?P<name>\S+)\s+(?P<msg>[^\[].*)$")
_SHARE = re.compile(r"^(?P<share>\S.*?)\s+(?P<perm>READ,WRITE|READ|WRITE)(?:\s+(?P<remark>.*))?$")
_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
MAX_SHARES_TEXT = 4000
ANON = "(匿名)"
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}$")
_DOM_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+$")
_HEX32 = re.compile(r"^(?:[0-9a-fA-F]{32}:)?[0-9a-fA-F]{32}$")

PROTO_NAME = {"SMB": "smb", "WINRM": "winrm", "LDAP": "ldap", "MSSQL": "mssql",
              "SSH": "ssh", "RDP": "rdp", "FTP": "ftp", "WMI": "wmi", "VNC": "vnc", "NFS": "nfs"}


def _facts(msg: str) -> dict:
    return {k.lower(): v for k, v in re.findall(r"\((\w+):([^)]*)\)", msg)}


def parse(text: str) -> list[dict]:
    rows = []
    in_shares: set[str] = set()  # hosts whose share table is being printed
    for raw in text.splitlines():
        line = _ANSI.sub("", raw).strip()
        m = _LINE.match(line)
        if m:
            row = m.groupdict()
            in_shares.discard(row["ip"])
        else:
            m = _ROW.match(line)
            if m and re.match(r"^Share\s+Permissions\b", m["msg"].strip()):
                in_shares.add(m["ip"])
                continue
            sm = _SHARE.match(m["msg"].strip()) if m and m["ip"] in in_shares else None
            if not sm or len(sm["share"]) > 80 or _CTRL.search(sm["share"]):
                continue
            row = {**m.groupdict(), "mark": "S", "msg": f"{sm['share'].strip()}\t{sm['perm']}"}
        try:
            ipaddress.ip_address(row["ip"])
        except ValueError:
            continue
        rows.append(row)
    return rows


def _attach_shares(eng: Engagement, rows: list[dict], st: dict) -> None:
    """Share rows in file order, attributed to the last [+] login on that host."""
    who: dict[tuple[str, str], str] = {}
    for r in rows:
        key = (r["ip"], r["port"])
        if r["mark"] == "+":
            body = r["msg"].replace("(Pwn3d!)", "").strip()
            user = body.split(":", 1)[0].split("\\")[-1].strip() if ":" in body else ""
            parsed = _split_cred(r["msg"])
            who[key] = parsed[1] if parsed else (ANON if not user else "?")
        elif r["mark"] == "S" and eng.in_scope(r["ip"]):
            h = eng.host(r["ip"])
            svc = h.service(int(r["port"])) if h else None
            if svc is None:
                continue
            line = f"{r['msg']}\t{who.get(key, '?')}"
            cur = svc.scripts.get("nxc-shares", "")
            lines = cur.splitlines() if cur else []
            if line not in lines and len(cur) + len(line) < MAX_SHARES_TEXT:
                lines.append(line)
                svc.scripts["nxc-shares"] = "\n".join(lines)
                st["shares"] += 1


def add_shares(h, rows: list[tuple[str, str, str]], port: int = 445) -> int:
    """Store (share, perm, who) rows on the host's SMB service (created if missing). Returns rows added."""
    svc = h.service(port) or h.service(445) or h.service(139)
    if svc is None:
        svc = Service(port=port if port in (139, 445) else 445, name="microsoft-ds")
        h.services.append(svc)
        h.services.sort(key=lambda x: (x.proto, x.port))
    lines = svc.scripts.get("nxc-shares", "").splitlines()
    added = 0
    for name, perm, who in rows:
        line = f"{name}\t{perm}\t{who}"
        if line not in lines and sum(len(x) + 1 for x in lines) + len(line) < MAX_SHARES_TEXT:
            lines.append(line)
            added += 1
    if lines:
        svc.scripts["nxc-shares"] = "\n".join(lines)
    return added


def shares(svc: Service) -> list[tuple[str, str, str]]:
    """[(share, perm, who)] stored for a service."""
    out = []
    for ln in (svc.scripts or {}).get("nxc-shares", "").splitlines():
        parts = ln.split("\t")
        if len(parts) == 3:
            out.append((parts[0], parts[1], parts[2]))
    return out


_POLICY = (
    ("min_length", re.compile(r"Minimum password length:\s*(\d{1,3})\b")),
    ("lockout_threshold", re.compile(r"(?:Account Lockout Threshold|Lockout threshold):\s*(\d{1,4}|None|Never)\b", re.I)),
    ("lockout_duration", re.compile(r"Lockout duration \(minutes\):\s*(\d{1,6}|Never)\s*$", re.M)),
    ("lockout_reset", re.compile(r"Lockout observation window \(minutes\):\s*(\d{1,6})\s*$", re.M)),
    ("lockout_reset", re.compile(r"Reset Account Lockout Counter:\s*([0-9A-Za-z ]{1,40}?)\s*$", re.M)),
    ("lockout_duration", re.compile(r"Locked Account Duration:\s*([0-9A-Za-z ]{1,40}?)\s*$", re.M)),
    ("complexity", re.compile(r"Password Complexity Flags:\s*([01]{1,8})\b")),
)


def parse_policy(text: str) -> dict:
    """Password-policy facts from `nxc smb --pass-pol` (or enum4linux) output."""
    text = _ANSI.sub("", text)
    out: dict = {}
    for key, rx in _POLICY:
        m = rx.search(text)
        if not m:
            continue
        v = m.group(1).strip()
        if key in ("min_length", "lockout_threshold"):
            out[key] = 0 if v.lower() in ("none", "never") else int(v)
        elif key == "complexity":
            out[key] = v.endswith("1")
        elif key not in out:  # one value per key; net accounts reports bare minutes
            out[key] = f"{v} minutes" if v.isdigit() else v
    return out


def policy_line(policy: dict) -> str:
    if not policy:
        return ""
    parts = []
    if "lockout_threshold" in policy:
        th = policy["lockout_threshold"]
        parts.append("無鎖定" if th == 0 else f"鎖定門檻 {th} 次")
    if policy.get("lockout_reset"):
        parts.append(f"{policy['lockout_reset']} 後重置")
    if "min_length" in policy:
        parts.append(f"最短 {policy['min_length']} 字")
    if "complexity" in policy:
        parts.append("需複雜度" if policy["complexity"] else "不需複雜度")
    return "、".join(parts)


def spray_budget(policy: dict) -> str:
    """A safe spraying rate derived from the lockout policy, or "" if unknown.

    Stays one attempt below the threshold per observation window; with no
    lockout, says so. Educational guidance only — Foothold never sprays.
    """
    if "lockout_threshold" not in policy:
        return ""
    th = policy["lockout_threshold"]
    if th == 0:
        return "無鎖定門檻:技術上可連續嘗試,仍建議放慢以免觸發告警"
    safe = max(1, th - 1)
    window = policy.get("lockout_reset") or policy.get("lockout_duration")
    per = f"每 {window}" if window else "每個觀察視窗"
    return f"守住門檻:{per}對每個帳號最多試 {safe} 次(門檻 {th}),之間留緩衝"


def _split_cred(msg: str) -> tuple[str, str, str, bool] | None:
    """'corp.local\\user:secret (Pwn3d!)' -> (domain, user, secret, admin)."""
    admin = "(Pwn3d!)" in msg
    body = msg.replace("(Pwn3d!)", "").strip()
    if ":" not in body:
        return None
    who, secret = body.split(":", 1)
    secret = secret.strip()
    if "\\" in who:
        domain, user = who.split("\\", 1)
    else:
        domain, user = "", who
    user = user.strip()
    if not user or len(user) > 128 or any(ch in user for ch in ' \\/:@"'):
        return None
    return domain.strip(), user, secret, admin


def merge(eng: Engagement, rows: list[dict]) -> dict:
    st = {"creds_new": 0, "valid_marks": 0, "admin": [], "out_of_scope": set(), "facts": 0, "shares": 0}
    ordered = rows
    # info lines first: they may set the domain that credential lines fold into
    rows = sorted(rows, key=lambda r: 0 if r["mark"] == "*" else 1)
    for r in rows:
        ip, proto = r["ip"], r["proto"].upper()
        if not eng.in_scope(ip):
            st["out_of_scope"].add(ip)
            continue
        h = eng.host(ip, create=True)
        port = int(r["port"])
        svc = h.service(port)
        if svc is None:
            svc = Service(port=port, name=PROTO_NAME.get(proto, proto.lower()))
            h.services.append(svc)
            h.services.sort(key=lambda x: (x.proto, x.port))
        if r["mark"] == "S":
            continue
        if r["mark"] == "*":
            f = _facts(r["msg"])
            name = f.get("name") or r["name"]
            dom = f.get("domain", "").strip().lower()
            if name and _NAME_RE.match(name):
                fq = f"{name.lower()}.{dom}" if dom and _DOM_RE.match(dom) else name.lower()
                if fq not in (x.lower() for x in h.hostnames):
                    h.hostnames.append(fq)
                    st["facts"] += 1
            if dom and _DOM_RE.match(dom) and not eng.domain:
                eng.domain = dom
                st["facts"] += 1
            if "signing" in f:
                svc.scripts["nxc-smb"] = f"signing:{f['signing']} (NetExec)"
                st["facts"] += 1
        elif r["mark"] == "+":
            parsed = _split_cred(r["msg"])
            if not parsed:
                continue
            domain, user, secret, admin = parsed
            kind = "hash" if _HEX32.match(secret) else "password"
            before = len(eng.creds)
            c = eng.add_cred(Credential(user=user, secret=secret, kind=kind,
                                        domain=domain if (_DOM_RE.match(domain) or _NAME_RE.match(domain) or domain == ".") else "",
                                        source="netexec"))
            st["creds_new"] += len(eng.creds) - before
            where = f"{ip}:{PROTO_NAME.get(proto, proto.lower())}"
            if where not in c.valid_on:
                c.valid_on.append(where)
                st["valid_marks"] += 1
            if admin:
                st["admin"].append(f"{user}@{where}")
    _attach_shares(eng, ordered, st)
    st["out_of_scope"] = sorted(st["out_of_scope"])
    return st
