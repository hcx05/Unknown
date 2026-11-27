"""Successful logins reported by Metasploit's scanner/*/…_login modules.

  [+] 10.0.0.5:445 - 10.0.0.5:445 - Success: '.\\Administrator:Fict1onal'
  [+] 10.0.0.5:22 - Success: 'user:pass' 'uid=1000(user) …'
  [+] 10.0.0.5:21 - 10.0.0.5:21 - Login Successful: user:pass
Each becomes a password credential marked valid on "<ip>:<service>".
Failed attempts are ignored. Nothing is replayed or tested by Foothold.
"""

from __future__ import annotations

import ipaddress
import re

from .nxc import _ANSI
from .store import Credential, Engagement

_OK = re.compile(r"^\[\+\]\s+(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})\s+-\s+(?:\S+\s+-\s+)?(?:Login Successful|Success):\s+(?:'([^']{1,300})'|(\S{1,300}))")
PORT_SERVICE = {21: "ftp", 22: "ssh", 23: "telnet", 139: "smb", 445: "smb", 1433: "mssql", 3306: "mysql",
                3389: "rdp", 5432: "postgres", 5985: "winrm", 5986: "winrm", 5900: "vnc", 110: "pop3", 143: "imap"}
_USER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@$-]{0,127}$")


def parse(text: str) -> list[dict]:
    out = []
    for raw in text.splitlines():
        m = _OK.match(_ANSI.sub("", raw).strip())
        if not m:
            continue
        pair = m.group(3) if m.group(3) is not None else m.group(4)
        if ":" not in pair:
            continue
        who, secret = pair.split(":", 1)
        domain = ""
        if "\\" in who:
            domain, who = who.split("\\", 1)
            domain = "" if domain in (".", "WORKSTATION") else domain
        if not _USER.match(who):
            continue
        port = int(m.group(2))
        out.append({"ip": m.group(1), "port": port, "user": who, "domain": domain, "secret": secret,
                    "service": PORT_SERVICE.get(port, f"port{port}")})
    return out


def looks_like(text: str) -> bool:
    return "[+]" in text and bool(parse(text))


# Hydra: "[22][ssh] host: 10.0.0.5   login: user   password: pass"
_HYDRA = re.compile(r"^\[(\d{1,5})\]\[([a-z0-9-]{1,30})\]\s+host:\s+(\d{1,3}(?:\.\d{1,3}){3})\s+login:\s+(\S{1,128})\s+password:\s?(.{0,300})$")
HYDRA_SERVICE = {"smb": "smb", "smbnt": "smb", "ssh": "ssh", "ftp": "ftp", "rdp": "rdp", "mysql": "mysql",
                 "mssql": "mssql", "telnet": "telnet", "pop3": "pop3", "imap": "imap", "smtp": "smtp", "vnc": "vnc",
                 "winrm": "winrm", "http-get": "http", "http-post-form": "http", "https-post-form": "http",
                 "http-get-form": "http", "https-get": "http", "postgres": "postgres"}


def parse_hydra(text: str) -> list[dict]:
    out = []
    for raw in text.splitlines():
        m = _HYDRA.match(_ANSI.sub("", raw).strip())
        if not m or not _USER.match(m.group(4)):
            continue
        port = int(m.group(1))
        out.append({"ip": m.group(3), "port": port, "user": m.group(4), "domain": "", "secret": m.group(5), "source": "hydra",
                    "service": HYDRA_SERVICE.get(m.group(2), PORT_SERVICE.get(port, m.group(2)))})
    return out


def merge(eng: Engagement, rows: list[dict]) -> dict:
    st = {"new": 0, "valid_marks": 0, "skipped_scope": 0}
    for r in rows:
        try:
            ipaddress.ip_address(r["ip"])
        except ValueError:
            continue
        if not eng.in_scope(r["ip"]):
            st["skipped_scope"] += 1
            continue
        before = len(eng.creds)
        c = eng.add_cred(Credential(user=r["user"], secret=r["secret"], kind="password", domain=r["domain"],
                                    source=r.get("source") or f"metasploit {r['service']}_login"))
        st["new"] += len(eng.creds) - before
        where = f"{r['ip']}:{r['service']}"
        if where not in c.valid_on:
            c.valid_on.append(where)
            st["valid_marks"] += 1
    return st
