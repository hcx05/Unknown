"""`smbclient //IP/SHARE -c 'recurse ON; ls'` (or a plain `ls`) -> what a share holds.

  \\IT\\scripts
    .                                   D        0  Tue Dec 29 05:33:10 2026
    map-drives.ps1                      N        8  Tue Dec 29 05:33:10 2026

        264212084 blocks of size 1024. 57772336 blocks available

The output names neither the host nor the share, so the import needs
`--url smb://IP/SHARE` (port optional). A listing proves the share was readable
by whoever ran it, so a LIST row from `smbclient -L` becomes READ. Who ran it
(anonymous or an account) is not in the output, so no "anonymous" finding is made.
File names worth opening first are picked by name only; contents are never read.
"""

from __future__ import annotations

import re

from .nxc import _ANSI, _CTRL, add_shares
from .store import Engagement

_ENTRY = re.compile(r"^  (\S.*?)\s+([ADHNRSIOLTE]{1,8})\s+(\d{1,20})\s+"
                    r"[A-Z][a-z]{2} [A-Z][a-z]{2} [ \d]?\d \d\d:\d\d:\d\d \d{4}\s*$")
_HEADER = re.compile(r"^\\(\S.{0,1000})$")
_FOOTER = re.compile(r"blocks of size \d+\. \d+ blocks available")
_SHARE = re.compile(r"^[^\\/:*?\"<>|\x00-\x1f]{1,80}$")
MAX_LISTED = 40

# (why, pattern on the file name, lower-cased); first match wins
NOTABLE = (
    ("私鑰", re.compile(r"^id_(?:rsa|dsa|ecdsa|ed25519)$|\.(?:pem|key|ppk|pfx|p12)$")),
    ("密碼庫", re.compile(r"\.kdbx?$")),
    ("可能含帳密的設定", re.compile(r"^(?:web\.config|unattend\.xml|autounattend\.xml|sysprep\.(?:inf|xml)|groups\.xml|wp-config\.php|\.env)$")),
    ("腳本", re.compile(r"\.(?:ps1|bat|cmd|vbs|sh)$")),
    ("備份或磁碟映像", re.compile(r"\.(?:bak|sql|mdf|vhdx?|vmdk)$")),
    ("檔名提到密碼", re.compile(r"(?<![a-z])(?:pass(?:word|wd)?s?|creds?|credentials?|secrets?)(?![a-z])")),
)


def target(base: str | None) -> tuple[str, int, str]:
    """`smb://10.0.0.5:4445/IT$` or `//10.0.0.5/IT$` -> (ip-or-host, port, share); share "" if missing."""
    s = re.sub(r"^(?:smb:)?//", "", (base or "").strip())
    host, _, rest = s.partition("/")
    port = 445
    m = re.fullmatch(r"(\[[^\]]+\]|[^:\[\]]+):(\d{1,5})", host)   # 10.0.0.5:4445 or [dead::beef]:4445
    if m:
        host, port = m.group(1), int(m.group(2))
    share = rest.split("/")[0]
    return host.strip("[]"), port if 0 < port < 65536 else 445, share if _SHARE.match(share) else ""


def parse(text: str) -> list[dict]:
    """[{path, size, dir}] in listing order; '.' and '..' dropped."""
    out, cwd = [], ""
    for raw in text.splitlines():
        line = _ANSI.sub("", raw).rstrip("\r\n")
        if _CTRL.search(line.replace("\t", " ")):
            continue
        h = _HEADER.match(line.strip()) if not line.startswith("  ") else None
        if h:
            cwd = h.group(1)
            continue
        m = _ENTRY.match(line)
        if not m or m.group(1) in (".", ".."):
            continue
        path = f"{cwd}\\{m.group(1)}" if cwd else m.group(1)
        out.append({"path": path, "size": int(m.group(3)), "dir": "D" in m.group(2)})
    return out


def looks_like(text: str) -> bool:
    return bool(_FOOTER.search(text)) and bool(parse(text))


def notable(entries: list[dict]) -> list[tuple[str, str]]:
    """[(path, why)] for files whose name is worth opening first."""
    out = []
    for e in entries:
        if e["dir"]:
            continue
        name = e["path"].rsplit("\\", 1)[-1].lower()
        for why, rx in NOTABLE:
            if rx.search(name):
                out.append((e["path"], why))
                break
    return out


def merge(eng: Engagement, ip: str, port: int, share: str, entries: list[dict]) -> dict:
    st = {"skipped_scope": False, "unknown": False, "files": 0, "notable": []}
    if not eng.in_scope(ip):
        st["skipped_scope"] = True
        return st
    h = eng.host(ip)
    if h is None:
        st["unknown"] = True
        return st
    files = [e for e in entries if not e["dir"]]
    st["files"] = len(files)
    st["notable"] = notable(entries)
    add_shares(h, [(share, "READ", "smbclient ls")], port)
    svc = h.service(port) or h.service(445) or h.service(139)
    # a listing supersedes the "LIST" placeholder that smbclient -L leaves for the same share
    rows = svc.scripts.get("nxc-shares", "").splitlines()
    rows = [r for r in rows if r.split("\t")[:2] != [share, "LIST"]]
    svc.scripts["nxc-shares"] = "\n".join(rows)
    dirs = len({e["path"].rsplit("\\", 1)[0] for e in files if "\\" in e["path"]})
    head = f"{len(files)} 個檔案、{dirs} 個子資料夾有檔案;值得先看 {len(st['notable'])} 個"
    body = [f"{why}:{p}" for p, why in st["notable"][:MAX_LISTED]]
    if len(st["notable"]) > MAX_LISTED:
        body.append(f"…另有 {len(st['notable']) - MAX_LISTED} 個")
    svc.scripts[f"smb-files {share}"] = "\n".join([head] + body)
    return st
