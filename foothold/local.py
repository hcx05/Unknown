"""Local privilege-escalation clues from enumeration output the operator
already captured on a host (`id`, `sudo -l`, `getcap -r /`, a SUID file list,
`whoami /priv`, `whoami /groups`, /etc/exports).

Foothold only recognises facts and points at the matching Pentest-Note page;
it carries no exploitation steps. Input is untrusted text: values are
validated and stored as plain strings.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

LINUX = "05-Privilege-Escalation/Linux/"
WINDOWS = "05-Privilege-Escalation/Windows/"


@dataclass(frozen=True)
class Clue:
    key: str
    text: str
    note: str

    def as_dict(self) -> dict:
        return {"key": self.key, "text": self.text, "note": self.note}


LINUX_GROUPS = {
    "docker": ("docker 群組成員", LINUX + "Docker.md"),
    "lxd": ("lxd 群組成員", LINUX + "LXC-LXD.md"),
    "lxc": ("lxc 群組成員", LINUX + "LXC-LXD.md"),
    "disk": ("disk 群組成員", LINUX + "Disk-Group.md"),
    "adm": ("adm 群組:可讀系統日誌", LINUX + "Credential-Hunting.md"),
    "sudo": ("sudo 群組成員", LINUX + "Sudo.md"),
    "wheel": ("wheel 群組成員", LINUX + "Sudo.md"),
}

WINDOWS_PRIVS = (
    "SeImpersonatePrivilege", "SeAssignPrimaryTokenPrivilege", "SeBackupPrivilege",
    "SeRestorePrivilege", "SeDebugPrivilege", "SeTakeOwnershipPrivilege",
    "SeLoadDriverPrivilege", "SeManageVolumePrivilege", "SeTcbPrivilege",
    "SeCreateTokenPrivilege",
)

WINDOWS_GROUPS = (
    "Backup Operators", "Server Operators", "Account Operators", "Print Operators",
    "DnsAdmins", "Event Log Readers", "Hyper-V Administrators", "Remote Management Users",
)

CAPS = ("cap_setuid", "cap_setgid", "cap_dac_override", "cap_dac_read_search",
        "cap_sys_admin", "cap_sys_ptrace", "cap_chown", "cap_fowner", "cap_sys_module")

# SUID files present on most stock distributions; anything else is worth a look
DEFAULT_SUID = {
    "passwd", "sudo", "sudoedit", "su", "mount", "umount", "chsh", "chfn", "newgrp",
    "gpasswd", "pkexec", "ping", "ping6", "fusermount", "fusermount3", "ntfs-3g", "pppd",
    "dbus-daemon-launch-helper", "ssh-keysign", "polkit-agent-helper-1", "snap-confine",
    "Xorg.wrap", "at", "mount.nfs", "mount.cifs", "unix_chkpwd", "traceroute6.iputils",
    "vmware-user-suid-wrapper", "chrome-sandbox", "staprun", "userhelper", "pam_timestamp_check",
    "crontab", "expiry", "chage", "uuidd", "kismet_cap_linux_wifi",
}

_PATH = re.compile(r"^/[A-Za-z0-9._+/-]{1,200}$")
_ID_GROUPS = re.compile(r"groups=(\S+)")
_SUDO_ENTRY = re.compile(r"^\s+(\([^)]{1,60}\)\s*(?:[A-Z_]+:\s*)*\S.{0,160})$")
_CAP_LINE = re.compile(r"^(/\S+)\s*(?:=\s*|\s+)([a-z_,]+[+=][a-z+=,]*)\s*$")
_PRIV_LINE = re.compile(r"^(Se[A-Za-z]{2,40}Privilege)\s+.*?\s(Enabled|Disabled)\s*$")


def _linux(text: str, out: dict[str, Clue]) -> None:
    for m in _ID_GROUPS.finditer(text):
        for g in re.findall(r"\(([a-z0-9_-]{1,32})\)", m.group(1)):
            if g in LINUX_GROUPS:
                t, n = LINUX_GROUPS[g]
                out.setdefault(f"group:{g}", Clue(f"group:{g}", t, n))
    lines = text.splitlines()
    in_sudo = False
    for line in lines:
        if "may run the following commands" in line:
            in_sudo = True
            continue
        if in_sudo:
            m = _SUDO_ENTRY.match(line)
            if m:
                spec = re.sub(r"\s+", " ", m.group(1).strip())
                out.setdefault(f"sudo:{spec}", Clue(f"sudo:{spec}", f"sudo -l 可執行:{spec}", LINUX + "Sudo.md"))
                continue
            if line.strip() and not line.startswith((" ", "\t")):
                in_sudo = False
    if re.search(r"env_keep\s*\+?=\s*\"?[^\n]*LD_PRELOAD", text):
        out.setdefault("sudo:env_keep", Clue("sudo:env_keep", "sudo 保留 LD_PRELOAD 環境變數", LINUX + "Sudo.md"))
    for line in lines:
        m = _CAP_LINE.match(line.strip())
        if m and _PATH.match(m.group(1)):
            caps = [c for c in CAPS if c in m.group(2)]
            if caps:
                k = f"cap:{m.group(1)}"
                out.setdefault(k, Clue(k, f"{m.group(1)} 有 {', '.join(caps)}", LINUX + "Capability.md"))
    paths = [l.strip() for l in lines if _PATH.match(l.strip())]
    names = {p.rsplit("/", 1)[-1] for p in paths}
    if len(paths) >= 3 and names & {"passwd", "su", "mount", "sudo"}:  # looks like a SUID listing
        for p in paths:
            base = p.rsplit("/", 1)[-1]
            if base not in DEFAULT_SUID:
                out.setdefault(f"suid:{p}", Clue(f"suid:{p}", f"非預設 SUID:{p}", LINUX + "SUID-Binaries.md"))
    if re.search(r"^\s*/\S+\s+.*no_root_squash", text, re.M):
        out.setdefault("nfs:no_root_squash", Clue("nfs:no_root_squash", "NFS 匯出設定 no_root_squash", LINUX + "NFS-Root-Squash.md"))


def _windows(text: str, out: dict[str, Clue]) -> None:
    for line in text.splitlines():
        m = _PRIV_LINE.match(line.strip())
        if m and m.group(1) in WINDOWS_PRIVS:
            k = f"priv:{m.group(1)}"
            out.setdefault(k, Clue(k, f"{m.group(1)}({m.group(2)})", WINDOWS + "User-Privileges.md"))
    for g in WINDOWS_GROUPS:
        if re.search(r"(?:^|\\|\s)" + re.escape(g) + r"\s{2,}", text, re.M | re.I) or re.search(r"BUILTIN\\" + re.escape(g) + r"\b", text, re.I):
            k = f"wgroup:{g}"
            out.setdefault(k, Clue(k, f"{g} 群組成員", WINDOWS + "Built-in-Groups.md"))


def parse(text: str) -> list[Clue]:
    out: dict[str, Clue] = {}
    _linux(text, out)
    _windows(text, out)
    return list(out.values())


def notes() -> set[str]:
    refs = {n for _, n in LINUX_GROUPS.values()}
    refs |= {LINUX + x for x in ("Sudo.md", "Capability.md", "SUID-Binaries.md", "NFS-Root-Squash.md")}
    refs |= {WINDOWS + "User-Privileges.md", WINDOWS + "Built-in-Groups.md"}
    return refs
