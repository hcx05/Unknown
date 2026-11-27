"""Local privilege-escalation clues from enumeration output the operator
already captured on a host (`id`, `sudo -l`, `getcap -r /`, a SUID file list,
`whoami /priv`, `whoami /groups`, /etc/exports), including the same facts
inside a saved LinPEAS / WinPEAS report (colour codes are stripped).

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
# WinPEAS: "SeImpersonatePrivilege: SE_PRIVILEGE_ENABLED_BY_DEFAULT, SE_PRIVILEGE_ENABLED"
_PEAS_PRIV = re.compile(r"^(Se[A-Za-z]{2,40}Privilege):\s*(SE_PRIVILEGE_[A-Z_, ]{0,200}|DISABLED)\s*$")
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07\n]*\x07|[\x00-\x08\x0b-\x1f\x7f]")
_PEAS_NOTE = re.compile(r"\s+--->.*$")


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
    _linux_files(text, lines, out)
    _versions(text, out)
    if re.search(r"^\s*/\S+\s+.*no_root_squash", text, re.M):
        out.setdefault("nfs:no_root_squash", Clue("nfs:no_root_squash", "NFS 匯出設定 no_root_squash", LINUX + "NFS-Root-Squash.md"))


_KERNEL = re.compile(r"^Linux (?:version |\S{1,64} )(\d{1,2}\.\d{1,3}(?:\.\d{1,4})?(?:-[\w.+~-]{1,40})?)", re.M)
_SUDO_VER = re.compile(r"^Sudo version (\d{1,2}\.\d{1,2}(?:\.\d{1,3})?(?:p\d{1,2})?)\s*$", re.M)
_SNAPD = re.compile(r"^snapd\s+(\d{1,2}\.\d{1,3}(?:\.\d{1,3})?)\b", re.M)


def _versions(text: str, out: dict[str, Clue]) -> None:
    m = _KERNEL.search(text)
    if m:
        out.setdefault("kernel", Clue("kernel", f"核心版本 {m.group(1)}(先確認發行版修補,再對照 CVE 範圍)", LINUX + "Kernel-Exploits.md"))
    m = _SUDO_VER.search(text)
    if m:
        out.setdefault("sudo:version", Clue("sudo:version", f"sudo 版本 {m.group(1)}(對照已知漏洞)", LINUX + "Sudo.md"))
    m = _SNAPD.search(text)
    if m:
        out.setdefault("snapd", Clue("snapd", f"snapd 版本 {m.group(1)}(對照已知漏洞)", LINUX + "Snap.md"))


_CRON = re.compile(r"^\s*(?:[*0-9/,-]+\s+){5}(root)\s+(.{1,200})$")
# pspy: "2026/11/28 07:00:01 CMD: UID=0     PID=1234   | /bin/sh -c /opt/backup.sh"
_PSPY = re.compile(r"\bCMD:\s+UID=0\s+PID=\d+\s+\|\s+(.{1,300})$")
_LS = re.compile(r"^([-dlsc][rwxsStT-]{9})[.+]?\s+\d+\s+(\S+)\s+(\S+)\s+.*?\s(/\S+)$")
_PATHVAR = re.compile(r"^(?:PATH=)?((?:[^:\s]*:){2,}[^:\s]*)$")


# grep-style hits: "/var/www/html/wp-config.php:define( 'DB_PASSWORD', 'x' );" (value never kept)
_CRED_HIT = re.compile(r"^(/[A-Za-z0-9._+/-]{1,200})(?::\d{1,6})?:.*?\b(?:DB_PASSWORD|DB_PASS|password|passwd|pwd)\b['\"]?\s*(?:[,:=]|=>)", re.I)


def _linux_files(text: str, lines: list[str], out: dict[str, Clue]) -> None:
    hunted = 0
    for line in lines:
        s = line.strip()
        m = _CRED_HIT.match(_PEAS_NOTE.sub("", s))
        if m and hunted < 5 and not m.group(1).startswith(("/proc/", "/usr/share/", "/usr/lib/", "/etc/pam.d/")):
            k = f"cred-file:{m.group(1)}"
            if k not in out:
                out[k] = Clue(k, f"檔案疑似含密碼:{m.group(1)}(值不記錄,回原始輸出看)", LINUX + "Credential-Hunting.md")
                hunted += 1
        m = _CRON.match(s)
        p = None if m else _PSPY.search(s)
        if p:
            cmd = re.sub(r"^(?:/usr)?/bin/(?:ba|da)?sh\s+-c\s+", "", p.group(1).strip()).strip("'\"")
            if re.search(r"\btar\b.*\*", cmd):
                out.setdefault("cron:tar-wildcard", Clue("cron:tar-wildcard", "root 定期以萬用字元呼叫 tar(pspy)", LINUX + "Wildcard-Abuse.md"))
            parts = cmd.split()
            # "bash /opt/x.sh", "/usr/bin/python3 /opt/x.py": the script is the target
            if len(parts) > 1 and re.fullmatch(r"(?:\S*/)?(?:ba|da)?sh|(?:\S*/)?(?:python[0-9.]*|perl|php|ruby)", parts[0]):
                parts = parts[1:]
            target = parts[0] if parts else ""
            if _PATH.match(target) and not target.startswith(("/usr/", "/bin/", "/sbin/", "/lib", "/proc/")):
                k = f"cron:{target}"
                out.setdefault(k, Clue(k, f"root 程序執行 {target}(pspy;確認是否可寫)", LINUX + "Cron-Jobs.md"))
        if m:
            cmd = m.group(2).strip()
            if re.search(r"\btar\b.*\*", cmd):
                out.setdefault("cron:tar-wildcard", Clue("cron:tar-wildcard", "root cron 以萬用字元呼叫 tar", LINUX + "Wildcard-Abuse.md"))
            target = cmd.split()[0] if cmd.split() else ""
            if _PATH.match(target) and not target.startswith(("/usr/", "/bin/", "/sbin/", "/lib")):
                k = f"cron:{target}"
                out.setdefault(k, Clue(k, f"root cron 執行 {target}(確認是否可寫)", LINUX + "Cron-Jobs.md"))
        m = _LS.match(_PEAS_NOTE.sub("", s))
        if m:
            perms, owner, path = m.group(1), m.group(2), m.group(4)
            base = path.rsplit("/", 1)[-1]
            if perms[0] == "-" and perms[3] in "sS" and owner == "root" and _PATH.match(path) and base not in DEFAULT_SUID:
                out.setdefault(f"suid:{path}", Clue(f"suid:{path}", f"非預設 SUID:{path}", LINUX + "SUID-Binaries.md"))
            if path == "/etc/shadow" and perms[7] == "r":
                out.setdefault("file:shadow-readable", Clue("file:shadow-readable", "/etc/shadow 任何人可讀", LINUX + "Shadow-File-Cracking.md"))
            if path in ("/etc/passwd", "/etc/shadow") and perms[8] == "w":
                k = f"file:{path}-writable"
                out.setdefault(k, Clue(k, f"{path} 任何人可寫", LINUX + "Editing-passwd-File.md"))
            if path.endswith((".service", ".timer")) and perms[8] == "w":
                k = f"systemd:{path}"
                out.setdefault(k, Clue(k, f"可寫的 systemd 單元 {path}", LINUX + "Writable-systemd-Units.md"))
        if re.search(r"^root\s+\d+.*\btmux\b.*\s-S\s+(/\S+)", s):
            sock = re.search(r"\s-S\s+(/\S+)", s).group(1)
            if _PATH.match(sock):
                k = f"tmux:{sock}"
                out.setdefault(k, Clue(k, f"root 的 tmux 共用 socket {sock}", LINUX + "Screen-Tmux-Hijacking.md"))
        pm = _PATHVAR.match(s)
        if pm and "/" in pm.group(1):
            parts = pm.group(1).split(":")
            real = [x for x in parts if x not in ("", ".")]
            # every real element must be an absolute directory (rules out /etc/passwd lines)
            if real and all(x.startswith("/") for x in real) and len(real) >= 2 and any(x in ("", ".") for x in parts):
                out.setdefault("path:dot", Clue("path:dot", "PATH 含目前目錄(. 或空項目)", LINUX + "PATH-Hijacking.md"))


WIN_SHEET = "Cheatsheets/Windows-PrivEsc.md"
# cmdkey /list:   "    Target: Domain:interactive=WS01\\bob"  followed by "    User: WS01\\bob"
_CMDKEY = re.compile(r"^\s*Target:\s*(?:Domain|LegacyGeneric|Generic)[^\n]{0,200}$", re.M)
_AIE = re.compile(r"AlwaysInstallElevated\s+REG_DWORD\s+0x1\b", re.I)
# `wmic service get name,pathname` / sc qc: an unquoted executable path with a space before ".exe"
_SVC_PATH = re.compile(r"(?<![\"'])\b([A-Za-z]:\\(?:[^\\\r\n\"]+\\)*[^\\\r\n\"]*\.exe)\b", re.I)


def _windows_files(text: str, out: dict[str, Clue]) -> None:
    if _CMDKEY.search(text) and re.search(r"(?im)^\s*User:\s*\S", text):
        out.setdefault("win:cmdkey", Clue("win:cmdkey", "cmdkey 有已存的憑證(runas /savecred 候選)", WIN_SHEET))
    # both hives must be set: two reg-query hits, or WinPEAS's two "set to 1 in HKLM/HKCU" lines
    peas = set(re.findall(r"AlwaysInstallElevated set to 1 in (HKLM|HKCU)", text))
    if len(_AIE.findall(text)) >= 2 or peas == {"HKLM", "HKCU"}:
        out.setdefault("win:aie", Clue("win:aie", "AlwaysInstallElevated 在 HKLM 與 HKCU 都開啟", WIN_SHEET))
    # only service listings: WinPEAS flags the line itself; wmic/sc output have a path header
    if "No quotes and Space detected" in text:
        svc_text = "\n".join(ln for ln in text.splitlines() if "No quotes and Space detected" in ln)
    elif re.search(r"\bPathName\b|BINARY_PATH_NAME", text):
        svc_text = text
    else:
        svc_text = ""
    for m in _SVC_PATH.finditer(svc_text):
        path = m.group(1)
        low = path.lower()
        if " " not in path or low.startswith("c:\\windows\\"):
            continue
        start = m.start(1)
        if start > 0 and svc_text[start - 1] in "\"'":
            continue
        k = f"win:unquoted:{low[:120]}"
        if len([x for x in out if x.startswith("win:unquoted:")]) < 5:
            out.setdefault(k, Clue(k, f"服務路徑未加引號且含空白:{path[:120]}", WIN_SHEET))


def _windows(text: str, out: dict[str, Clue]) -> None:
    _windows_files(text, out)
    for line in text.splitlines():
        m = _PRIV_LINE.match(line.strip())
        if m and m.group(1) in WINDOWS_PRIVS:
            k = f"priv:{m.group(1)}"
            out.setdefault(k, Clue(k, f"{m.group(1)}({m.group(2)})", WINDOWS + "User-Privileges.md"))
            continue
        m = _PEAS_PRIV.match(line.strip())
        if m and m.group(1) in WINDOWS_PRIVS:
            state = "Enabled" if "ENABLED" in m.group(2) else "Disabled"
            k = f"priv:{m.group(1)}"
            out.setdefault(k, Clue(k, f"{m.group(1)}({state})", WINDOWS + "User-Privileges.md"))
    for g in WINDOWS_GROUPS:
        if re.search(r"(?:^|\\|\s)" + re.escape(g) + r"\s{2,}", text, re.M | re.I) or re.search(r"BUILTIN\\" + re.escape(g) + r"\b", text, re.I):
            k = f"wgroup:{g}"
            out.setdefault(k, Clue(k, f"{g} 群組成員", WINDOWS + "Built-in-Groups.md"))


def parse(text: str) -> list[Clue]:
    text = _ANSI.sub("", text)
    out: dict[str, Clue] = {}
    _linux(text, out)
    _windows(text, out)
    return list(out.values())


def notes() -> set[str]:
    refs = {n for _, n in LINUX_GROUPS.values()}
    refs |= {LINUX + x for x in ("Sudo.md", "Capability.md", "SUID-Binaries.md", "NFS-Root-Squash.md",
                                 "Wildcard-Abuse.md", "Cron-Jobs.md", "Shadow-File-Cracking.md", "Editing-passwd-File.md",
                                 "Writable-systemd-Units.md", "Screen-Tmux-Hijacking.md", "PATH-Hijacking.md",
                                 "Kernel-Exploits.md", "Snap.md", "Credential-Hunting.md")}
    refs |= {WINDOWS + "User-Privileges.md", WINDOWS + "Built-in-Groups.md", WIN_SHEET}
    return refs
