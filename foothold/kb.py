"""Service playbook: map an open service to enumeration topics and to the
matching note in the user's own Pentest-Note repo.

Design choice: Foothold does NOT ship a second copy of a command cheatsheet.
The commands live in Pentest-Note (single source of truth). Here we only map
port -> service -> a short list of enumeration *topics* and the note filename,
so the dashboard can say "this port is open; here is what to look at and where
your notes are". `note` is a path relative to the Pentest-Note repo.

`needs` lists what should be known first:
  "creds"  - at least one credential
  "domain" - an AD/DNS domain name
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Topic:
    id: str
    text: str            # what to look at, phrased as a goal not a command
    needs: tuple = ()
    phase: str = "enum"  # enum | auth
    note: str = ""       # more specific note; falls back to the playbook note


@dataclass(frozen=True)
class Playbook:
    key: str
    title: str
    ports: tuple
    names: tuple = ()          # nmap service names that also map here
    note: str = ""             # path within Pentest-Note
    topics: tuple = field(default_factory=tuple)


PLAYBOOKS: tuple[Playbook, ...] = (
    Playbook(
        "ftp", "FTP", (21,), ("ftp",), "03-Services/FTP.md",
        (
            Topic("ftp-anon", "匿名登入是否開放,可讀檔先翻一遍"),
            Topic("ftp-version", "版本對照已知漏洞"),
            Topic("ftp-auth", "用已知帳密登入、下載", needs=("creds",), phase="auth"),
        ),
    ),
    Playbook(
        "ssh", "SSH", (22,), ("ssh",), "03-Services/SSH.md",
        (
            Topic("ssh-methods", "支援的認證方式與版本"),
            Topic("ssh-login", "已知帳密或金鑰登入(密碼重用)", needs=("creds",), phase="auth"),
        ),
    ),
    Playbook(
        "smtp", "SMTP", (25, 465, 587), ("smtp", "smtps", "submission"), "03-Services/SMTP.md",
        (
            Topic("smtp-banner", "banner 與支援指令"),
            Topic("smtp-users", "使用者列舉(VRFY/RCPT)"),
        ),
    ),
    Playbook(
        "telnet", "Telnet", (23,), ("telnet",), "03-Services/Telnet.md",
        (
            Topic("telnet-banner", "banner 透露的設備/系統與版本"),
            Topic("telnet-default", "預設或空密碼帳號"),
            Topic("telnet-login", "已知帳密登入(密碼重用)", needs=("creds",), phase="auth"),
        ),
    ),
    Playbook(
        "mail", "IMAP/POP3", (110, 143, 993, 995), ("pop3", "pop3s", "imap", "imaps"), "03-Services/IMAP-POP3.md",
        (
            Topic("mail-caps", "banner、支援的認證方式與 TLS 憑證資訊"),
            Topic("mail-read", "用已知帳密登入讀信(常藏帳密與內部資訊)", needs=("creds",), phase="auth"),
        ),
    ),
    Playbook(
        "rservices", "R-Services", (512, 513, 514), ("exec", "login", "shell"), "03-Services/R-Services.md",
        (
            Topic("r-trust", "信任關係(.rhosts / hosts.equiv)與可直登的帳號"),
            Topic("r-users", "已登入使用者資訊"),
        ),
    ),
    Playbook(
        "ipmi", "IPMI", (623,), ("asf-rmcp", "ipmi"), "03-Services/IPMI.md",
        (
            Topic("ipmi-version", "IPMI 版本與 BMC 廠牌"),
            Topic("ipmi-hash", "RAKP 認證雜湊取得後離線破解、試廠牌預設帳密"),
        ),
    ),
    Playbook(
        "rsync", "Rsync", (873,), ("rsync",), "03-Services/Rsync.md",
        (
            Topic("rsync-modules", "列出模組,看哪些可匿名讀取"),
            Topic("rsync-auth", "用已知帳密存取受保護模組", needs=("creds",), phase="auth"),
        ),
    ),
    Playbook(
        "dns", "DNS", (53,), ("domain",), "03-Services/DNS.md",
        (
            Topic("dns-axfr", "Zone transfer 嘗試", needs=("domain",)),
            Topic("dns-sub", "子網域列舉", needs=("domain",)),
        ),
    ),
    Playbook(
        "http", "HTTP/HTTPS",
        (80, 443, 8000, 8080, 8443, 8888, 5000, 3000),
        ("http", "https", "http-proxy", "http-alt", "ssl/http"),
        "02-Web/README.md",
        (
            Topic("http-tech", "技術棧與框架指紋"),
            Topic("http-vhost", "redirect 到網域名時把 hostname 加進 hosts,找 vhost", note="02-Web/Fundamentals/Virtual-Hosts.md"),
            Topic("http-content", "目錄/檔案列舉、robots.txt、原始碼與版控外洩"),
            Topic("http-cms", "CMS/套件版本對照漏洞", note="02-Web/CMS/README.md"),
            Topic("http-login", "登入頁試預設與已知帳密", needs=("creds",), phase="auth"),
        ),
    ),
    Playbook(
        "kerberos", "Kerberos", (88,), ("kerberos-sec", "kerberos"), "07-Active-Directory/README.md",
        (
            Topic("krb-users", "使用者列舉", needs=("domain",), note="07-Active-Directory/Enumeration/Initial-Enumeration.md"),
            Topic("krb-policy", "確認密碼政策與鎖定門檻(噴灑前必做)", needs=("domain",), note="07-Active-Directory/Credential-Attacks/Default-Password-Policy.md"),
            Topic("krb-spray", "依使用者名單低頻率密碼噴灑(守住鎖定門檻)", needs=("domain", "users"), note="07-Active-Directory/Credential-Attacks/Password-Spraying-Linux.md"),
            Topic("krb-asrep", "AS-REP Roasting(免認證,需使用者名單)", needs=("domain", "users"), note="07-Active-Directory/Credential-Attacks/Kerberos/Kerberos-Attacks.md"),
            Topic("krb-roast", "Kerberoasting", needs=("creds", "domain"), phase="auth", note="07-Active-Directory/Credential-Attacks/Kerberos/Roasting/Kerberoasting-from-Linux.md"),
        ),
    ),
    Playbook(
        "rpc", "MSRPC / RPC", (111, 135), ("msrpc", "rpcbind"), "03-Services/RPC-rpcbind.md",
        (
            Topic("rpc-enum", "null session 列舉使用者/群組/網域資訊"),
            Topic("wmi-exec", "帶憑證經 WMI 遠端執行(135 + 動態埠)", needs=("creds",), phase="auth", note="03-Services/WMI.md"),
        ),
    ),
    Playbook(
        "smb", "SMB", (139, 445), ("microsoft-ds", "netbios-ssn", "smb"), "03-Services/SMB.md",
        (
            Topic("smb-shares", "可讀/可寫 share 列舉與翻檔"),
            Topic("smb-os", "OS 與網域資訊、簽章設定"),
            Topic("smb-auth", "帶憑證列使用者、pass-the-hash", needs=("creds",), phase="auth"),
        ),
    ),
    Playbook(
        "snmp", "SNMP", (161,), ("snmp",), "03-Services/SNMP.md",
        (
            Topic("snmp-walk", "community string 猜測與 walk"),
        ),
    ),
    Playbook(
        "ldap", "LDAP", (389, 636, 3268, 3269), ("ldap", "ldaps"), "07-Active-Directory/README.md",
        (
            Topic("ldap-anon", "匿名綁定,抓命名上下文與使用者", note="07-Active-Directory/Fundamentals/LDAP.md"),
            Topic("ldap-dump", "帶憑證匯出目錄", needs=("creds",), phase="auth", note="07-Active-Directory/Enumeration/Credentialed-Enumeration-Linux.md"),
        ),
    ),
    Playbook(
        "mssql", "MSSQL", (1433,), ("ms-sql-s", "mssql"), "03-Services/MSSQL.md",
        (
            Topic("mssql-login", "預設/已知帳密登入與版本", needs=("creds",), phase="auth"),
        ),
    ),
    Playbook(
        "oracle", "Oracle TNS", (1521,), ("oracle-tns", "ncube-lm"), "03-Services/Oracle-TNS.md",
        (
            Topic("ora-sid", "SID 列舉"),
        ),
    ),
    Playbook(
        "nfs", "NFS", (2049,), ("nfs", "rpcbind"), "03-Services/NFS.md",
        (
            Topic("nfs-exports", "showmount 列出匯出目錄並掛載"),
        ),
    ),
    Playbook(
        "mysql", "MySQL", (3306,), ("mysql",), "03-Services/MySQL.md",
        (
            Topic("mysql-login", "預設/已知帳密登入", needs=("creds",), phase="auth"),
        ),
    ),
    Playbook(
        "rdp", "RDP", (3389,), ("ms-wbt-server", "rdp"), "03-Services/RDP.md",
        (
            Topic("rdp-login", "已知帳密/PtH 登入,NLA 設定", needs=("creds",), phase="auth"),
        ),
    ),
    Playbook(
        "redis", "Redis", (6379,), ("redis",), "03-Services/Redis.md",
        (
            Topic("redis-noauth", "未授權存取與 INFO"),
        ),
    ),
    Playbook(
        "winrm", "WinRM", (5985, 5986), ("wsman", "winrm"), "03-Services/WinRM.md",
        (
            Topic("winrm-login", "帶憑證取得 shell", needs=("creds",), phase="auth"),
        ),
    ),
)


# ---- lookups -------------------------------------------------------------

_BY_PORT: dict[int, Playbook] = {}
_BY_NAME: dict[str, Playbook] = {}
for _pb in PLAYBOOKS:
    for _p in _pb.ports:
        _BY_PORT.setdefault(_p, _pb)
    for _n in _pb.names:
        _BY_NAME.setdefault(_n, _pb)


def for_service(port: int, name: str = "") -> Playbook | None:
    name = (name or "").lower()
    if name in _BY_NAME:
        return _BY_NAME[name]
    # service names like "ssl/http" or "http?" -> match on substring
    for n, pb in _BY_NAME.items():
        if n and n in name:
            return pb
    return _BY_PORT.get(port)


def known() -> dict:
    return {pb.key: pb.title for pb in PLAYBOOKS}


def note_for(pb: Playbook, topic: Topic) -> str:
    return topic.note or pb.note


def all_notes() -> list[tuple[str, str]]:
    """[(owner id, note path)] for every distinct note referenced."""
    seen: dict[str, str] = {}
    for pb in PLAYBOOKS:
        if pb.note:
            seen.setdefault(pb.note, pb.key)
        for t in pb.topics:
            if t.note:
                seen.setdefault(t.note, t.id)
    return sorted(((owner, path) for path, owner in seen.items()), key=lambda x: x[1])
