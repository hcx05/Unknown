"""`foothold demo`: a fictional engagement to try every feature on.

All data below is invented (documentation-style IPs on a lab range, made-up
users, placeholder passwords). Nothing here touches the network.
"""

from __future__ import annotations

import time

from . import ingest, local, shell
from .store import Engagement, list_names, save, set_current

DEMO_NAME = "demo-lab"

NMAP_NORMAL = '# Nmap 7.94 scan initiated as: nmap -sC -sV -oN scan.nmap 10.10.10.5\nNmap scan report for dc01.inlanefreight.local (10.10.10.5)\nHost is up (0.020s latency).\nNot shown: 995 closed tcp ports (reset)\nPORT     STATE SERVICE       VERSION\n21/tcp   open  ftp           vsftpd 3.0.3\n| ftp-anon: Anonymous FTP login allowed (FTP code 230)\n|_-rw-r--r--    1 0        0              33 Nov 20 10:00 note.txt\n80/tcp   open  http          nginx 1.18.0\n|_http-title: Did not follow redirect to http://blog.inlanefreight.local/\n88/tcp   open  kerberos-sec  Microsoft Windows Kerberos\n443/tcp  open  ssl/http      Apache httpd 2.4.41\n| ssl-cert: Subject: commonName=web.inlanefreight.local\n| Subject Alternative Name: DNS:web.inlanefreight.local, DNS:dev.inlanefreight.local\n| Not valid before: 2026-01-01T00:00:00\n|_Not valid after:  2027-01-01T00:00:00\n445/tcp  open  microsoft-ds?\nService Info: OS: Windows; CPE: cpe:/o:microsoft:windows\n\nHost script results:\n| smb2-security-mode:\n|   3:1:1:\n|_    Message signing enabled but not required\n| smb-os-discovery:\n|   OS: Windows Server 2019\n|_  Domain name: inlanefreight.local\n\nNmap scan report for 10.10.10.6\nHost is up.\nPORT   STATE SERVICE VERSION\n22/tcp open  ssh     OpenSSH 8.2p1 Ubuntu\n'

FEROX = '200      GET       40l      120w     1500c http://10.10.10.5/admin\n301      GET        9l       28w      312c http://10.10.10.5/.git\n404      GET        9l       28w      275c http://10.10.10.5/nope\n'

NETEXEC = 'SMB         10.10.10.5      445    DC01             [*] Windows Server 2019 Build 17763 x64 (name:DC01) (domain:inlanefreight.local) (signing:False) (SMBv1:False)\nSMB         10.10.10.5      445    DC01             [-] inlanefreight.local\\bob:wrong STATUS_LOGON_FAILURE\nSMB         10.10.10.5      445    DC01             [+] inlanefreight.local\\svc_sql:Pass123 (Pwn3d!)\nWINRM       10.10.10.5      5985   DC01             [+] INLANEFREIGHT\\svc_sql:Pass123\nSMB         10.10.10.6      445    WS01             [+] inlanefreight.local\\svc_sql:Pass123 (Pwn3d!)\nSMB         10.10.10.6      445    WS01             [+] inlanefreight.local\\svc_backup:Pass123\nSMB         10.10.10.6      445    WS01             [+] INLANEFREIGHT\\admin:aad3b435b51404eeaad3b435b51404ee:f1e2d3c4b5a697889900aabbccddeeff\n'

NETEXEC_SHARES = 'SMB         10.10.10.5      445    DC01             [+] inlanefreight.local\\svc_sql:Pass123\nSMB         10.10.10.5      445    DC01             [*] Enumerated shares\nSMB         10.10.10.5      445    DC01             Share           Permissions     Remark\nSMB         10.10.10.5      445    DC01             -----           -----------     ------\nSMB         10.10.10.5      445    DC01             ADMIN$                          Remote Admin\nSMB         10.10.10.5      445    DC01             IPC$            READ            Remote IPC\nSMB         10.10.10.5      445    DC01             Department      READ,WRITE      Team share\nSMB         10.10.10.5      445    DC01             SYSVOL          READ            Logon server share\nSMB         10.10.10.5      445    DC01             -Username-                    -Last PW Set-       -BadPW- -Description-\nSMB         10.10.10.5      445    DC01             administrator                 2026-01-01 10:00:00 0       Built-in account\nSMB         10.10.10.5      445    DC01             jjones                        2026-03-03 09:00:00 0\nSMB         10.10.10.5      445    DC01             [*] Enumerated 2 local users: INLANEFREIGHT\n'

WHATWEB = "http://10.10.10.5 [200 OK] nginx[1.18.0], JQuery[3.5.1], MetaGenerator[WordPress 5.8], Title[Inlanefreight Blog], WordPress[5.8]\n"

KERBRUTE = '2026/11/28 01:00:00 >  [+] VALID USERNAME:\t sbrown@INLANEFREIGHT.LOCAL\n2026/11/28 01:00:00 >  [+] VALID USERNAME:\t mholliday@INLANEFREIGHT.LOCAL\n'

# fictional Kerberoast hash (random hex, not a real ticket)
ROAST = "$krb5tgs$23$*svc_sql$INLANEFREIGHT.LOCAL$INLANEFREIGHT.LOCAL/svc_sql*$" + "0f1e2d3c4b5a6978" + "$" + "a5" * 64 + "\n"

# fictional local enumeration on the Linux host
LOCAL_ENUM = ("uid=1001(dev) gid=1001(dev) groups=1001(dev),999(docker)\n"
              "User dev may run the following commands on ws01:\n"
              "    (root) NOPASSWD: /usr/bin/find\n"
              "-rwsr-xr-x 1 root root 63K Mar 23  2023 /usr/bin/passwd\n"
              "-rwsr-xr-x 1 root root 16K Jan  1  2026 /opt/backup/run-backup\n")

QUESTIONS = ("Q1 FTP 上那個檔案的名稱", "Q2 可寫 SMB share 的名稱", "Q3 user flag")


def _history(t0: int) -> str:
    """zsh extended history with commands a few minutes before t0."""
    cmds = ("sudo nmap -sC -sV -oN scan.nmap 10.10.10.5", "feroxbuster -u http://10.10.10.5/",
            "nxc smb 10.10.10.5 -u svc_sql -p 'Pass123' --shares", "ls -la")
    return "".join(f": {t0 - 300 + 60 * i}:0;{c}\n" for i, c in enumerate(cmds))


def build() -> Engagement:
    eng = Engagement(name=DEMO_NAME, scope=["10.10.10.0/24", "172.16.5.0/24"], platform="Foothold demo(虛構資料)")
    eng.log("engagement 建立", kind="milestone")
    for name, text in (("scan.nmap", NMAP_NORMAL), ("ferox.txt", FEROX), ("nxc.log", NETEXEC),
                       ("nxc-shares.log", NETEXEC_SHARES), ("kerbrute.txt", KERBRUTE), ("whatweb.txt", WHATWEB)):
        ingest.ingest_text(eng, text, name)
    ingest.ingest_text(eng, ROAST, "spns.txt")
    linux = eng.host("10.10.10.6")
    if linux is not None:
        linux.local.extend(c.as_dict() for c in local.parse(LOCAL_ENUM))
    shell.merge(eng, shell.parse(_history(int(time.time()))))
    eng.questions = list(QUESTIONS)
    eng.flags[QUESTIONS[0]] = "note.txt"
    eng.flags[QUESTIONS[2]] = "HTB{demo_user_flag}"
    eng.log("flag Q3 user flag", kind="flag")
    # svc_sql is an over-privileged SQL service account (classic Kerberoast -> DA):
    # tag it admincount so the demo shows privileged-target highlighting
    from . import users as _users
    _users.merge(eng, [("svc_sql", ["admincount"])], "demo")
    return eng


def create(force: bool = False) -> Engagement:
    if DEMO_NAME in list_names() and not force:
        raise FileExistsError(f"{DEMO_NAME} 已存在;加 --force 重建")
    eng = build()
    save(eng)
    set_current(DEMO_NAME)
    return eng
