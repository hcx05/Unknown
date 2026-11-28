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


PREVIEW_NAME = "meridian-corp-preview"

_PREVIEW_NMAP = (
    "# Nmap 7.94 scan initiated as: nmap -sC -sV -oN scan.nmap 10.20.10.0/24\n"
    "Nmap scan report for web01.meridian.local (10.20.10.14)\n"
    "Host is up (0.014s latency).\n"
    "PORT    STATE SERVICE  VERSION\n"
    "21/tcp  open  ftp      vsftpd 3.0.3\n"
    "| ftp-anon: Anonymous FTP login allowed (FTP code 230)\n"
    "|_-rw-r--r-- 1 0 0 218 Nov 22 09:30 deploy-notes.txt\n"
    "22/tcp  open  ssh      OpenSSH 8.9p1 Ubuntu 3ubuntu0.6\n"
    "80/tcp  open  http     nginx 1.18.0\n"
    "|_http-title: Meridian Logistics Portal\n"
    "443/tcp open  ssl/http Apache httpd 2.4.52\n"
    "Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel\n\n"
    "Nmap scan report for files01.meridian.local (10.20.10.22)\n"
    "Host is up (0.019s latency).\n"
    "PORT     STATE SERVICE      VERSION\n"
    "445/tcp  open  microsoft-ds Windows Server 2019 Standard\n"
    "5985/tcp open  wsman        Microsoft HTTPAPI httpd 2.0\n"
    "Service Info: OS: Windows; CPE: cpe:/o:microsoft:windows\n\n"
    "Host script results:\n"
    "| smb2-security-mode:\n"
    "|   3:1:1:\n"
    "|_    Message signing enabled but not required\n"
    "| smb-os-discovery:\n"
    "|   OS: Windows Server 2019\n"
    "|_  Domain name: meridian.local\n\n"
    "Nmap scan report for dc01.meridian.local (10.20.20.10)\n"
    "Host is up (0.025s latency).\n"
    "PORT     STATE SERVICE      VERSION\n"
    "88/tcp   open  kerberos-sec Microsoft Windows Kerberos\n"
    "389/tcp  open  ldap         Microsoft Windows Active Directory LDAP\n"
    "445/tcp  open  microsoft-ds Windows Server 2022 Standard\n"
    "5985/tcp open  wsman        Microsoft HTTPAPI httpd 2.0\n"
    "Service Info: OS: Windows; CPE: cpe:/o:microsoft:windows\n\n"
    "Nmap scan report for db01.meridian.local (10.20.20.35)\n"
    "Host is up (0.028s latency).\n"
    "PORT     STATE SERVICE    VERSION\n"
    "22/tcp   open  ssh        OpenSSH 9.2p1 Debian\n"
    "5432/tcp open  postgresql PostgreSQL DB 14.9\n"
    "8080/tcp open  http       Jetty 10.0.15\n"
    "Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel\n"
)

_PREVIEW_FEROX = (
    "200      GET       52l      180w     2410c http://10.20.10.14/admin\n"
    "301      GET        9l       28w      312c http://10.20.10.14/.git\n"
    "200      GET       18l       64w      890c http://10.20.10.14/backup.tar.gz\n"
    "403      GET       10l       30w      280c http://10.20.10.14/server-status\n"
)

_PREVIEW_WHATWEB = (
    "http://10.20.10.14 [200 OK] nginx[1.18.0], WordPress[6.2], PHP[8.1.2], Title[Meridian Logistics Portal]\n"
)

_PREVIEW_NXC = (
    "SMB         10.20.10.22     445    FILES01          [*] Windows Server 2019 Build 17763 x64 (name:FILES01) (domain:meridian.local) (signing:False) (SMBv1:False)\n"
    "SMB         10.20.10.22     445    FILES01          [+] meridian.local\\svc_deploy:Meridian!2026 (Pwn3d!)\n"
    "WINRM       10.20.10.22     5985   FILES01          [+] MERIDIAN\\svc_deploy:Meridian!2026\n"
    "SMB         10.20.20.10     445    DC01             [+] meridian.local\\svc_deploy:Meridian!2026\n"
    "SMB         10.20.20.10     445    DC01             [+] meridian.local\\svc_backup:Meridian!2026\n"
    "SMB         10.20.20.10     445    DC01             [+] MERIDIAN\\sql_admin:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c (Pwn3d!)\n"
)

_PREVIEW_SHARES = (
    "SMB         10.20.10.22     445    FILES01          [+] meridian.local\\svc_deploy:Meridian!2026\n"
    "SMB         10.20.10.22     445    FILES01          [*] Enumerated shares\n"
    "SMB         10.20.10.22     445    FILES01          Share           Permissions     Remark\n"
    "SMB         10.20.10.22     445    FILES01          -----           -----------     ------\n"
    "SMB         10.20.10.22     445    FILES01          ADMIN$                          Remote Admin\n"
    "SMB         10.20.10.22     445    FILES01          Department      READ,WRITE      Shared project files\n"
    "SMB         10.20.10.22     445    FILES01          Backups         READ            Nightly archive\n"
    "SMB         10.20.10.22     445    FILES01          IPC$            READ            Remote IPC\n"
)

_PREVIEW_ROAST = (
    "$krb5tgs$23$*sql_admin$MERIDIAN.LOCAL$MERIDIAN.LOCAL/sql_admin*$"
    + "1a2b3c4d5e6f7081"
    + "$"
    + "b4" * 64
    + "\n"
)


def build_preview() -> Engagement:
    """Rich fictional multi-host, multi-severity engagement for dashboard previews.

    All IPs, hostnames, accounts, secrets, findings, and flags are invented.
    Never touches the network or disk.
    """
    from . import topology, users as _users
    from .store import Finding, now_iso

    eng = Engagement(
        name=PREVIEW_NAME,
        scope=["10.20.10.0/24", "10.20.20.0/24"],
        platform="Foothold 示範案件（虛構企業內網）",
        domain="meridian.local",
    )
    eng.log("engagement 建立（授權 DMZ 與內部網段滲透測試）", kind="milestone")
    for name, text in (
        ("scan.nmap", _PREVIEW_NMAP),
        ("ferox.txt", _PREVIEW_FEROX),
        ("whatweb.txt", _PREVIEW_WHATWEB),
        ("nxc.log", _PREVIEW_NXC),
        ("nxc-shares.log", _PREVIEW_SHARES),
        ("spns.txt", _PREVIEW_ROAST),
    ):
        ingest.ingest_text(eng, text, name)

    # Local enumeration clues on web01
    web01 = eng.host("10.20.10.14")
    if web01 is not None:
        web01.local.extend(c.as_dict() for c in local.parse(LOCAL_ENUM))

    # Record pivot from DMZ web01 into internal AD subnet
    topology.add_pivot(eng, "10.20.10.14", "10.20.20.0/24", "SSH dynamic SOCKS5 proxy")
    eng.log("樞紐 10.20.10.14 → 10.20.20.0/24（SSH SOCKS5 跳板建立）", kind="milestone", host="10.20.10.14")

    # Tag accounts for AD privilege intelligence
    _users.merge(eng, [("sql_admin", ["admincount", "spn"]), ("svc_deploy", []), ("svc_backup", []), ("jlin", ["asrep"])], "preview")

    # Mark realistic partial checklist progress
    ts = now_iso()
    for key in (
        "10.20.10.14|21/tcp|ftp-anon",
        "10.20.10.14|80/tcp|http-dir",
        "10.20.10.14|80/tcp|http-tech",
        "10.20.10.14|22/tcp|ssh-banner",
        "10.20.10.14|local|group:docker",
        "10.20.10.22|445/tcp|smb-shares",
        "10.20.10.22|445/tcp|smb-signing",
        "10.20.20.10|88/tcp|krb-roast",
        "10.20.20.10|445/tcp|smb-shares",
    ):
        eng.done[key] = ts

    # Findings across all 5 severities and multiple hosts
    findings = [
        Finding(
            title="特權服務帳號 sql_admin 可 Kerberoast 且具網域高權限",
            host="10.20.20.10",
            severity="critical",
            detail="sql_admin 同時具備 SPN 與 adminCount=1，以 RC4 加密核發 TGS 票證，離線破解後可取得 DC01 SMB 管理權限。",
            evidence="SPN MERIDIAN.LOCAL/sql_admin (RC4-HMAC) -> valid on 10.20.20.10:smb",
        ),
        Finding(
            title="Web 主機暴露 .git 目錄與備份壓縮檔",
            host="10.20.10.14",
            severity="high",
            detail="HTTP 80 埠可直接存取 /.git 與 /backup.tar.gz，內含部署腳本與服務帳號設定，成為進入內網的初始突破口。",
            evidence="GET /backup.tar.gz -> 200 OK; GET /.git -> 301 Moved Permanently",
        ),
        Finding(
            title="跨主機與多帳號共用部署密碼",
            host="10.20.10.22",
            severity="high",
            detail="svc_deploy 與 svc_backup 共用相同密碼且橫跨 FILES01 與 DC01 有效，造成單點外洩即可橫向移動。",
            evidence="nxc smb/winrm 驗證 10.20.10.22 與 10.20.20.10 皆通過",
        ),
        Finding(
            title="檔案伺服器 SMB 未強制簽章且 Department 共用資料夾可寫入",
            host="10.20.10.22",
            severity="medium",
            detail="SMB signing 設為 False 存在中繼風險，且一般部署帳號對 Department share 具備 READ,WRITE 權限。",
            evidence="signing:False; share Department -> READ,WRITE (svc_deploy)",
        ),
        Finding(
            title="web01 本機帳號位於 docker 群組且含客製 SUID 備份程式",
            host="10.20.10.14",
            severity="medium",
            detail="dev 帳號具 docker 群組權限與 NOPASSWD find 設定，可於本機快速提升至 root 權限。",
            evidence="groups=1001(dev),999(docker); /opt/backup/run-backup (-rwsr-xr-x)",
        ),
        Finding(
            title="FTP 服務允許匿名登入並揭露部署備忘錄",
            host="10.20.10.14",
            severity="low",
            detail="21/tcp 允許 anonymous 讀取 deploy-notes.txt，洩漏內部網站路徑與主機命名規則。",
            evidence="ftp-anon: 230 Login successful -> deploy-notes.txt",
        ),
        Finding(
            title="內部資料庫主機 db01 開放 PostgreSQL 與 8080 管理介面",
            host="10.20.20.35",
            severity="info",
            detail="經由 web01 跳板可達 10.20.20.35 的 5432/tcp 與 8080/tcp，目前尚未完成憑證測試與資料庫枚舉。",
            evidence="nmap via pivot: 22/tcp ssh, 5432/tcp postgresql, 8080/tcp Jetty",
        ),
    ]
    for f in findings:
        added = eng.add_finding(f)
        eng.log(f"finding #{added.id} [{added.severity}] {added.title}", kind="finding", host=added.host)

    # Questions & Flags (masked automatically in board)
    eng.questions = [
        "Q1 DMZ 初始立足點主機與突破口",
        "Q2 檔案伺服器可寫入共用名稱",
        "Q3 內部 AD 網域旗標（DC01）",
        "Q4 資料庫主機 db01 機敏驗證碼",
    ]
    eng.flags[eng.questions[0]] = "web01:/backup.tar.gz"
    eng.flags[eng.questions[1]] = "Department"
    eng.flags[eng.questions[2]] = "FLAG{meridian_dc01_preview_2026}"
    eng.log("flag Q3 內部 AD 網域旗標（DC01）", kind="flag", host="10.20.20.10")

    return eng

