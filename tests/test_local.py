from foothold import local, store
from foothold.cli import main

LINUX = """\
uid=1001(htb-student) gid=1001(htb-student) groups=1001(htb-student),4(adm),998(docker),24(cdrom)
Matching Defaults entries for htb-student on target:
    env_reset, mail_badpass, env_keep+=LD_PRELOAD

User htb-student may run the following commands on target:
    (root) NOPASSWD: /usr/bin/openssl
    (ALL : ALL) /usr/bin/tcpdump
$ getcap -r / 2>/dev/null
/usr/bin/ping = cap_net_raw+ep
/usr/bin/python3.8 = cap_setuid+ep
/usr/bin/vim.basic cap_dac_override=eip
/usr/bin/passwd
/usr/bin/su
/usr/bin/mount
/usr/bin/sudo
/usr/local/bin/backup_helper
/tmp/evil;rm -rf
/srv/share *(rw,sync,no_root_squash)
"""

WINDOWS = """\
PRIVILEGES INFORMATION
----------------------
Privilege Name                Description                               State
============================= ========================================= ========
SeShutdownPrivilege           Shut down the system                      Disabled
SeImpersonatePrivilege        Impersonate a client after authentication Enabled
SeBackupPrivilege             Back up files and directories             Disabled

GROUP INFORMATION
-----------------
Group Name                             Type             SID          Attributes
====================================== ================ ============ ==================================================
BUILTIN\\Server Operators               Alias            S-1-5-32-549 Mandatory group, Enabled by default
BUILTIN\\Users                          Alias            S-1-5-32-545 Mandatory group, Enabled by default
"""


def test_linux_clues():
    keys = {c.key: c for c in local.parse(LINUX)}
    assert {"group:docker", "group:adm"} <= keys.keys() and "group:cdrom" not in keys
    assert "sudo:(root) NOPASSWD: /usr/bin/openssl" in keys and "sudo:(ALL : ALL) /usr/bin/tcpdump" in keys
    assert "sudo:env_keep" in keys
    assert "cap:/usr/bin/python3.8" in keys and "cap:/usr/bin/vim.basic" in keys and "cap:/usr/bin/ping" not in keys
    assert "suid:/usr/local/bin/backup_helper" in keys and "suid:/usr/bin/passwd" not in keys
    assert not any("evil" in k for k in keys)                 # invalid path rejected
    assert "nfs:no_root_squash" in keys
    assert all(c.note.startswith("05-Privilege-Escalation/") for c in keys.values())


def test_windows_clues():
    keys = {c.key: c.text for c in local.parse(WINDOWS)}
    assert keys["priv:SeImpersonatePrivilege"].endswith("(Enabled)")
    assert "priv:SeBackupPrivilege" in keys and "priv:SeShutdownPrivilege" not in keys
    assert "wgroup:Server Operators" in keys and not any("Users" in k for k in keys)


def test_cli_flow(home, tmp_path, capsys):
    main(["new", "Loc", "--scope", "10.0.0.0/24"])
    eng = store.load("Loc"); eng.host("10.0.0.5", create=True); store.save(eng)
    f = tmp_path / "enum.txt"; f.write_text(LINUX)
    assert main(["local", "10.0.0.5", str(f)]) == 0
    n = len(store.load("Loc").host("10.0.0.5").local)
    main(["local", "10.0.0.5", str(f)])                      # idempotent
    assert len(store.load("Loc").host("10.0.0.5").local) == n
    assert main(["local", "10.9.9.9", str(f)]) != 0           # unknown / out of scope host
    capsys.readouterr()
    main(["next"])
    out = capsys.readouterr().out
    assert "本機提權線索" in out and "docker 群組成員" in out
    assert main(["done", "10.0.0.5", "local", "group:docker"]) == 0
    assert main(["done", "10.0.0.5", "local", "nope"]) != 0
    capsys.readouterr()
    main(["next"])
    assert "docker 群組成員" not in capsys.readouterr().out
    main(["show", "10.0.0.5"])
    assert "✓ docker 群組成員" in capsys.readouterr().out


def test_obsidian_host_page_lists_clues(home, tmp_path):
    from foothold import obsidian
    main(["new", "Loc2", "--scope", "10.0.0.0/24"])
    eng = store.load("Loc2")
    h = eng.host("10.0.0.5", create=True)
    h.local = [c.as_dict() for c in local.parse(WINDOWS)]
    obsidian.export(eng, tmp_path)
    page = (tmp_path / "loc2" / "hosts" / "10.0.0.5.md").read_text()
    assert "## 本機提權線索" in page and "Windows/User-Privileges" in page


def test_board_shows_clue_counts_and_user_tags(home, capsys):
    from foothold import users
    main(["new", "Loc3", "--scope", "10.0.0.0/24"])
    eng = store.load("Loc3")
    h = eng.host("10.0.0.5", create=True)
    h.local = [c.as_dict() for c in local.parse("uid=1(x) groups=998(docker),4(adm)")]
    eng.done["10.0.0.5|local|group:docker"] = "x"
    users.merge(eng, [("svc_sql", ["spn"]), ("old", ["asrep", "disabled"])], "bloodhound")
    store.save(eng)
    capsys.readouterr()
    main(["board"])
    out = capsys.readouterr().out
    assert "提權線索 1/2" in out and "users 2 (spn 1)" in out


FILES = """\
$ cat /etc/crontab
SHELL=/bin/sh
*/1 * * * * root cd /home/backup && tar -zcf /tmp/backup.tgz *
*/5 * * * * root /opt/scripts/cleanup.sh
0 3 * * * root /usr/sbin/logrotate /etc/logrotate.conf
$ ls -l /etc/passwd /etc/shadow /etc/systemd/system/web.service
-rw-rw-rw- 1 root root 2380 Nov 20 10:00 /etc/passwd
-rw-r--r-- 1 root shadow 1200 Nov 20 10:00 /etc/shadow
-rw-rw-rw- 1 root root 300 Nov 20 10:00 /etc/systemd/system/web.service
-rw-r--r-- 1 root root 300 Nov 20 10:00 /etc/systemd/system/ok.service
$ ps aux | grep tmux
root      4806  0.0  0.1  29416  3204 ?        Ss   06:27   0:00 tmux -S /shareds new -s debugsess
$ echo $PATH
.:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin
"""


def test_linux_file_clues():
    keys = {c.key: c.note.rsplit("/", 1)[-1] for c in local.parse(FILES)}
    assert keys["cron:tar-wildcard"] == "Wildcard-Abuse.md"
    assert keys["cron:/opt/scripts/cleanup.sh"] == "Cron-Jobs.md" and not any("logrotate" in k for k in keys)
    assert keys["file:/etc/passwd-writable"] == "Editing-passwd-File.md"
    assert keys["file:shadow-readable"] == "Shadow-File-Cracking.md"
    assert "systemd:/etc/systemd/system/web.service" in keys and "systemd:/etc/systemd/system/ok.service" not in keys
    assert keys["tmux:/shareds"] == "Screen-Tmux-Hijacking.md"
    assert keys["path:dot"] == "PATH-Hijacking.md"


def test_normal_files_no_clues():
    ok = "-rw-r--r-- 1 root root 2380 Nov 20 10:00 /etc/passwd\n-rw-r----- 1 root shadow 1 Nov 20 10:00 /etc/shadow\n/usr/local/bin:/usr/bin:/bin\n"
    assert local.parse(ok) == []


def test_passwd_lines_are_not_path():
    passwd = "root:x:0:0:root:/root:/bin/bash\nhtb:x:1000:1000::/home/htb:/bin/bash\n"
    assert not any(c.key == "path:dot" for c in local.parse(passwd))
    assert any(c.key == "path:dot" for c in local.parse("PATH=/usr/bin::/bin\n"))


LINPEAS = (
    "\x1b[1;34m╔══════════╣ \x1b[1;32mUsers Information\x1b[0m\n"
    "uid=1000(lab) gid=1000(lab) groups=1000(lab),\x1b[1;31m999(docker)\x1b[0m\n"
    "\x1b[1;34m╔══════════╣ \x1b[1;32mSUID - Check easy privesc\x1b[0m\n"
    "-rwsr-xr-x 1 root root 63K Mar 23  2023 /usr/bin/passwd\n"
    "-rwsr-xr-x 1 root root 31K Feb 21  2022 /usr/bin/pkexec  --->  Linux4.10_to_5.1.17(CVE-2019-13272)\n"
    "-rwsr-xr-x 1 root root 1.2M Jan  1  2024 \x1b[1;31m/opt/tools/backup\x1b[0m\n"
    "-rwsr-xr-x 1 lab lab 10K Jan  1  2024 /home/lab/mine\n"
    "\x1b[1;34m╔══════════╣ \x1b[1;32mCapabilities\x1b[0m\n"
    "/usr/bin/python3.8 = cap_setuid+ep\n"
)

WINPEAS = (
    "\x1b[36m  [+] Current Token privileges\x1b[0m\n"
    "    SeChangeNotifyPrivilege: SE_PRIVILEGE_ENABLED_BY_DEFAULT, SE_PRIVILEGE_ENABLED\n"
    "    SeImpersonatePrivilege: SE_PRIVILEGE_ENABLED_BY_DEFAULT, SE_PRIVILEGE_ENABLED\n"
    "    SeBackupPrivilege: DISABLED\n"
    "    Current groups: Domain Users, Everyone, Builtin\\Remote Management Users, Users\n"
)


def test_linpeas_report():
    keys = {c.key: c for c in local.parse(LINPEAS)}
    assert "group:docker" in keys
    assert "suid:/opt/tools/backup" in keys
    assert "suid:/usr/bin/passwd" not in keys and "suid:/usr/bin/pkexec" not in keys
    assert "suid:/home/lab/mine" not in keys  # not root-owned
    assert "cap:/usr/bin/python3.8" in keys
    assert not any("\x1b" in c.text for c in keys.values())


def test_winpeas_report():
    keys = {c.key: c for c in local.parse(WINPEAS)}
    assert keys["priv:SeImpersonatePrivilege"].text.endswith("(Enabled)")
    assert keys["priv:SeBackupPrivilege"].text.endswith("(Disabled)")
    assert "priv:SeChangeNotifyPrivilege" not in keys
    assert "wgroup:Remote Management Users" in keys


def test_import_points_to_local():
    import pytest

    from foothold import ingest
    eng = store.Engagement(name="x", scope=["10.0.0.0/24"])
    with pytest.raises(ValueError, match="foothold local"):
        ingest.ingest_text(eng, LINPEAS, "linpeas.txt")


def test_version_clues():
    text = ("Linux web01 5.4.0-42-generic #46-Ubuntu SMP Fri Jul 10 00:24:02 UTC 2020 x86_64 x86_64 x86_64 GNU/Linux\n"
            "Sudo version 1.8.31\nSudoers policy plugin version 1.8.31\n"
            "snap    2.32.5\nsnapd   2.32.5\nseries  16\n")
    keys = {c.key: c.text for c in local.parse(text)}
    assert "5.4.0-42-generic" in keys["kernel"] and "1.8.31" in keys["sudo:version"] and "2.32.5" in keys["snapd"]
    assert "kernel" in {c.key for c in local.parse("Linux version 6.1.0-13-amd64 (debian-kernel@lists.debian.org)")}
    assert not local.parse("Linux is great\n")


def test_control_chars_stripped():
    text = "User lab may run the following commands on web:\n    (root) NOPASSWD: /usr/bin/fi\x07nd\x1b]0;title\x07\n"
    clue = [c for c in local.parse(text) if c.key.startswith("sudo:")][0]
    assert "\x07" not in clue.text and "\x1b" not in clue.text and "/usr/bin/find" in clue.text


PSPY = (
    "pspy - version: v1.2.1 - Commit SHA: fictional\n"
    "2026/11/28 07:00:01 CMD: UID=0     PID=1      | /sbin/init\n"
    "2026/11/28 07:01:01 CMD: UID=0     PID=2201   | /usr/sbin/CRON -f\n"
    "2026/11/28 07:01:01 CMD: UID=0     PID=2202   | /bin/sh -c /opt/scripts/backup.sh\n"
    "2026/11/28 07:01:01 CMD: UID=0     PID=2203   | /bin/bash /opt/scripts/backup.sh\n"
    "2026/11/28 07:01:01 CMD: UID=0     PID=2204   | tar czf /tmp/web.tgz *\n"
    "2026/11/28 07:01:01 CMD: UID=0     PID=2206   | /usr/bin/python3 /srv/clean.py\n"
    "2026/11/28 07:01:02 CMD: UID=1000  PID=2205   | /home/dev/run.sh\n"
)


def test_pspy_root_processes():
    keys = {c.key: c for c in local.parse(PSPY)}
    assert "cron:/opt/scripts/backup.sh" in keys and "cron:tar-wildcard" in keys and "cron:/srv/clean.py" in keys
    assert keys["cron:/opt/scripts/backup.sh"].note.endswith("Cron-Jobs.md")
    assert not any("/home/dev" in k or "init" in k or "CRON" in k for k in keys)


WIN_FILES = r"""
C:\> cmdkey /list

Currently stored credentials:

    Target: Domain:interactive=WS01\administrator
    Type: Domain Password
    User: WS01\administrator

C:\> reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer
    AlwaysInstallElevated    REG_DWORD    0x1
C:\> reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer
    AlwaysInstallElevated    REG_DWORD    0x1

C:\> wmic service get name,pathname
Name            PathName
AppSvc          C:\Program Files\Lab App\Service Host\apphost.exe
GoodSvc         "C:\Program Files\Good App\good.exe" -k
Spooler         C:\Windows\System32\spoolsv.exe
"""


def test_windows_file_clues():
    keys = {c.key for c in local.parse(WIN_FILES)}
    assert {"win:cmdkey", "win:aie", r"win:unquoted:c:\program files\lab app\service host\apphost.exe"} <= keys
    assert not any("good.exe" in k or "spoolsv" in k for k in keys)


def test_windows_clues_need_context():
    # a process list path with spaces, one hive only, no stored creds: nothing
    text = ("Image Name   PID\nC:\\Program Files\\Windows Defender\\MsMpEng.exe 2001\n"
            "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer\n    AlwaysInstallElevated    REG_DWORD    0x1\nHKCU query: not found\n")
    assert not [c for c in local.parse(text) if c.key.startswith("win:")]


GREP_HITS = (
    "/var/www/html/wp-config.php:define( 'DB_PASSWORD', 'Fict-wp-db' );\n"
    "/opt/app/.env:12:DB_PASS=Fict-env\n"
    "/usr/share/doc/x/README:password = example\n"
    "/etc/pam.d/common-password:password requisite pam_pwquality.so\n"
    "/home/dev/notes.txt: nothing here\n"
)


def test_credential_hunting_hits():
    clues = {c.key: c for c in local.parse(GREP_HITS)}
    assert set(clues) == {"cred-file:/var/www/html/wp-config.php", "cred-file:/opt/app/.env"}
    assert all("Fict" not in c.text for c in clues.values())
    assert clues["cred-file:/opt/app/.env"].note.endswith("Credential-Hunting.md")


def test_local_cli_mentions_flag_like_strings(tmp_path, monkeypatch, capsys):
    from foothold.cli import main
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    main(["new", "l", "--scope", "10.0.0.0/24"])
    g = tmp_path / "s.gnmap"
    g.write_text("Host: 10.0.0.5 ()\tPorts: 22/open/tcp//ssh//\n")
    main(["import", str(g)])
    f = tmp_path / "enum.txt"
    f.write_text("uid=1001(dev) gid=1001(dev) groups=1001(dev),999(docker)\nHTB{fict_local}\n")
    main(["local", "10.0.0.5", str(f)])
    out = capsys.readouterr().out
    assert "1 個像 flag 的字串" in out and "fict_local" not in out
