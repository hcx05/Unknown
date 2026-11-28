"""End-to-end: an AD session through the CLI (fictional lab)."""

from foothold.cli import main
from tests import test_users

GNMAP = ("Host: 10.0.0.10 (dc01.lab.htb)\tPorts: 53/open/tcp//domain//, 88/open/tcp//kerberos-sec//, "
         "389/open/tcp//ldap//, 445/open/tcp//microsoft-ds//, 5985/open/tcp//wsman//\n")
ASREP = "$krb5asrep$23$amy@LAB.HTB:" + "1a" * 16 + "$" + "2b" * 100 + "\n"
POT = "$krb5asrep$23$amy@LAB.HTB:" + "1a" * 16 + "$" + "2b" * 100 + ":Fict-amy-1\n"
NXC = ("SMB         10.0.0.10       445    DC01             [*] Windows 10 / Server 2019 Build 17763 x64 (name:DC01) (domain:lab.htb) (signing:True) (SMBv1:False)\n"
       "SMB         10.0.0.10       445    DC01             [+] lab.htb\\amy:Fict-amy-1\n"
       "WINRM       10.0.0.10       5985   DC01             [+] lab.htb\\amy:Fict-amy-1 (Pwn3d!)\n")


def test_ad_session(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    files = {"scan.gnmap": GNMAP, "domain_users.json": test_users.LDD, "acc.txt": test_users.NET_ACCOUNTS,
             "asrep.txt": ASREP}
    for name, text in files.items():
        (tmp_path / name).write_text(text)
    main(["new", "ad", "--scope", "10.0.0.0/24"])
    assert main(["import", *(str(tmp_path / n) for n in files)]) == 0
    out = capsys.readouterr().out
    assert "foothold set domain lab.htb" in out and "鎖定門檻 5 次" in out
    main(["set", "domain", "lab.htb"])
    main(["creds", "--uncracked"])
    assert "amy" in capsys.readouterr().out
    (tmp_path / "hashcat.potfile").write_text(POT)
    (tmp_path / "nxc.log").write_text(NXC)
    assert main(["import", str(tmp_path / "hashcat.potfile"), str(tmp_path / "nxc.log")]) == 0
    capsys.readouterr()
    main(["creds", "--uncracked"])
    assert "amy" not in capsys.readouterr().out
    main(["creds"])
    creds = capsys.readouterr().out
    # the AS-REP hash stays as its own record; the cracked password and the NetExec login are one credential
    pw = [ln for ln in creds.splitlines() if "amy" in ln and "password" in ln]
    assert len(pw) == 1 and "cracked (asrep)" in pw[0] and "10.0.0.10:winrm" in pw[0]
    assert "Fict-amy-1" not in creds
    main(["observe"])
    obs = capsys.readouterr().out
    for title in ("帳號不需 Kerberos 預驗證", "帳號描述欄疑似含密碼", "不需預驗證的帳號使用弱密碼"):
        assert title in obs, title
    assert "Fict" not in obs
    main(["board"])
    board = capsys.readouterr().out
    assert "10.0.0.10" in board


def test_export_uncracked_hashes(tmp_path, monkeypatch, capsys):
    import os
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    (tmp_path / "asrep.txt").write_text(ASREP)
    main(["new", "ex", "--scope", "10.0.0.0/24"])
    main(["import", str(tmp_path / "asrep.txt")])
    out_dir = tmp_path / "hashes"
    assert main(["creds", "--uncracked", "--export", str(out_dir)]) == 0
    f = out_dir / "krb5asrep.txt"
    assert f.read_text() == ASREP and oct(os.stat(f).st_mode & 0o777) == "0o600"
    assert main(["creds", "--uncracked", "--export", str(out_dir)]) == 1   # never overwrite


NTDS = ("[*] Using the DRSUAPI method to get NTDS.DIT secrets\n"
        "lab.htb\\jdoe:1103:aad3b435b51404eeaad3b435b51404ee:0011223344556677889900aabbccddee:::\n"
        "lab.htb\\svc:1104:aad3b435b51404eeaad3b435b51404ee:112233445566778899aabbccddeeff00:::\n")
MIMI = ("mimikatz # sekurlsa::logonpasswords\n"
        "\t * Username : helen\n\t * Domain   : LAB\n\t * Password : Fict-shared-9\n"
        "\t * Username : george\n\t * Domain   : LAB\n\t * Password : Fict-shared-9\n")


def test_ad_domain_compromise_and_reuse(tmp_path, monkeypatch, capsys):
    import json as _json
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    (tmp_path / "scan.gnmap").write_text(GNMAP)
    (tmp_path / "ntds.txt").write_text(NTDS)
    (tmp_path / "mimi.txt").write_text(MIMI)
    main(["new", "dc", "--scope", "10.0.0.0/24", "--domain", "lab.htb"])
    assert main(["import", str(tmp_path / "scan.gnmap"), str(tmp_path / "ntds.txt"), str(tmp_path / "mimi.txt")]) == 0
    capsys.readouterr()
    main(["board"])
    board = capsys.readouterr().out
    assert "網域已淪陷" in board          # NTDS dump => domain owned
    assert "密碼重用" in board            # helen/george share a password
    assert "Fict-shared-9" not in board   # secret stays masked
    main(["brief", "--json"])
    snap = _json.loads(capsys.readouterr().out)
    assert snap["domain_owned"] is True
    assert any(g["count"] >= 2 for g in snap["reuse"]["shared_secrets"])
    assert "Fict-shared-9" not in _json.dumps(snap, ensure_ascii=False)


def test_export_notes_rc4_count(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    spns = ("$krb5tgs$23$*svc$LAB$x*$" + "aa" * 16 + "$" + "bb" * 64 + "\n"
            "$krb5tgs$18$svc2$LAB$*x*$" + "cc" * 16 + "$" + "dd" * 64 + "\n")
    (tmp_path / "spns.txt").write_text(spns)
    main(["new", "rc", "--scope", "10.0.0.0/24"])
    main(["import", str(tmp_path / "spns.txt")])
    capsys.readouterr()
    assert main(["creds", "--uncracked", "--export", str(tmp_path / "h")]) == 0
    out = capsys.readouterr().out
    assert "1 筆 RC4" in out
