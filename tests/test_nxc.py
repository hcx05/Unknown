from foothold import nxc
from foothold.cli import main
from foothold.observe import observe
from foothold.store import Engagement, load

LOG = """\
\x1b[1;34mSMB\x1b[0m         10.10.10.5      445    DC01             [*] Windows Server 2019 Build 17763 x64 (name:DC01) (domain:inlanefreight.local) (signing:False) (SMBv1:False)
SMB         10.10.10.5      445    DC01             [-] inlanefreight.local\\bob:wrong STATUS_LOGON_FAILURE
SMB         10.10.10.5      445    DC01             [+] inlanefreight.local\\svc_sql:Pass123 (Pwn3d!)
WINRM       10.10.10.5      5985   DC01             [+] INLANEFREIGHT\\svc_sql:Pass123
SMB         10.10.10.6      445    WS01             [+] INLANEFREIGHT\\admin:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0
SMB         192.168.9.9     445    X                [+] x\\y:z
garbage line
"""


def _eng():
    return Engagement(name="n", scope=["10.10.10.0/24"])


def test_parse_strips_ansi_and_ignores_garbage():
    rows = nxc.parse(LOG)
    assert len(rows) == 6
    assert rows[0]["proto"] == "SMB" and rows[0]["mark"] == "*"


def test_merge_creds_hosts_and_facts():
    eng = _eng()
    st = nxc.merge(eng, nxc.parse(LOG))
    assert st["out_of_scope"] == ["192.168.9.9"]
    assert eng.domain == "inlanefreight.local"
    assert "dc01.inlanefreight.local" in eng.host("10.10.10.5").hostnames
    assert eng.host("10.10.10.5").service(5985).name == "winrm"  # created from the log
    users = {(c.domain, c.user, c.kind) for c in eng.creds}
    assert ("inlanefreight.local", "svc_sql", "password") in users
    assert ("inlanefreight.local", "admin", "hash") in users  # NetBIOS name folded into DNS domain
    assert not any(c.user == "bob" for c in eng.creds)  # [-] lines ignored
    svc = [c for c in eng.creds if c.user == "svc_sql"]
    assert len(svc) == 1  # inlanefreight.local\svc_sql and INLANEFREIGHT\svc_sql are one account
    assert sorted(svc[0].valid_on) == ["10.10.10.5:smb", "10.10.10.5:winrm"]
    assert st["admin"] == ["svc_sql@10.10.10.5:smb"]


def test_signing_false_feeds_observe():
    eng = _eng()
    nxc.merge(eng, nxc.parse(LOG))
    obs = {o.key: o for o in observe(eng)}
    assert "10.10.10.5|smb-signing" in obs
    assert "NetExec" in obs["10.10.10.5|smb-signing"].detail


def test_reimport_is_idempotent():
    eng = _eng()
    nxc.merge(eng, nxc.parse(LOG))
    st = nxc.merge(eng, nxc.parse(LOG))
    assert st["creds_new"] == 0 and st["valid_marks"] == 0


def test_cli(home, tmp_path, capsys):
    main(["new", "C", "--scope", "10.10.10.0/24"])
    f = tmp_path / "nxc.log"; f.write_text(LOG, encoding="utf-8")
    assert main(["import-nxc", str(f)]) == 0
    out = capsys.readouterr().out
    assert "管理員權限" in out and "scope 外" in out
    assert len(load("C").creds) == 2


def test_rejects_malformed_usernames():
    rows = nxc.parse("SMB 10.10.10.5 445 DC01 [+] corp\\\\\\\\bad:pw\nSMB 10.10.10.5 445 DC01 [+] corp\\\\a/b:pw\n")
    eng = _eng()
    nxc.merge(eng, rows)
    assert eng.creds == []
