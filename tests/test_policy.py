from foothold import advisor, ingest, nxc, store
from foothold.cli import main
from foothold.store import Service

PASSPOL = """\
SMB         10.0.0.5        445    DC01             [*] Windows Server 2019 x64 (name:DC01) (domain:lab.local) (signing:True) (SMBv1:False)
SMB         10.0.0.5        445    DC01             [+] lab.local\\jjones:Fall2026!
SMB         10.0.0.5        445    DC01             [+] Dumping password info for domain: LAB
SMB         10.0.0.5        445    DC01             Minimum password length: 8
SMB         10.0.0.5        445    DC01             Password history length: 24
SMB         10.0.0.5        445    DC01             Password Complexity Flags: 000001
SMB         10.0.0.5        445    DC01             Reset Account Lockout Counter: 30 minutes
SMB         10.0.0.5        445    DC01             Locked Account Duration: 30 minutes
SMB         10.0.0.5        445    DC01             Account Lockout Threshold: 5
"""


def test_parse_policy():
    p = nxc.parse_policy(PASSPOL)
    assert p == {"min_length": 8, "lockout_threshold": 5, "lockout_reset": "30 minutes",
                 "lockout_duration": "30 minutes", "complexity": True}
    assert nxc.parse_policy("Account Lockout Threshold: None")["lockout_threshold"] == 0
    assert "無鎖定" in nxc.policy_line({"lockout_threshold": 0})


def test_policy_flows_into_next_and_board(home, capsys):
    main(["new", "Pol", "--scope", "10.0.0.0/24"])
    eng = store.load("Pol")
    eng.host("10.0.0.5", create=True).services.append(Service(port=88, name="kerberos-sec"))
    line = ingest.ingest_text(eng, PASSPOL, "passpol.txt")
    assert "鎖定門檻 5 次" in line
    texts = {s.topic_id: s.text for s in advisor.suggest(eng)}
    assert "鎖定門檻 5 次" in texts["krb-spray"] and "30 minutes 後重置" in texts["krb-policy"]
    assert not any("Dumping" in c.user for c in eng.creds)
    store.save(eng)
    capsys.readouterr()
    main(["board"])
    assert "密碼政策 鎖定門檻 5 次" in capsys.readouterr().out
