from foothold import ingest, store, users
from foothold.cli import main

KERBRUTE = """\
2026/11/28 02:00:00 >  Using KDC(s):
2026/11/28 02:00:00 >  \tdc01.lab.local:88
2026/11/28 02:00:01 >  [+] VALID USERNAME:\t jjones@LAB.LOCAL
2026/11/28 02:00:01 >  [+] VALID USERNAME:\t sbrown@LAB.LOCAL
2026/11/28 02:00:01 >  [+] VALID USERNAME:\t bad user@LAB.LOCAL
2026/11/28 02:00:02 >  Done! Tested 100 usernames (2 valid) in 1.2 seconds
"""

NXC_NEW = """\
SMB         10.0.0.5        445    DC01             [*] Windows Server 2019 x64 (name:DC01) (domain:lab.local) (signing:True) (SMBv1:False)
SMB         10.0.0.5        445    DC01             [+] lab.local\\jjones:Fall2026!
SMB         10.0.0.5        445    DC01             -Username-                    -Last PW Set-       -BadPW- -Description-
SMB         10.0.0.5        445    DC01             Administrator                 2026-01-01 10:00:00 0       Built-in account
SMB         10.0.0.5        445    DC01             Guest                         <never>             0       Built-in guest
SMB         10.0.0.5        445    DC01             svc_backup                    2026-02-02 11:00:00 0
SMB         10.0.0.5        445    DC01             [*] Enumerated 3 local users: LAB
SMB         10.9.9.9        445    OUT              -Username-                    -Last PW Set-       -BadPW- -Description-
SMB         10.9.9.9        445    OUT              outsider                      2026-01-01 10:00:00 0
"""

NXC_OLD = """\
SMB         10.0.0.5        445    DC01             [+] Enumerated domain user(s)
SMB         10.0.0.5        445    DC01             LAB.LOCAL\\administrator          badpwdcount: 0 baddpwdtime: 2026-01-01
SMB         10.0.0.5        445    DC01             LAB.LOCAL\\mholliday             badpwdcount: 0 baddpwdtime: 2026-01-01
"""


def test_kerbrute_and_nxc_users(home, tmp_path, capsys):
    main(["new", "Users", "--scope", "10.0.0.0/24"])
    eng = store.load("Users")
    assert ingest.detect(KERBRUTE) == "kerbrute"
    assert "新帳號 2" in ingest.ingest_text(eng, KERBRUTE, "kb.txt")
    assert ingest.detect(NXC_NEW) == "nxc"
    line = ingest.ingest_text(eng, NXC_NEW, "users.txt")
    assert "新帳號 3" in line                                     # outsider is out of scope
    assert "新帳號 1" in ingest.ingest_text(eng, NXC_OLD, "old.txt")  # administrator already known
    names = [u["user"] for u in eng.users]
    assert names == ["jjones", "sbrown", "Administrator", "Guest", "svc_backup", "mholliday"]
    store.save(eng)
    capsys.readouterr()
    main(["users", "--plain"])
    out = capsys.readouterr().out.split()
    assert out == names                                           # jjones from cred not duplicated
    assert "Fall2026!" not in " ".join(out)


def test_users_add_rm_and_validation(home, capsys):
    main(["new", "U2", "--scope", "10.0.0.0/24"])
    assert main(["users", "add", "alice", "bob"]) == 0
    assert main(["users", "add", "bad name"]) != 0
    main(["cred", "carol", "x"])
    main(["users", "rm", "bob"])
    capsys.readouterr()
    main(["users"])
    out = capsys.readouterr().out
    assert "alice" in out and "bob" not in out and "carol" in out and "cred" in out
    assert [n for n, _ in users.all_names(store.load("U2"))] == ["alice", "carol"]


def test_user_list_unlocks_asrep_and_spray(home):
    from foothold import advisor
    from foothold.store import Service
    main(["new", "U3", "--scope", "10.0.0.0/24"])
    eng = store.load("U3")
    eng.domain = "lab.local"
    eng.host("10.0.0.5", create=True).services.append(Service(port=88, name="kerberos-sec"))
    ids = {s.topic_id for s in advisor.suggest(eng)}
    assert "krb-policy" in ids and "krb-asrep" not in ids and "krb-spray" not in ids
    assert any("使用者名單" in g for g in advisor.gaps(eng))
    users.merge(eng, ["jjones"], "manual")
    ids = {s.topic_id for s in advisor.suggest(eng)}
    assert {"krb-asrep", "krb-spray"} <= ids
    assert not any("使用者名單" in g for g in advisor.gaps(eng))
