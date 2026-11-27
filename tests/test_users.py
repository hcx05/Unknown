import json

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


BH = """{"data": [
 {"Properties": {"name": "JJONES@LAB.LOCAL", "samaccountname": "jjones", "dontreqpreauth": true, "enabled": true}},
 {"Properties": {"name": "SVC_SQL@LAB.LOCAL", "samaccountname": "svc_sql", "hasspn": true, "enabled": true, "admincount": true}},
 {"Properties": {"name": "OLD@LAB.LOCAL", "samaccountname": "old", "dontreqpreauth": true, "enabled": false}},
 {"Properties": {"name": "BAD NAME@LAB.LOCAL"}},
 {"nothing": 1}
], "meta": {"type": "users", "count": 5, "version": 5}}"""


def test_bloodhound_users(home, capsys):
    from foothold import advisor
    from foothold.store import Service
    main(["new", "BH", "--scope", "10.0.0.0/24"])
    eng = store.load("BH")
    eng.domain = "lab.local"
    eng.host("10.0.0.5", create=True).services.append(Service(port=88, name="kerberos-sec"))
    users.merge(eng, ["jjones"], "kerbrute")                 # existing entry gets tags merged
    assert ingest.detect(BH) == "bloodhound"
    line = ingest.ingest_text(eng, BH, "20261128_users.json")
    assert "帳號 3(新 2)" in line and "不需預驗證 1" in line and "有 SPN 1" in line
    assert users.tagged(eng, "asrep") == ["jjones"]          # disabled 'old' excluded
    eng.add_cred(__import__("foothold.store", fromlist=["Credential"]).Credential(user="x", secret="y"))
    texts = {s.topic_id: s.text for s in advisor.suggest(eng)}
    assert "jjones" in texts["krb-asrep"] and "svc_sql" in texts["krb-roast"]
    store.save(eng)
    capsys.readouterr()
    main(["users", "--tag", "spn", "--plain"])
    assert capsys.readouterr().out.split() == ["svc_sql"]
    main(["users"])
    assert "spn admincount" in capsys.readouterr().out


def test_bloodhound_other_types_rejected(home):
    import pytest
    with pytest.raises(ValueError):
        users.parse_bloodhound('{"data": [], "meta": {"type": "computers"}}')


def test_bloodhound_zip(home, tmp_path, capsys):
    import zipfile
    main(["new", "BZ", "--scope", "10.0.0.0/24"])
    z = tmp_path / "20261128_bloodhound.zip"
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("20261128_users.json", BH)
        f.writestr("20261128_computers.json", '{"data": [], "meta": {"type": "computers"}}')
        f.writestr("../evil_users.json", BH)          # never extracted; read in memory only
    assert main(["import", str(z)]) == 0
    assert "不需預驗證" in capsys.readouterr().out
    assert {"jjones", "svc_sql"} <= {u["user"] for u in store.load("BZ").users}
    assert not (tmp_path.parent / "evil_users.json").exists()
    bad = tmp_path / "bad.zip"; bad.write_bytes(b"PK\x03\x04garbage")
    assert main(["import", str(bad)]) != 0


NETUSER = """The request will be processed at a domain controller for domain LAB.LOCAL.


User accounts for \\\\DC01

-------------------------------------------------------------------------------
Administrator            guest                    htb-student
krbtgt                   mmorgan
The command completed successfully.

"""


def test_net_user_domain():
    from foothold import ingest, store
    assert users.parse_netuser(NETUSER) == ["Administrator", "guest", "htb-student", "krbtgt", "mmorgan"]
    eng = store.Engagement(name="nu", scope=["10.0.0.0/24"])
    assert ingest.ingest_text(eng, NETUSER, "netuser.txt") == "net user:帳號 5(新 5)"


SMTP_ENUM = """Starting smtp-user-enum v1.2 ( http://pentestmonkey.net/tools/smtp-user-enum )
 ----------------------------------------------------------
######## Scan started at Fri Nov 27 10:00:00 2026 #########
10.0.0.5: robin exists
10.0.0.5: root exists
10.9.9.9: other exists
######## Scan completed at Fri Nov 27 10:00:10 2026 #########
3 results.
"""


def test_smtp_user_enum():
    from foothold import ingest, store
    assert users.parse_smtp_enum(SMTP_ENUM)[:2] == [("10.0.0.5", "robin"), ("10.0.0.5", "root")]
    eng = store.Engagement(name="se", scope=["10.0.0.0/24"])
    assert ingest.detect(SMTP_ENUM) == "smtp-user-enum"
    assert ingest.ingest_text(eng, SMTP_ENUM, "smtp.txt") == "smtp-user-enum:帳號 2(新 2) ｜ 略過 scope 外 1"


LOOKUPSID = (
    "Impacket v0.12.0 - Copyright Fortra, LLC and its affiliated companies\n"
    "[*] Brute forcing SIDs at 10.0.0.10\n"
    "[*] Domain SID is: S-1-5-21-1111111111-2222222222-3333333333\n"
    "498: LAB\\Enterprise Read-only Domain Controllers (SidTypeGroup)\n"
    "500: LAB\\Administrator (SidTypeUser)\n"
    "1000: LAB\\DC01$ (SidTypeUser)\n"
    "1103: LAB\\jdoe (SidTypeUser)\n"
    "1104: LAB\\svc_backup (SidTypeUser)\n"
    "1105: LAB\\IT Admins (SidTypeAlias)\n"
)

NXC_RID = (
    "SMB         10.0.0.10       445    DC01             [*] Windows 10 / Server 2019 Build 17763 x64 (name:DC01) (domain:lab.htb) (signing:True) (SMBv1:False)\n"
    "SMB         10.0.0.10       445    DC01             [+] lab.htb\\guest: \n"
    "SMB         10.0.0.10       445    DC01             1103: LAB\\jdoe (SidTypeUser)\n"
    "SMB         10.0.0.10       445    DC01             1106: LAB\\mwilson (SidTypeUser)\n"
)


def test_lookupsid():
    eng = store.Engagement(name="r", scope=["10.0.0.0/24"])
    assert ingest.detect(LOOKUPSID) == "lookupsid"
    assert ingest.ingest_text(eng, LOOKUPSID, "sid.txt") == "RID 列舉:3 個使用者帳號 ｜ 新帳號 3(foothold users)"
    assert [u["user"] for u in eng.users] == ["Administrator", "jdoe", "svc_backup"]


def test_nxc_rid_brute():
    eng = store.Engagement(name="r", scope=["10.0.0.0/24"])
    assert ingest.detect(NXC_RID) == "nxc"
    assert "新帳號 2" in ingest.ingest_text(eng, NXC_RID, "rid.txt")


GETADUSERS = (
    "Impacket v0.12.0 - Copyright Fortra, LLC and its affiliated companies\n\n"
    "[*] Querying 10.0.0.10 for information about domain.\n"
    "Name                  Email                           PasswordLastSet      LastLogon           \n"
    "--------------------  ------------------------------  -------------------  -------------------\n"
    "Administrator                                         2026-10-01 10:00:00.000000  2026-11-27 09:00:00.000000\n"
    "krbtgt                                                2026-10-01 10:05:00.000000  <never>\n"
    "jdoe                  jdoe@lab.htb                    2026-10-02 08:00:00.000000  <never>\n"
    "\n"
    "[*] done\n"
)


def test_getadusers():
    eng = store.Engagement(name="g", scope=["10.0.0.0/24"])
    assert ingest.detect(GETADUSERS) == "getadusers"
    assert ingest.ingest_text(eng, GETADUSERS, "u.txt") == "GetADUsers:3 個帳號 ｜ 新帳號 3(foothold users)"
    assert [u["user"] for u in eng.users] == ["Administrator", "krbtgt", "jdoe"]


LDD = json.dumps([
    {"attributes": {"objectClass": ["top", "person", "organizationalPerson", "user"], "sAMAccountName": ["svc_sql"],
                    "userAccountControl": [66048], "servicePrincipalName": ["MSSQLSvc/db01.lab.htb:1433"]}, "dn": "CN=svc_sql,CN=Users,DC=lab,DC=htb"},
    {"attributes": {"objectClass": ["top", "person", "organizationalPerson", "user"], "sAMAccountName": ["amy"],
                    "userAccountControl": [4260352], "description": ["Temp password: Fict9!"]}, "dn": "CN=amy,CN=Users,DC=lab,DC=htb"},
    {"attributes": {"objectClass": ["top", "person", "organizationalPerson", "user"], "sAMAccountName": ["old"],
                    "userAccountControl": [514], "adminCount": [1]}, "dn": "CN=old,CN=Users,DC=lab,DC=htb"},
    {"attributes": {"objectClass": ["top", "person", "organizationalPerson", "user", "computer"], "sAMAccountName": ["WS01$"]}, "dn": "x"},
    {"attributes": {"objectClass": ["top", "group"], "sAMAccountName": ["Domain Admins"]}, "dn": "y"},
])


def test_ldapdomaindump():
    eng = store.Engagement(name="l", scope=["10.0.0.0/24"])
    assert ingest.detect(LDD) == "ldapdomaindump"
    line = ingest.ingest_text(eng, LDD, "domain_users.json")
    assert line.startswith("ldapdomaindump:3 個帳號 ｜ 新帳號 3 ｜ 標記:asrep 1、spn 1、disabled 1、admincount 1、desc-pw 1")
    tags = {u["user"]: u.get("tags", []) for u in eng.users}
    assert tags == {"svc_sql": ["spn"], "amy": ["asrep", "desc-pw"], "old": ["disabled", "admincount"]}
    assert "Fict9" not in json.dumps(eng.users)


E4L_CLASSIC = (
    "Starting enum4linux v0.9.1 ( http://labs.portcullis.co.uk/application/enum4linux/ ) on Sat Nov 28 07:00:00 2026\n\n"
    " =================( Users on 10.0.0.10 )=================\n\n"
    "user:[Administrator] rid:[0x1f4]\n"
    "user:[jdoe] rid:[0x457]\n\n"
    "[+] Password Info for Domain: LAB\n\n"
    "\t[+] Minimum password length: 7\n"
    "\t[+] Password Complexity Flags: 000001\n"
    "\t[+] Reset Account Lockout Counter: 30 minutes\n"
    "\t[+] Locked Account Duration: 30 minutes\n"
    "\t[+] Account Lockout Threshold: None\n"
)

NET_ACCOUNTS = (
    "Force user logoff how long after time expires?:       Never\n"
    "Minimum password age (days):                          1\n"
    "Maximum password age (days):                          Unlimited\n"
    "Minimum password length:                              8\n"
    "Length of password history maintained:                24\n"
    "Lockout threshold:                                    5\n"
    "Lockout duration (minutes):                           30\n"
    "Lockout observation window (minutes):                 30\n"
    "Computer role:                                        PRIMARY\n"
    "The command completed successfully.\n"
)


def test_enum4linux_classic_policy():
    eng = store.Engagement(name="e", scope=["10.0.0.0/24"])
    line = ingest.ingest_text(eng, E4L_CLASSIC, "e4l.txt")
    assert "帳號 2" in line and "密碼政策:" in line
    assert eng.policy["lockout_threshold"] == 0 and eng.policy["min_length"] == 7


def test_net_accounts():
    eng = store.Engagement(name="n", scope=["10.0.0.0/24"])
    assert ingest.detect(NET_ACCOUNTS) == "net-accounts"
    line = ingest.ingest_text(eng, NET_ACCOUNTS, "acc.txt")
    assert line.count("密碼政策") == 1 and "鎖定門檻 5 次" in line
    assert eng.policy == {"min_length": 8, "lockout_threshold": 5, "lockout_duration": "30 minutes", "lockout_reset": "30 minutes"}


def test_domain_hints_from_ldapdomaindump_and_dnsenum():
    from tests.test_dns import DNSENUM
    assert ingest.domain_hint("ldapdomaindump", LDD) == "lab.htb"
    assert ingest.domain_hint("dnsenum", DNSENUM) == "lab.htb"
    eng = store.Engagement(name="h", scope=["10.0.0.0/24"])
    assert "foothold set domain lab.htb" in ingest.ingest_text(eng, LDD, "domain_users.json")


KERBRUTE_SPRAY = (
    "    __             __               __\n"
    "Version: v1.0.3 (9dad6e1) - 11/28/26 - Ronnie Flathers @ropnop\n\n"
    "2026/11/28 07:30:00 >  Using KDC(s):\n"
    "2026/11/28 07:30:00 >  \t10.0.0.10:88\n\n"
    "2026/11/28 07:30:01 >  [+] VALID LOGIN:\t sbrown@LAB.HTB:Fict-Spring1\n"
    "2026/11/28 07:30:02 >  Done! Tested 40 logins (1 successes) in 1.2 seconds\n"
)


def test_kerbrute_spray_logins():
    eng = store.Engagement(name="k", scope=["10.0.0.0/24"])
    eng.hosts.append(store.Host(ip="10.0.0.10"))
    assert ingest.detect(KERBRUTE_SPRAY) == "kerbrute"
    line = ingest.ingest_text(eng, KERBRUTE_SPRAY, "spray.txt")
    assert "有效登入 1(新憑證 1,標記 10.0.0.10:kerberos)" in line and "Fict" not in line
    c = eng.creds[0]
    assert (c.user, c.domain, c.valid_on) == ("sbrown", "lab.htb", ["10.0.0.10:kerberos"])
    assert [u["user"] for u in eng.users] == ["sbrown"]
    assert "foothold set domain lab.htb" in line


LOGGEDON = """
SMB  10.0.0.5  445  DC01  [*] Windows Server 2019 (name:DC01) (domain:lab.htb)
SMB  10.0.0.5  445  DC01  [+] lab.htb\\admin (Pwn3d!)
SMB  10.0.0.5  445  DC01  [+] Enumerated loggedon users
SMB  10.0.0.5  445  DC01  LAB\\alice           logon_server: DC01
SMB  10.0.0.5  445  DC01  LAB\\bob
SMB  10.0.0.5  445  DC01  LAB\\DC01$           logon_server: DC01
SMB  10.0.0.5  445  DC01  [*] Enumerated sessions
SMB  10.0.0.5  445  DC01  carol
SMB  10.0.0.5  445  DC01  [-] Something else
SMB  10.0.0.5  445  DC01  noise should be ignored here
"""


def test_parse_nxc_loggedon():
    from foothold import users
    rows = users.parse_nxc_loggedon(LOGGEDON)
    assert ("10.0.0.5", "alice") in rows
    assert ("10.0.0.5", "bob") in rows
    assert ("10.0.0.5", "carol") in rows
    assert all(not u.endswith("$") for _, u in rows)
    assert all(u != "noise" for _, u in rows)


def test_ingest_loggedon_adds_users():
    from foothold import ingest, store
    eng = store.Engagement(name="l", scope=["10.0.0.0/24"])
    ingest.ingest_text(eng, LOGGEDON, "nxc.log")
    names = {u["user"].lower() for u in eng.users}
    assert {"alice", "bob", "carol"} <= names
    assert "dc01" not in names
