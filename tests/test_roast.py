"""Kerberos roast hash import (fictional hashes, no real tickets)."""

from foothold import advisor, ingest, roast, store
from foothold.responder import uncracked

H1 = "a1" * 8
H2 = "b2" * 40
TGS = f"$krb5tgs$23$*sqlsvc$INLANEFREIGHT.LOCAL$INLANEFREIGHT.LOCAL/sqlsvc*${H1}${H2}"
TGS_AES = f"$krb5tgs$18$websvc$INLANEFREIGHT.LOCAL$*INLANEFREIGHT.LOCAL/websvc*${H1}${H2}"
ASREP = f"$krb5asrep$23$jjones@INLANEFREIGHT.LOCAL:{H1}${H2}"

GETUSERSPNS = (
    "ServicePrincipalName                    Name    MemberOf  PasswordLastSet\n"
    "--------------------------------------  ------  --------  ---------------\n"
    "INLANEFREIGHT.LOCAL/sqlsvc              sqlsvc            2026-01-01\n\n"
    f"{TGS}\n{TGS_AES}\n"
)
NXC = (
    "LDAP        10.0.0.5        389    DC01             [*] Windows Server 2019 Build 17763 (name:DC01) (domain:inlanefreight.local)\n"
    "LDAP        10.0.0.5        389    DC01             [+] inlanefreight.local\\bob:Fict1onal!\n"
    f"LDAP        10.0.0.5        389    DC01             {ASREP}\n"
    f"LDAP        10.9.9.9        389    DC09             $krb5asrep$23$other@X.LOCAL:{H1}${H2}\n"
)


def _eng():
    return store.Engagement(name="r", scope=["10.0.0.0/24"], domain="inlanefreight.local")


def test_parse_formats():
    rows = roast.parse(GETUSERSPNS + ASREP + "\n")
    assert [(r["user"], r["kind"]) for r in rows] == [("sqlsvc", "krb5tgs"), ("websvc", "krb5tgs"), ("jjones", "krb5asrep")]
    assert roast.parse(TGS + ":Cracked1") == []  # cracked line belongs to potfile


def test_import_file_and_dedup():
    eng = _eng()
    line = ingest.ingest_text(eng, GETUSERSPNS, "spns.txt")
    assert line.startswith("kerberos roast:新雜湊 2")
    assert "dup" not in line and "重複" not in ingest.ingest_text(eng, ASREP, "asrep.txt")
    assert "重複 2" in ingest.ingest_text(eng, GETUSERSPNS, "spns.txt")
    assert sorted(uncracked(eng)) == ["jjones", "sqlsvc", "websvc"]
    assert any("Kerberos 雜湊還沒破解" in g for g in advisor.gaps(eng))


def test_nxc_roast_rows_scope():
    eng = _eng()
    ingest.ingest_text(eng, NXC, "nxc.log")
    kinds = {(c.user, c.kind) for c in eng.creds}
    assert ("jjones", "krb5asrep") in kinds and ("bob", "password") in kinds
    assert not any(c.user == "other" for c in eng.creds)


def test_cracked_result_clears_pending():
    eng = _eng()
    ingest.ingest_text(eng, GETUSERSPNS, "spns.txt")
    ingest.ingest_text(eng, TGS + ":Summer2026!\n", "pot")
    assert "sqlsvc" not in uncracked(eng) and "websvc" in uncracked(eng)


def test_hashes_tag_users_and_observe():
    from foothold import observe
    eng = _eng()
    ingest.ingest_text(eng, GETUSERSPNS + ASREP + "\n", "mixed.txt")
    tags = {u["user"]: u.get("tags", []) for u in eng.users}
    assert tags["sqlsvc"] == ["spn"] and tags["jjones"] == ["asrep"]
    assert any(o.key == "domain|asrep" for o in observe.observe(eng))


SPN_TABLE = """Impacket v0.12.0 - Copyright Fortra, LLC and its affiliated companies

ServicePrincipalName                         Name         MemberOf                                      PasswordLastSet             LastLogon  Delegation
-------------------------------------------  -----------  --------------------------------------------  --------------------------  ---------  ----------
MSSQLSvc/DB01.lab.local:1433                 sqldev       CN=Dev,CN=Users,DC=lab,DC=local               2026-02-15 17:15:51.000000  <never>
backupjob/veam001.lab.local                  BACKUPAGENT  CN=Domain Admins,CN=Users,DC=lab,DC=local     2026-02-15 17:15:51.000000  <never>

"""
NP_TABLE = """Name     MemberOf  PasswordLastSet             LastLogon                   UAC
-------  --------  --------------------------  --------------------------  --------
mmorgan            2026-01-01 10:00:00.000000  2026-03-01 10:00:00.000000  0x410200
"""


def test_impacket_tables():
    assert roast.parse_tables(SPN_TABLE) == [("sqldev", "spn"), ("BACKUPAGENT", "spn")]
    assert roast.parse_tables(NP_TABLE) == [("mmorgan", "asrep")]
    eng = _eng()
    line = ingest.ingest_text(eng, SPN_TABLE + NP_TABLE, "tables.txt")
    assert line.startswith("impacket 帳號表:帳號 3(新 3)")
    tags = {u["user"]: u["tags"] for u in eng.users}
    assert tags == {"sqldev": ["spn"], "BACKUPAGENT": ["spn"], "mmorgan": ["asrep"]}
    # with hashes the table tags users too and the hash line wins the summary
    line = ingest.ingest_text(eng, GETUSERSPNS, "spns.txt")
    assert line.startswith("kerberos roast")


def test_next_mentions_collected_hashes():
    eng = _eng()
    h = store.Host(ip="10.0.0.5")
    h.services.append(store.Service(port=88, name="kerberos-sec"))
    eng.hosts.append(h)
    eng.add_cred(store.Credential(user="bob", secret="Fict1onal!", domain="inlanefreight.local"))
    ingest.ingest_text(eng, GETUSERSPNS, "spns.txt")
    roast_tips = [s.text for s in advisor.suggest(eng, include_blocked=True) if "Kerberoasting" in s.text]
    assert roast_tips and "已取得 2 筆雜湊" in roast_tips[0] and "已標記" not in roast_tips[0]


def test_enc_label_and_crack_hint():
    from foothold import roast
    assert roast.enc_label("$krb5tgs$23$*svc$LAB$MSSQL*$aa$bb") == "RC4"
    assert roast.enc_label("$krb5tgs$18$svc$LAB$*MSSQL*$aa$bb") == "AES256"
    assert roast.enc_label("$krb5asrep$23$jdoe@LAB:aa$bb") == "RC4"
    assert roast.enc_label("") == ""
    assert "較快" in roast.crack_hint("$krb5tgs$23$x")
    assert "AES256" in roast.crack_hint("$krb5tgs$18$x")
    assert roast.crack_hint("nope") == ""
