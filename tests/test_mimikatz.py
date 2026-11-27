"""mimikatz import (fictional accounts and secrets)."""

from foothold import ingest, mimikatz, store

LOGON = """
  .#####.   mimikatz 2.2.0 (x64) #19041 Sep 19 2022 17:44:08
mimikatz # sekurlsa::logonpasswords

Authentication Id : 0 ; 1234567 (00000000:0012d687)
Session           : Interactive from 1
User Name         : bob
Domain            : LAB
\tmsv :
\t [00000003] Primary
\t * Username : bob
\t * Domain   : LAB
\t * NTLM     : 0123456789abcdef0123456789abcdef
\t * SHA1     : 0123456789abcdef0123456789abcdef01234567
\twdigest :
\t * Username : bob
\t * Domain   : LAB
\t * Password : (null)
\tkerberos :
\t * Username : bob
\t * Domain   : LAB.HTB
\t * Password : Fict-bob-1
\tmsv :
\t * Username : WS01$
\t * Domain   : LAB
\t * NTLM     : fedcba9876543210fedcba9876543210

mimikatz # lsadump::sam
RID  : 000001f4 (500)
User : Administrator
  Hash NTLM: aabbccddeeff00112233445566778899
RID  : 000001f5 (501)
User : Guest
"""


def test_parse():
    rows = mimikatz.parse(LOGON)
    assert [(r["user"], r["kind"]) for r in rows] == [("bob", "hash"), ("bob", "password"), ("Administrator", "hash")]


def test_ingest():
    eng = store.Engagement(name="m", scope=["10.0.0.0/24"], domain="lab.htb")
    assert ingest.detect(LOGON) == "mimikatz"
    line = ingest.ingest_text(eng, LOGON, "mimi.txt")
    assert line.startswith("mimikatz:新憑證 3(密碼 1、NT 雜湊 2)") and "Fict" not in line
    assert not any(c.valid_on for c in eng.creds)
    assert ingest.ingest_text(eng, LOGON, "mimi.txt").startswith("mimikatz:新憑證 0")
