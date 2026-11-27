from foothold import hashdump, ingest, potfile, store
from foothold.cli import main

DUMP = """\
Impacket v0.12.0 - Copyright Fortra, LLC and its affiliated companies

[*] Dumping Domain Credentials (domain\\uid:rid:lmhash:nthash)
[*] Using the DRSUAPI method to get NTDS.DIT secrets
Administrator:500:aad3b435b51404eeaad3b435b51404ee:88ad09182de639ccc6579eb0849751cf:::
Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
LAB.LOCAL\\jjones:1103:aad3b435b51404eeaad3b435b51404ee:2b576acbe6bcfda7294d6bd18041b8fe:::
DC01$:1000:aad3b435b51404eeaad3b435b51404ee:0123456789abcdef0123456789abcdef:::
[*] Kerberos keys grabbed
"""


def test_secretsdump_then_potfile(home):
    main(["new", "Dump", "--scope", "10.0.0.0/24"])
    eng = store.load("Dump")
    assert ingest.detect(DUMP) == "hashdump"
    line = ingest.ingest_text(eng, DUMP, "secretsdump.txt")
    assert "新雜湊 2" in line and "機器帳號 1" in line and "空密碼/停用 1" in line
    assert {c.user for c in eng.creds} == {"Administrator", "jjones"}
    ingest.ingest_text(eng, DUMP, "again")
    assert len(eng.creds) == 2
    ingest.ingest_text(eng, "2b576acbe6bcfda7294d6bd18041b8fe:Welcome1\n", "hashcat.potfile")
    assert any(c.user == "jjones" and c.kind == "password" for c in eng.creds)


def test_lm_nt_pair_is_not_a_cracked_result():
    assert potfile.parse("aad3b435b51404eeaad3b435b51404ee:2b576acbe6bcfda7294d6bd18041b8fe\n") == []
    assert len(hashdump.parse(DUMP)) == 4


NXC_SAM = """\
SMB         10.0.0.5        445    WS01             [*] Windows 10 x64 (name:WS01) (domain:lab.local) (signing:False) (SMBv1:False)
SMB         10.0.0.5        445    WS01             [+] lab.local\\jjones:Welcome1 (Pwn3d!)
SMB         10.0.0.5        445    WS01             [+] Dumping SAM hashes
SMB         10.0.0.5        445    WS01             Administrator:500:aad3b435b51404eeaad3b435b51404ee:bdaffbfe64f1fc646a3353be1c2c3c99:::
SMB         10.0.0.5        445    WS01             [+] Added 1 SAM hashes to the database
"""


def test_nxc_sam_keeps_login_and_hashes(home):
    main(["new", "Sam", "--scope", "10.0.0.0/24"])
    eng = store.load("Sam")
    assert ingest.detect(NXC_SAM) == "nxc"
    line = ingest.ingest_text(eng, NXC_SAM, "sam.txt")
    assert "新雜湊 1" in line and "管理員" in line
    assert {(c.user, c.kind) for c in eng.creds} == {("jjones", "password"), ("Administrator", "hash")}
