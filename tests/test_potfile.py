from foothold import ingest, potfile, store
from foothold.cli import main
from foothold.store import Credential

POT = """\
31d6cfe0d16ae931b73c59d7e0c089c0:Spring2026!
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:nomatch
$krb5tgs$23$*svc_sql$LAB.LOCAL$lab.local/svc_sql*$0123abcd$deadbeefcafe:Welcome1:with:colons
$krb5asrep$23$jjones@LAB.LOCAL:00ff11$aabbcc:Autumn2026
MBROWN::LAB:1122334455667788:00112233445566778899aabbccddeeff:0101000000:Password123
"""


def test_parse_types():
    rows = potfile.parse(POT)
    kinds = [r[0] for r in rows]
    assert kinds == ["nt", "nt", "kerberoast", "asrep", "netntlmv2"]
    assert rows[2][1:] == ("svc_sql", "LAB.LOCAL", "Welcome1:with:colons")
    assert rows[4][1:3] == ("MBROWN", "LAB")


def test_import_links_cracked_passwords(home, capsys):
    main(["new", "Pot", "--scope", "10.0.0.0/24"])
    eng = store.load("Pot")
    eng.domain = "lab.local"
    eng.add_cred(Credential(user="admin", secret="aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0", kind="hash"))
    assert ingest.detect(POT) == "potfile"
    line = ingest.ingest_text(eng, POT, "hashcat.potfile")
    assert "新密碼 4" in line and "對不到已存雜湊 1" in line
    assert "Spring2026!" not in line
    by_user = {c.user: c for c in eng.creds if c.kind == "password"}
    assert by_user["admin"].secret == "Spring2026!" and by_user["admin"].source == "cracked (nt)"
    assert by_user["svc_sql"].domain == "lab.local"          # LAB.LOCAL folded into the engagement domain
    assert any(e.kind == "milestone" and "svc_sql" in e.text for e in eng.timeline)
    n = len(eng.creds)
    ingest.ingest_text(eng, POT, "again")                     # idempotent
    assert len(eng.creds) == n


def test_detect_does_not_steal_other_formats():
    assert ingest.detect("Nmap scan report for 10.0.0.1\n22/tcp open ssh\n") == "nmap"
    assert ingest.detect("just some notes\nabc:def\n") is None


def test_hex_plaintext_decoded():
    rows = potfile.parse("31d6cfe0d16ae931b73c59d7e0c089c0:$HEX[50407373e5af86e7a2bc]\n")
    assert rows[0][3] == "P@ss密碼"
