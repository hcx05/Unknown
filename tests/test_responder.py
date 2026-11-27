from foothold import advisor, ingest, responder, store
from foothold.cli import main

H1 = "jjones::LAB:1122334455667788:00112233445566778899AABBCCDDEEFF:0101000000000000ABCDEF0123456789ABCDEF"
H2 = "jjones::LAB:8877665544332211:FFEEDDCCBBAA99887766554433221100:0101000000000000FEDCBA9876543210FEDC"
H3 = "sbrown::LAB:1122334455667788:00112233445566778899AABBCCDDEEFF:0101000000000000ABCDEF0123456789ABCDEF"

CONSOLE = f"""\
[+] Listening for events...
[*] [LLMNR]  Poisoned answer sent to 10.0.0.7 for name fileshare
[SMB] NTLMv2-SSP Client   : 10.0.0.7
[SMB] NTLMv2-SSP Username : LAB\\jjones
[SMB] NTLMv2-SSP Hash     : {H1}
[SMB] NTLMv2-SSP Client   : 10.0.0.7
[SMB] NTLMv2-SSP Hash     : {H2}
[SMB] NTLMv2-SSP Client   : 192.168.99.9
[SMB] NTLMv2-SSP Hash     : {H3}
"""


def test_console_and_logfile(home):
    main(["new", "Resp", "--scope", "10.0.0.0/24"])
    eng = store.load("Resp")
    assert ingest.detect(CONSOLE) == "responder"
    line = ingest.ingest_text(eng, CONSOLE, "responder.log")
    assert "新雜湊 1" in line and "同帳號重複 1" in line and "scope 外用戶端 1" in line
    c = eng.creds[0]
    assert (c.user, c.kind, c.source) == ("jjones", "netntlmv2", "responder (10.0.0.7)")
    logfile = H3 + "\n" + H3.replace("1122334455667788", "1122334455667799") + "\n"
    assert ingest.detect(logfile) == "responder"
    assert "新雜湊 1" in ingest.ingest_text(eng, logfile, "SMB-NTLMv2-SSP-10.0.0.8.txt")
    assert responder.uncracked(eng) == ["jjones", "sbrown"]
    assert any("NetNTLM / Kerberos 雜湊還沒破解" in g for g in advisor.gaps(eng))
    assert "AABBCC" not in line


def test_cracked_result_closes_gap(home):
    main(["new", "Resp2", "--scope", "10.0.0.0/24"])
    eng = store.load("Resp2")
    ingest.ingest_text(eng, H1 + "\n", "log.txt")
    ingest.ingest_text(eng, H1 + ":Summer2026\n", "hashcat.potfile")
    assert responder.uncracked(eng) == []
    assert any(c.kind == "password" and c.secret == "Summer2026" for c in eng.creds)
