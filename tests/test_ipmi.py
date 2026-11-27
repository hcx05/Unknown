"""IPMI RAKP hashes from Metasploit output (fictional values)."""

from foothold import ingest, ipmi, nmap, observe, store
from foothold.responder import uncracked

SALT = "a4a3a2a0" + "82" * 52
HSH = "c" * 40
MSF = (
    "[*] Sending IPMI requests to 10.0.0.9->10.0.0.9 (1 hosts)\n"
    "[+] 10.0.0.9:623 - IPMI - IPMI-2 RAKP Hash found but cracking is disabled\n"
    f"[+] 10.0.0.9:623 - IPMI - Hash found: ADMIN:{SALT}:{HSH}\n"
    "[+] 10.0.0.9:623 - IPMI - Hash for user 'root' matches password 'calvin'\n"
    f"[+] 10.9.9.9:623 - IPMI - Hash found: other:{SALT}:{HSH}\n"
)


def test_ipmi_import_and_crack():
    eng = store.Engagement(name="i", scope=["10.0.0.0/24"])
    nmap.merge(eng, nmap.parse_normal("Nmap scan report for 10.0.0.9\nPORT    STATE SERVICE\n623/udp open  asf-rmcp\n"))
    assert ingest.detect(MSF) == "ipmi"
    line = ingest.ingest_text(eng, MSF, "ipmi.txt")
    assert line.startswith("ipmi:新雜湊 1 ｜ 新密碼 1") and "略過 scope 外 1" in line
    assert uncracked(eng) == ["ADMIN"]
    assert any(o.title == "IPMI 2.0 RAKP 雜湊可被取得" for o in observe.observe(eng))
    line = ingest.ingest_text(eng, f"{SALT}:{HSH}:Fict1onal\n", "ipmi.pot")
    assert "ADMIN" in line and uncracked(eng) == []
    assert ipmi.parse("[+] 10.0.0.9:623 - IPMI - Hash found: bad user:00:11\n") == []
