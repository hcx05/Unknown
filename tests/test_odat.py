"""ODAT import (fictional host and credentials)."""

from foothold import advisor, ingest, odat, store

OUT = (
    "[+] Checking if target 10.0.0.60:1521 is well configured for a connection...\n"
    "[+] According to a test, the TNS listener 10.0.0.60:1521 is well configured. Continue...\n\n"
    "[1] (10.0.0.60:1521): Is it vulnerable to TNS poisoning (CVE-2012-1675)?\n"
    "[2] (10.0.0.60:1521): Searching valid SIDs\n"
    "[+] 'XE' is a valid SID. Continue...\n"
    "100% |#####################| Time: 00:01:00\n"
    "[4] (10.0.0.60:1521): Searching valid accounts on the XE SID\n"
    "[!] Notice: 'mdsys' account is locked, so skipping this username for password\n"
    "[+] Valid credentials found: scott/Fict-ora-1. Continue...\n"
)


def test_odat():
    eng = store.Engagement(name="o", scope=["10.0.0.0/24"])
    h = store.Host(ip="10.0.0.60")
    h.services.append(store.Service(port=1521, name="oracle-tns"))
    eng.hosts.append(h)
    assert ingest.detect(OUT) == "odat"
    assert ingest.ingest_text(eng, OUT, "odat.txt") == "odat:SID XE ｜ 有效帳密 1(新憑證 1)"
    assert eng.creds[0].valid_on == ["10.0.0.60:oracle"] and eng.creds[0].user == "scott"
    s = [x for x in advisor.suggest(eng) if x.topic_id == "ora-sid"][0]
    assert "已知 SID:XE" in s.text
    assert odat.parse("[+] Valid credentials found: b|ad/x. Continue...")["creds"] == []
