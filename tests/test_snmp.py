"""onesixtyone import (fictional host)."""

from foothold import ingest, nmap, observe, snmp, store

OUT = ("Scanning 1 hosts, 3 communities\n"
       "10.0.0.4 [public] Linux snmp01 5.11.0-34-generic #36~20.04.1-Ubuntu SMP x86_64\n"
       "10.0.0.4 [backup] Linux snmp01 5.11.0-34-generic #36~20.04.1-Ubuntu SMP x86_64\n"
       "10.9.9.9 [public] Cisco IOS\n")


def test_onesixtyone():
    assert snmp.parse(OUT)[:2] == [("10.0.0.4", "public"), ("10.0.0.4", "backup")]
    eng = store.Engagement(name="s", scope=["10.0.0.0/24"])
    nmap.merge(eng, nmap.parse_normal("Nmap scan report for 10.0.0.4\nPORT STATE SERVICE\n22/tcp open ssh\n"))
    assert ingest.detect(OUT) == "onesixtyone"
    line = ingest.ingest_text(eng, OUT, "161.txt")
    assert line.startswith("onesixtyone:新 community 2") and "略過 scope 外 1" in line
    svc = eng.host("10.0.0.4").service(161, "udp")
    assert snmp.communities(svc) == ["public", "backup"]
    obs = [o for o in observe.observe(eng) if o.title == "SNMP community 字串可被猜中"]
    assert obs and "public" in obs[0].detail and "backup" not in obs[0].detail


WALK = (
    'iso.3.6.1.2.1.1.1.0 = STRING: "Linux lab-snmp 5.4.0-90-generic #101-Ubuntu SMP x86_64"\n'
    'iso.3.6.1.2.1.1.4.0 = STRING: "admin <admin@lab.htb>"\n'
    'iso.3.6.1.2.1.1.5.0 = STRING: "lab-snmp"\n'
    'iso.3.6.1.2.1.25.4.2.1.5.1100 = STRING: "-u backupuser -p Fict-snmp-1 --host db"\n'
    'iso.3.6.1.2.1.25.4.2.1.5.1101 = STRING: "--config /etc/app.conf"\n'
    'iso.3.6.1.2.1.25.1.1.0 = Timeticks: (123456) 0:20:34.56\n'
)


def test_snmpwalk():
    import pytest
    from foothold import ingest, observe, writeup
    eng = store.Engagement(name="w", scope=["10.0.0.0/24"])
    eng.hosts.append(store.Host(ip="10.0.0.50"))
    assert ingest.detect(WALK) == "snmpwalk"
    with pytest.raises(ValueError, match="snmp://"):
        ingest.ingest_text(eng, WALK, "walk.txt")
    line = ingest.ingest_text(eng, WALK, "walk.txt", base_url="snmp://10.0.0.50")
    assert "6 筆" in line and "sysName lab-snmp" in line and "1 筆值看起來含帳密" in line
    h = eng.host("10.0.0.50")
    stored = h.service(161, "udp").scripts["snmpwalk"]
    assert "Fict-snmp-1" not in stored and "sysdescr Linux lab-snmp" in stored
    assert h.hostnames == ["lab-snmp"]
    obs = {o.title: o for o in observe.observe(eng)}
    assert "SNMP 輸出洩漏疑似帳密" in obs and "Fict" not in obs["SNMP 輸出洩漏疑似帳密"].detail
    assert "SNMP 輸出洩漏疑似帳密" in writeup.REMEDIATION


def test_flag_like_strings_are_counted_not_shown():
    from foothold import ingest
    eng = store.Engagement(name="f", scope=["10.0.0.0/24"])
    eng.hosts.append(store.Host(ip="10.0.0.50"))
    text = WALK + 'iso.3.6.1.2.1.1.6.0 = STRING: "HTB{fict_snmp_flag}"\n'
    line = ingest.ingest_text(eng, text, "snmpwalk_10.0.0.50.txt")
    assert "1 個像 flag 的字串" in line and "fict_snmp_flag" not in line
    eng.flags["Q1"] = "HTB{fict_snmp_flag}"
    assert "像 flag" not in ingest.ingest_text(eng, text, "snmpwalk_10.0.0.50.txt")
