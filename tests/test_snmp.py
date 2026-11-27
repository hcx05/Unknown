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
