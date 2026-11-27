from foothold import bloodhound, ingest, store
from foothold.cli import main

COMPUTERS = """{"data": [
 {"Properties": {"name": "DC01.LAB.LOCAL", "operatingsystem": "Windows Server 2019 Standard", "unconstraineddelegation": true, "enabled": true}},
 {"Properties": {"name": "WS01.LAB.LOCAL", "operatingsystem": "Windows 10 Pro", "haslaps": true}},
 {"Properties": {"name": "GHOST.LAB.LOCAL"}},
 {"Properties": {"name": "bad name!"}}
], "meta": {"type": "computers", "count": 4, "version": 5}}"""


def test_computers_enrich_known_hosts(home, capsys):
    main(["new", "BHC", "--scope", "10.0.0.0/24"])
    eng = store.load("BHC")
    dc = eng.host("10.0.0.5", create=True); dc.hostnames.append("dc01")
    ws = eng.host("10.0.0.6", create=True); ws.hostnames.append("ws01.lab.local"); ws.os = "Windows"
    assert ingest.detect(COMPUTERS) == "bloodhound"
    line = ingest.ingest_text(eng, COMPUTERS, "computers.json")
    assert "對到已知主機 2" in line and "對不到 1" in line
    assert dc.os == "Windows Server 2019 Standard" and "dc01.lab.local" in dc.hostnames
    assert dc.tags == ["unconstrained-delegation"] and ws.tags == ["laps"] and ws.os == "Windows"
    assert len(bloodhound.parse_computers(COMPUTERS)) == 3
    store.save(eng)
    capsys.readouterr()
    main(["board"])
    assert "[unconstrained-delegation]" in capsys.readouterr().out
    main(["show", "10.0.0.5"])
    assert "標記:unconstrained-delegation" in capsys.readouterr().out


def test_bloodhound_description_password():
    import json

    from foothold import users
    doc = {"meta": {"type": "users"}, "data": [
        {"Properties": {"samaccountname": "svc_web", "description": "pw: Fict1onal", "enabled": True}},
        {"Properties": {"samaccountname": "jjones", "description": "Sales", "enabled": True}}]}
    assert dict(users.parse_bloodhound(json.dumps(doc))) == {"svc_web": ["desc-pw"], "jjones": []}
