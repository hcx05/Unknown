from foothold import nxc, store
from foothold.cli import main
from foothold.store import Credential, Engagement, Service

from .test_nxc import LOG


def test_netbios_and_dns_domain_are_one_account():
    eng = Engagement(name="d", scope=["10.10.10.0/24"], domain="inlanefreight.local")
    nxc.merge(eng, nxc.parse(LOG))
    svc = [c for c in eng.creds if c.user == "svc_sql"]
    assert len(svc) == 1
    assert sorted(svc[0].valid_on) == ["10.10.10.5:smb", "10.10.10.5:winrm"]
    admin = next(c for c in eng.creds if c.user == "admin")
    assert admin.domain == "inlanefreight.local"


def test_unrelated_domains_kept_apart():
    eng = Engagement(name="d", domain="corp.local")
    eng.add_cred(Credential(user="u", secret="p", domain="OTHER"))
    eng.add_cred(Credential(user="u", secret="p", domain="CORP"))
    assert [c.domain for c in eng.creds] == ["OTHER", "corp.local"]


def test_rm_and_undo(home, capsys):
    main(["new", "R", "--scope", "10.0.0.0/24"])
    eng = store.load("R")
    h = eng.host("10.0.0.5", create=True); h.services.append(Service(port=445, name="microsoft-ds"))
    c = eng.add_cred(Credential(user="u", secret="p")); c.valid_on.append("10.0.0.5:smb")
    eng.done["10.0.0.5|445/tcp|smb-shares"] = "t"
    store.save(eng)
    main(["finding", "typo", "--severity", "low"])
    main(["flag", "user", "x"])
    assert main(["rm", "finding", "1"]) == 0 and store.load("R").findings == []
    assert main(["rm", "flag", "user"]) == 0 and store.load("R").flags == {}
    assert main(["rm", "flag", "nope"]) == 1
    assert main(["rm", "host", "10.0.0.5"]) == 0
    e = store.load("R")
    assert e.hosts == [] and e.done == {} and e.creds[0].valid_on == []   # cascades
    assert main(["undo"]) == 0
    assert store.load("R").host("10.0.0.5") is not None


def test_edit_finding(home, capsys):
    main(["new", "E", "--scope", "10.0.0.0/24"])
    main(["finding", "SMB", "--evidence", "smbclient -L output"])
    assert store.load("E").findings[0].evidence == "smbclient -L output"
    assert main(["edit-finding", "1", "--severity", "high", "--detail", "可寫"]) == 0
    f = store.load("E").findings[0]
    assert (f.severity, f.detail) == ("high", "可寫")
    assert main(["edit-finding", "1"]) == 1
    assert main(["edit-finding", "9", "--title", "x"]) == 1


def test_order_independent_and_set_domain_folds(home, capsys):
    lines = LOG.splitlines()
    reordered = "\n".join(lines[2:] + lines[:2])  # credential lines before the [*] line
    eng = Engagement(name="o", scope=["10.10.10.0/24"])
    nxc.merge(eng, nxc.parse(reordered))
    assert len([c for c in eng.creds if c.user == "svc_sql"]) == 1
    main(["new", "F", "--scope", "10.0.0.0/24"])
    main(["cred", "bob", "pw", "--domain", "CORP"])
    main(["set", "domain", "corp.local"])
    assert store.load("F").creds[0].domain == "corp.local"


def test_creds_listing(home, capsys):
    from foothold import ingest, store
    from foothold.cli import main
    from tests.test_hashdump import DUMP
    main(["new", "CL", "--scope", "10.0.0.0/24"])
    eng = store.load("CL")
    ingest.ingest_text(eng, DUMP, "d.txt")
    ingest.ingest_text(eng, "2b576acbe6bcfda7294d6bd18041b8fe:Welcome1\n", "pot")
    store.save(eng)
    capsys.readouterr()
    main(["creds"])
    out = capsys.readouterr().out
    assert "Welcome1" not in out and "Administrator" in out and "LAB.LOCAL\\jjones" in out
    main(["creds", "--uncracked"])
    out = capsys.readouterr().out
    assert "Administrator" in out and "jjones" not in out
    main(["creds", "--kind", "password", "--reveal"])
    assert "Welcome1" in capsys.readouterr().out
