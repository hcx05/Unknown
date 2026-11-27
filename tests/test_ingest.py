from foothold import ingest
from foothold.cli import main
from foothold.store import load

from .conftest import NMAP_GREP, NMAP_XML
from .test_nxc import LOG as NXC_LOG
from .test_web import FEROX


def test_detect():
    assert ingest.detect(NMAP_XML) == "nmap"
    assert ingest.detect(NMAP_GREP) == "nmap"
    assert ingest.detect(FEROX) == "web"
    assert ingest.detect(NXC_LOG) == "nxc"
    assert ingest.detect('{"results": []}') == "web"
    assert ingest.detect("hello world") is None
    assert ingest.detect("{not json") is None


def test_import_autodetects_all(home, tmp_path, capsys):
    main(["new", "I", "--scope", "10.10.10.0/24"])
    for name, text in (("a.xml", NMAP_XML), ("b.txt", FEROX), ("c.log", NXC_LOG)):
        f = tmp_path / name
        f.write_text(text, encoding="utf-8")
        assert main(["import", str(f)]) == 0
    e = load("I")
    assert e.host("10.10.10.5").service(80).paths
    assert any(c.source == "netexec" for c in e.creds)
    bad = tmp_path / "x.txt"; bad.write_text("nothing", encoding="utf-8")
    assert main(["import", str(bad)]) == 1


def test_watch_once_is_idempotent(home, tmp_path, capsys):
    main(["new", "W", "--scope", "10.10.10.0/24"])
    d = tmp_path / "scans"; d.mkdir()
    (d / "scan.xml").write_text(NMAP_XML, encoding="utf-8")
    (d / "notes.txt").write_text("my own notes", encoding="utf-8")
    (d / "partial.xml").write_text("<?xml version='1.0'?><nmaprun><host>", encoding="utf-8")
    capsys.readouterr()
    assert main(["watch", str(d), "--once"]) == 0
    out = capsys.readouterr().out
    assert "✓ scan.xml" in out and "notes.txt" not in out and "· partial.xml" in out
    assert len(load("W").hosts) == 1
    # second pass: nothing changed -> silent (the failed partial is not re-reported until it changes)
    main(["watch", str(d), "--once"])
    out = capsys.readouterr().out
    assert "scan.xml" not in out and "partial.xml" not in out
    # finishing the partial file gets it imported
    (d / "partial.xml").write_text(NMAP_XML.replace("10.10.10.5", "10.10.10.7"), encoding="utf-8")
    main(["watch", str(d), "--once"])
    assert "✓ partial.xml" in capsys.readouterr().out
    assert len(load("W").hosts) == 2


def test_import_many_and_dry_run(home, tmp_path, capsys):
    from foothold import store
    from foothold.cli import main
    from tests.conftest import NMAP_XML
    main(["new", "Multi", "--scope", "10.10.10.0/24"])
    a = tmp_path / "a.xml"; a.write_text(NMAP_XML)
    b = tmp_path / "kb.txt"; b.write_text("2026/11/28 >  [+] VALID USERNAME:\t jjones@LAB.LOCAL\n")
    assert main(["import", "--dry-run", str(a), str(b)]) == 0
    assert "沒有存檔" in capsys.readouterr().out
    eng = store.load("Multi")
    assert not eng.hosts and not eng.users
    assert main(["import", str(a), str(b), str(tmp_path / "missing.txt")]) == 1   # partial failure reported
    eng = store.load("Multi")
    assert eng.hosts and eng.users                                              # good files still saved


def test_watch_reads_bloodhound_zip(home, tmp_path):
    import zipfile
    from foothold import ingest
    from foothold.store import Engagement
    from tests.test_users import BH
    with zipfile.ZipFile(tmp_path / "bh.zip", "w") as z:
        z.writestr("x_users.json", BH)
    eng = Engagement(name="w", scope=["10.0.0.0/24"])
    res = ingest.scan_dir(eng, tmp_path)
    assert res and "bloodhound" in res[0][1] and eng.users
    assert ingest.scan_dir(eng, tmp_path) == []          # fingerprint remembered


def test_hashdump_source_labels():
    from foothold import hashdump, ingest, store
    ntds = ("[*] Using the DRSUAPI method to get NTDS.DIT secrets\n"
            "Administrator:500:aad3b435b51404eeaad3b435b51404ee:1a1b2c3d4e5f60718293a4b5c6d7e8f9:::\n"
            "lab.htb\\jdoe:1103:aad3b435b51404eeaad3b435b51404ee:0011223344556677889900aabbccddee:::\n")
    assert hashdump.source_of(ntds) == "secretsdump-ntds"
    sam = ("[*] Dumping local SAM hashes (uid:rid:lmhash:nthash)\n"
           "Administrator:500:aad3b435b51404eeaad3b435b51404ee:1a1b2c3d4e5f60718293a4b5c6d7e8f9:::\n")
    assert hashdump.source_of(sam) == "secretsdump-sam"
    eng = store.Engagement(name="h", scope=["10.0.0.0/24"])
    line = ingest.ingest_text(eng, ntds, "ntds.txt")
    assert any("NTDS/DCSync" in e.text and e.kind=="milestone" for e in eng.timeline)
    assert "NTDS/DCSync" in line
    assert all(c.source == "secretsdump-ntds" for c in eng.creds)
