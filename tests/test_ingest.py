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
    # second pass: scan.xml unchanged -> silent; partial still retried
    main(["watch", str(d), "--once"])
    out = capsys.readouterr().out
    assert "scan.xml" not in out and "partial.xml" in out
    # finishing the partial file gets it imported
    (d / "partial.xml").write_text(NMAP_XML.replace("10.10.10.5", "10.10.10.7"), encoding="utf-8")
    main(["watch", str(d), "--once"])
    assert "✓ partial.xml" in capsys.readouterr().out
    assert len(load("W").hosts) == 2
