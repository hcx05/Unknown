import json

import pytest

from foothold import nmap, web
from foothold.cli import main
from foothold.store import Engagement

from .conftest import NMAP_XML

FEROX = """\
200      GET       40l      120w     1500c http://10.10.10.5/admin
301      GET        9l       28w      312c http://10.10.10.5/.git
404      GET        9l       28w      275c http://10.10.10.5/nope
200      GET        5l       10w      100c http://8.8.8.8/outside
"""

GOBUSTER = """\
/uploads              (Status: 301) [Size: 314] [--> http://10.10.10.5/uploads/]
/index.php            (Status: 200) [Size: 2048]
"""


def _eng():
    eng = Engagement(name="w", scope=["10.10.10.0/24"])
    nmap.merge(eng, nmap.parse_xml(NMAP_XML))
    return eng


def test_parse_ferox():
    fmt, hits = web.parse(FEROX)
    assert fmt == "feroxbuster" and len(hits) == 4
    assert hits[0].status == 200 and hits[0].size == 1500


def test_gobuster_needs_base():
    with pytest.raises(ValueError):
        web.parse(GOBUSTER)
    fmt, hits = web.parse(GOBUSTER, base="http://10.10.10.5/")
    assert fmt == "gobuster"
    assert hits[0].url == "http://10.10.10.5/uploads"


def test_parse_ffuf_json():
    doc = {"results": [{"url": "http://10.10.10.5/api/v1", "status": 200, "length": 50},
                       {"url": "javascript:alert(1)", "status": 200}]}
    fmt, hits = web.parse(json.dumps(doc))
    assert fmt == "ffuf" and [h.url for h in hits] == ["http://10.10.10.5/api/v1"]


def test_merge_scope_and_dedupe():
    eng = _eng()
    _, hits = web.parse(FEROX)
    st = web.merge(eng, hits)
    assert st["added"] == 3 and st["skipped_scope"] == 1
    assert web.merge(eng, hits)["added"] == 0
    paths = {p["path"] for p in eng.host("10.10.10.5").service(80).paths}
    assert paths == {"/admin", "/.git", "/nope"}


def test_merge_via_hostname():
    eng = _eng()
    eng.scope.append("*.inlanefreight.local")
    st = web.merge(eng, [web.Hit("http://dc01.inlanefreight.local/wp-login.php", 200)])
    assert st["added"] == 1
    p = eng.host("10.10.10.5").service(80).paths[0]
    assert p["vhost"] == "dc01.inlanefreight.local"


def test_hints_skip_404_and_point_to_notes():
    eng = _eng()
    web.merge(eng, web.parse(FEROX)[1])
    h = {p: note for _, p, _, note in web.hints(eng)}
    assert h["/.git"] == "02-Web/Vulnerabilities/Git-Exposure.md"
    assert "/admin" in h and "/nope" not in h


def test_cli_import_web_and_next(home, tmp_path, capsys):
    main(["new", "C", "--scope", "10.10.10.0/24"])
    scan = tmp_path / "s.xml"; scan.write_text(NMAP_XML, encoding="utf-8")
    main(["import", str(scan)])
    f = tmp_path / "ferox.txt"; f.write_text(FEROX, encoding="utf-8")
    assert main(["import-web", str(f)]) == 0
    capsys.readouterr()
    main(["next"])
    out = capsys.readouterr().out
    assert "Web 路徑線索" in out and "Git-Exposure" in out
    main(["report"])
    out = capsys.readouterr().out
    assert "發現的路徑" in out and "/.git" in out


def test_malformed_port_does_not_abort_import():
    eng = _eng()
    st = web.merge(eng, [web.Hit("http://10.10.10.5:99999/x", 200), web.Hit("http://10.10.10.5/ok", 200)])
    assert st["added"] == 1


def test_ffuf_vhost_fuzzing():
    import json

    from foothold import ingest, nmap, store, web
    doc = {"commandline": "ffuf -w subdomains.txt:FUZZ -u http://10.0.0.1/ -H 'Host: FUZZ.academy.htb' -fs 986",
           "results": [{"input": {"FUZZ": "admin"}, "status": 200, "length": 0, "url": "http://10.0.0.1/", "host": "admin.academy.htb"},
                       {"input": {"FUZZ": "bad"}, "status": 200, "length": 0, "url": "http://10.0.0.1/", "host": "bad\x1b.academy.htb"},
                       {"input": {"FUZZ": "x"}, "status": 200, "length": 0, "url": "http://10.9.9.9/", "host": "x.academy.htb"}]}
    text = json.dumps(doc)
    assert web.parse_ffuf_vhosts(text) == [("10.0.0.1", 80, "admin.academy.htb"), ("10.9.9.9", 80, "x.academy.htb")]
    eng = store.Engagement(name="v", scope=["10.0.0.0/24"])
    nmap.merge(eng, nmap.parse_normal("Nmap scan report for 10.0.0.1\nPORT STATE SERVICE\n80/tcp open http\n"))
    line = ingest.ingest_text(eng, text, "vhosts.json")
    assert line.startswith("ffuf vhost:新主機名 1(admin.academy.htb)") and "略過 scope 外 1" in line
    assert "admin.academy.htb" in eng.host("10.0.0.1").hostnames
    # ordinary path fuzzing is unaffected
    paths = {"commandline": "ffuf -u http://10.0.0.1/FUZZ", "results": [{"status": 200, "length": 5, "url": "http://10.0.0.1/admin", "host": "10.0.0.1"}]}
    assert web.parse_ffuf_vhosts(json.dumps(paths)) == []


def test_gobuster_vhost():
    import pytest

    from foothold import ingest, nmap, store
    text = ("===============================================================\n"
            "Found: blog.academy.htb Status: 200 [Size: 7183]\n"
            "Found: dev.academy.htb:80 Status: 403 [Size: 280]\n")
    eng = store.Engagement(name="g", scope=["10.0.0.0/24"])
    nmap.merge(eng, nmap.parse_normal("Nmap scan report for 10.0.0.1\nPORT STATE SERVICE\n80/tcp open http\n"))
    assert ingest.detect(text) == "web"
    with pytest.raises(ValueError, match="--url"):
        ingest.ingest_text(eng, text, "vhost.txt")
    line = ingest.ingest_text(eng, text, "vhost.txt", base_url="http://10.0.0.1")
    assert line.startswith("gobuster vhost:新主機名 2")
    assert {"blog.academy.htb", "dev.academy.htb"} <= set(eng.host("10.0.0.1").hostnames)
