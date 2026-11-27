"""End-to-end: a web-target session through the CLI (fictional lab)."""

from foothold.cli import main
from tests import test_wpscan

GNMAP = "Host: 10.0.0.20 (blog.lab.htb)\tPorts: 22/open/tcp//ssh//OpenSSH 8.2p1/, 80/open/tcp//http//Apache httpd 2.4.41/\n"
WHATWEB = "http://10.0.0.20 [200 OK] Apache[2.4.41], MetaGenerator[WordPress 5.8], Title[Lab Blog], WordPress[5.8]\n"
FEROX = ("200      GET       40l      120w     1500c http://10.0.0.20/wp-login.php\n"
         "301      GET        9l       28w      312c http://10.0.0.20/wp-content\n")
HYDRA = "[22][ssh] host: 10.0.0.20   login: roger   password: Fict-lab-7\n"


def test_web_session(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    files = {"scan.gnmap": GNMAP, "whatweb.txt": WHATWEB, "ferox.txt": FEROX, "wpscan.txt": test_wpscan.TEXT, "hydra.txt": HYDRA}
    paths = []
    for name, text in files.items():
        (tmp_path / name).write_text(text)
        paths.append(str(tmp_path / name))
    main(["new", "web", "--scope", "10.0.0.0/24"])
    assert main(["import", *reversed(paths)]) == 0
    out = capsys.readouterr().out
    assert out.count("✓ 匯入") == 5, out
    # the WPScan password and the hydra password are the same account: one credential, two places
    main(["creds"])
    creds = capsys.readouterr().out
    assert creds.count("roger") == 1 and "10.0.0.20:wordpress" in creds and "10.0.0.20:ssh" in creds
    main(["next", "--host", "10.0.0.20"])
    nxt = capsys.readouterr().out
    assert "whatweb 認出 WordPress" in nxt and "02-Web/CMS/WordPress.md" in nxt and "Apache 2.4.41" in nxt
    main(["observe", "--accept", "all"])
    capsys.readouterr()
    wu = tmp_path / "wu.md"
    assert main(["writeup", "--out", str(wu)]) == 0
    text = wu.read_text()
    assert "WordPress 元件有已知弱點版本" in text and "WhatWeb:" in text and "Fict-lab-7" not in text
