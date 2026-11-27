"""End-to-end: a Footprinting-style session through the CLI (fictional lab)."""

from foothold.cli import main
from tests import test_odat, test_smbmap, test_snmp, test_sshaudit

GNMAP = ("Host: 10.0.0.40 ()\tPorts: 22/open/tcp//ssh//OpenSSH 8.2p1/, 445/open/tcp//microsoft-ds//, 1521/open/tcp//oracle-tns//\n"
         "Host: 10.0.0.50 ()\tPorts: 22/open/tcp//ssh//\n")


def test_footprinting_session(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    scans = tmp_path / "scans"
    scans.mkdir()
    (scans / "scan.gnmap").write_text(GNMAP)
    (scans / "shares_10.0.0.40.txt").write_text(test_smbmap.SMBCLIENT)
    (scans / "snmpwalk_10.0.0.50.txt").write_text(test_snmp.WALK)
    (scans / "odat.txt").write_text(test_odat.OUT.replace("10.0.0.60", "10.0.0.40"))
    (scans / "ssh-audit_10.0.0.40.txt").write_text(test_sshaudit.OUT)
    assert main(["new", "fp", "--scope", "10.0.0.0/24"]) == 0
    assert main(["watch", str(scans), "--once"]) == 0
    out = capsys.readouterr().out
    for f in ("scan.gnmap", "shares_10.0.0.40.txt", "snmpwalk_10.0.0.50.txt", "odat.txt", "ssh-audit_10.0.0.40.txt"):
        assert f"✓ {f}" in out, (f, out)
    main(["observe"])
    obs = capsys.readouterr().out
    assert "SNMP 輸出洩漏疑似帳密" in obs and "SSH 支援不安全的演算法" in obs
    assert "Fict" not in obs
    main(["creds"])
    creds = capsys.readouterr().out
    assert "scott" in creds and "10.0.0.40:oracle" in creds and "Fict-ora-1" not in creds
    main(["next", "--host", "10.0.0.40"])
    nxt = capsys.readouterr().out
    assert "已知 SID:XE" in nxt
    report = tmp_path / "r.md"
    assert main(["report", "--out", str(report)]) == 0
    text = report.read_text()
    assert "sambashare" in text and "Fict" not in text


def test_watch_retries_when_scan_arrives_later(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    scans = tmp_path / "scans"
    scans.mkdir()
    (scans / "odat.txt").write_text(test_odat.OUT.replace("10.0.0.60", "10.0.0.40"))
    main(["new", "fp2", "--scope", "10.0.0.0/24"])
    main(["watch", str(scans), "--once"])
    assert "還沒有掃描結果" in capsys.readouterr().out
    main(["watch", str(scans), "--once"])
    assert "odat.txt" not in capsys.readouterr().out          # no new hosts: quiet
    (scans / "scan.gnmap").write_text(GNMAP)
    main(["watch", str(scans), "--once"])
    out = capsys.readouterr().out
    assert "✓ scan.gnmap" in out and "✓ odat.txt" in out and "新憑證 1" in out


def test_import_orders_nmap_first(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    o = tmp_path / "odat.txt"
    o.write_text(test_odat.OUT.replace("10.0.0.60", "10.0.0.40"))
    s = tmp_path / "scan.gnmap"
    s.write_text(GNMAP)
    main(["new", "fp3", "--scope", "10.0.0.0/24"])
    assert main(["import", str(o), str(s)]) == 0
    assert "新憑證 1" in capsys.readouterr().out


def test_import_nudges_observe(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    s = tmp_path / "scan.gnmap"
    s.write_text(GNMAP)
    w = tmp_path / "ssh-audit_10.0.0.40.txt"
    w.write_text(test_sshaudit.OUT)
    main(["new", "fp4", "--scope", "10.0.0.0/24"])
    main(["import", str(s), str(w)])
    assert "→ 1 條觀察待確認:foothold observe" in capsys.readouterr().out
