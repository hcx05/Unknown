from foothold import obsidian, store
from foothold.cli import main

from .conftest import NMAP_XML


def test_show_and_host_notes(home, tmp_path, capsys):
    main(["new", "S", "--scope", "10.10.10.0/24"])
    f = tmp_path / "s.xml"; f.write_text(NMAP_XML, encoding="utf-8")
    main(["import", str(f)])
    main(["cred", "svc", "Secret1"]); main(["cred-valid", "1", "10.10.10.5", "smb"])
    main(["done", "10.10.10.5", "445", "smb-shares"])
    assert main(["note", "--host", "10.10.10.5", "Users share 有 backup.zip"]) == 0
    assert main(["note", "--host", "10.10.10.99", "x"]) == 1
    capsys.readouterr()
    assert main(["show", "dc01.inlanefreight.local"]) == 0     # hostname accepted
    out = capsys.readouterr().out
    assert "■ 10.10.10.5" in out
    assert "✓ smb-shares" in out and "· smb-os" in out
    assert "[smb-os-discovery]" in out
    assert "#1 svc S•••••1 → smb" in out and "Secret1" not in out
    assert "backup.zip" in out
    assert main(["show", "1.2.3.4"]) == 1
    obsidian.export(store.load("S"), tmp_path / "v")
    assert "backup.zip" in (tmp_path / "v/s/hosts/10.10.10.5.md").read_text(encoding="utf-8")


def test_old_json_without_event_host_loads(home):
    import json
    store.save(store.Engagement(name="old"))
    p = home / "old" / "engagement.json"
    data = json.loads(p.read_text())
    data["timeline"] = [{"text": "legacy", "kind": "note", "at": "2026-01-01T00:00:00+00:00"}]
    p.write_text(json.dumps(data))
    assert store.load("old").timeline[0].host == ""
