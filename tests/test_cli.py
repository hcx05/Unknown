import json

from foothold import store
from foothold.cli import main

from .conftest import NMAP_XML


def run(argv, capsys):
    code = main(argv)
    out = capsys.readouterr()
    return code, out.out, out.err


def test_full_flow(home, tmp_path, capsys):
    assert run(["new", "Box", "--scope", "10.10.10.0/24", "--platform", "HTB"], capsys)[0] == 0
    assert store.get_current() == "box"

    scan = tmp_path / "scan.xml"
    scan.write_text(NMAP_XML, encoding="utf-8")
    code, out, _ = run(["import", str(scan)], capsys)
    assert code == 0 and "新主機 1" in out

    code, out, _ = run(["next"], capsys)
    assert code == 0
    assert "SMB" in out
    assert "網域" in out  # gap nudge about AD/domain

    run(["set", "domain", "inlanefreight.local"], capsys)
    run(["cred", "svc_sql", "Pass123", "--kind", "password"], capsys)
    code, out, _ = run(["next"], capsys)
    assert "AS-REP" in out or "asrep" in out.lower()

    run(["finding", "SMB anon read", "--severity", "medium", "--host", "10.10.10.5"], capsys)
    run(["flag", "user", "HTB{demo}"], capsys)

    report = tmp_path / "r.md"
    code, _, _ = run(["report", "--out", str(report)], capsys)
    assert code == 0
    text = report.read_text(encoding="utf-8")
    assert "# Box" in text and "Findings" in text
    assert "HTB{demo}" not in text  # masked by default
    assert "P•••••3" in text        # masked secret

    code, out, _ = run(["report", "--reveal"], capsys)
    assert "HTB{demo}" in out


def test_scope_gate_exit_code(home, capsys):
    run(["new", "G", "--scope", "10.0.0.0/24"], capsys)
    assert run(["check", "10.0.0.5"], capsys)[0] == 0
    assert run(["check", "8.8.8.8"], capsys)[0] == 3


def test_import_rejects_out_of_scope(home, tmp_path, capsys):
    run(["new", "S", "--scope", "172.16.0.0/16"], capsys)
    scan = tmp_path / "s.xml"
    scan.write_text(NMAP_XML, encoding="utf-8")
    code, out, _ = run(["import", str(scan)], capsys)
    assert "scope 外" in out
    eng = store.load("S")
    assert eng.hosts == []


def test_no_current_engagement_errors(home, capsys):
    code, _, err = run(["status"], capsys)
    assert code == 1
    assert "engagement" in err


def test_json_is_valid_and_versioned(home, capsys):
    run(["new", "J", "--scope", "10.0.0.0/8"], capsys)
    data = json.loads((home / "j" / "engagement.json").read_text(encoding="utf-8"))
    assert data["schema"] == store.SCHEMA_VERSION


def test_board_and_cred_matrix(home, tmp_path, capsys):
    run(["new", "B", "--scope", "10.10.10.0/24"], capsys)
    scan = tmp_path / "scan.xml"
    scan.write_text(NMAP_XML, encoding="utf-8")
    run(["import", str(scan)], capsys)
    run(["cred", "svc", "pw"], capsys)
    assert run(["cred-valid", "1", "10.10.10.5", "SMB"], capsys)[0] == 0
    # out-of-scope host refused
    code, _, err = run(["cred-valid", "1", "8.8.8.8", "smb"], capsys)
    assert code == 1 and "scope" in err
    run(["done", "10.10.10.5", "445/tcp", "smb-shares"], capsys)

    code, out, _ = run(["board"], capsys)
    assert code == 0
    assert "10.10.10.5" in out
    assert "1/3" in out           # SMB progress
    assert "憑證可用矩陣" in out
    assert "10.10.10.5:smb" in out
    assert "\033[" not in out     # no colour when not a TTY

    report = tmp_path / "r.md"
    run(["report", "--out", str(report)], capsys)
    assert "憑證可用矩陣" in report.read_text(encoding="utf-8")

    run(["cred-valid", "1", "10.10.10.5", "smb", "--remove"], capsys)
    assert store.load("B").creds[0].valid_on == []


def test_notes_check(home, tmp_path, capsys):
    from foothold.links import all_note_refs
    root = tmp_path / "Pentest-Note"
    notes = all_note_refs()
    for _, rel in notes[:-1]:
        f = root / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("# x\n", encoding="utf-8")
    code, out, _ = run(["notes", "--root", str(root)], capsys)
    assert code == 4 and "✗" in out and notes[-1][1] in out
    last = root / notes[-1][1]
    last.parent.mkdir(parents=True, exist_ok=True)
    last.write_text("# x\n", encoding="utf-8")
    code, out, _ = run(["notes", "--root", str(root)], capsys)
    assert code == 0


def test_next_grouped_and_flat(home, tmp_path, capsys):
    run(["new", "N", "--scope", "10.10.10.0/24", "--domain", "inlanefreight.local"], capsys)
    scan = tmp_path / "scan.xml"
    scan.write_text(NMAP_XML, encoding="utf-8")
    run(["import", str(scan)], capsys)
    run(["cred", "u", "p"], capsys)
    code, out, _ = run(["next", "--limit", "50"], capsys)
    assert code == 0
    assert "■ 10.10.10.5" in out
    assert "▸ 列舉(免認證)" in out and "▸ 帶憑證" in out
    assert out.index("列舉(免認證)") < out.index("帶憑證")
    assert "done: 10.10.10.5 445/tcp smb-shares" in out
    # the printed done-hint is directly usable
    run(["done", "10.10.10.5", "445/tcp", "smb-shares"], capsys)
    _, out2, _ = run(["next", "--limit", "50"], capsys)
    assert "smb-shares" not in out2
    _, flat, _ = run(["next", "--flat"], capsys)
    assert "■" not in flat and "[" in flat


def test_markdown_report_resists_hostile_banner(home, tmp_path, capsys):
    from foothold.report import render
    from foothold.store import Engagement, Service
    eng = Engagement(name="M", scope=["10.0.0.0/24"])
    h = eng.host("10.0.0.1", create=True)
    h.services.append(Service(port=80, name="http", product="x | injected | col\n# Heading`code`<img src=x>"))
    md = render(eng)
    row = next(l for l in md.splitlines() if l.startswith("| `80/tcp`"))
    # still exactly 3 cells: escaped pipes don't split the row
    import re
    assert len(re.findall(r"(?<!\\)\|", row)) == 4  # 3 cells -> 4 unescaped pipes
    assert "\n# Heading" not in md
    assert "<img" not in md


def test_undo_cli(home, tmp_path, capsys):
    run(["new", "U", "--scope", "10.10.10.0/24"], capsys)
    scan = tmp_path / "scan.xml"
    scan.write_text(NMAP_XML, encoding="utf-8")
    run(["import", str(scan)], capsys)
    assert len(store.load("U").hosts) == 1
    code, out, _ = run(["undo"], capsys)
    assert code == 0 and "已還原" in out
    assert store.load("U").hosts == []
    _, out, _ = run(["undo", "--list"], capsys)
    assert "沒有歷史版本" in out


def test_hosts_and_targets(home, capsys):
    from foothold.store import Service
    run(["new", "H", "--scope", "10.10.10.0/24", "--domain", "inlanefreight.local"], capsys)
    eng = store.load("H")
    a = eng.host("10.10.10.5", create=True)
    a.hostnames += ["dc01.inlanefreight.local", "bad name;rm -rf"]
    a.services.append(Service(port=445))
    b = eng.host("10.10.10.20", create=True)
    b.services.append(Service(port=80))
    store.save(eng)
    _, out, _ = run(["hosts", "--with-domain"], capsys)
    assert "10.10.10.5\tdc01.inlanefreight.local inlanefreight.local" in out
    assert "bad name" not in out and "10.10.10.20" not in out
    _, out, _ = run(["targets"], capsys)
    assert out.split() == ["10.10.10.5", "10.10.10.20"]
    _, out, _ = run(["targets", "--port", "445"], capsys)
    assert out.split() == ["10.10.10.5"]
    _, out, _ = run(["targets", "--scope"], capsys)
    assert out.split() == ["10.10.10.0/24"]


def test_targets_with_ipv4_and_ipv6_hosts(home, capsys):
    run(["new", "M", "--scope", "10.10.10.0/24"], capsys)
    eng = store.load("M")
    eng.scope.append("fd00::/64")
    eng.host("fd00::5", create=True)
    eng.host("10.10.10.20", create=True)
    eng.host("10.10.10.5", create=True)
    store.save(eng)
    _, out, _ = run(["targets"], capsys)
    assert out.split() == ["10.10.10.5", "10.10.10.20", "fd00::5"]
