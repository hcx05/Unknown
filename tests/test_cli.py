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
