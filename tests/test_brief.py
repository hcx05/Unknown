"""foothold brief (fictional data)."""

from foothold import brief, demo


def test_brief_demo_masks_and_covers_sections():
    eng = demo.build()
    text = brief.render(eng)
    for head in ("## 主機", "## 憑證(遮蔽)", "## 狀態", "## 最近", "## 下一步(前幾名)"):
        assert head in text, head
    assert "Pass123" not in text and "10.10.10.5" in text
    assert len(text.splitlines()) < 120


def test_brief_escapes_tool_strings():
    from foothold import store
    eng = store.Engagement(name="b", scope=["10.0.0.0/24"])
    h = store.Host(ip="10.0.0.5", hostnames=["x|y"])
    h.services.append(store.Service(port=80, name="http", product="<script>alert(1)</script>"))
    eng.hosts.append(h)
    text = brief.render(eng)
    assert "<script>" not in text and "x|y" not in text


def test_brief_cli(tmp_path, monkeypatch, capsys):
    from foothold.cli import main
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    main(["new", "b", "--scope", "10.0.0.0/24"])
    capsys.readouterr()
    assert main(["brief"]) == 0
    assert capsys.readouterr().out.startswith("# Foothold brief:b")


def test_brief_snapshot_json_masks_and_parses():
    import json

    from foothold import brief, store
    from foothold.store import Credential
    eng = store.Engagement(name="j", scope=["10.0.0.0/24"], domain="lab.htb")
    eng.host("10.0.0.5", create=True)
    eng.add_cred(Credential(user="a", secret="Fict-Secret-123", kind="password", valid_on=["10.0.0.5:smb"]))
    eng.add_cred(Credential(user="b", secret="Fict-Secret-123", kind="password", valid_on=["10.0.0.6:smb"]))
    snap = brief.snapshot(eng)
    blob = json.dumps(snap, ensure_ascii=False)
    assert "Fict-Secret-123" not in blob
    assert json.loads(blob)["reuse"]["shared_secrets"][0]["count"] == 2
    assert snap["hosts"][0]["ip"] == "10.0.0.5"


def test_brief_includes_domain_headline():
    from foothold import brief, store
    from foothold.store import Credential
    eng = store.Engagement(name="b", scope=["10.0.0.0/24"], domain="lab.htb")
    eng.host("10.0.0.5", create=True)
    eng.users.append({"user": "admin", "tags": ["admincount"]})
    eng.add_cred(Credential(user="admin", domain="lab.htb", secret="x", valid_on=["10.0.0.5:smb"]))
    assert brief.snapshot(eng)["domain_owned"] is True
    assert "網域已淪陷" in brief.render(eng)


def test_brief_shows_gap_reminders():
    from foothold import brief, store
    from foothold.store import Credential
    eng = store.Engagement(name="g", scope=["10.0.0.0/24"], domain="lab.htb")
    eng.add_cred(Credential(user="a", secret="dup", valid_on=["10.0.0.5:smb"]))
    eng.add_cred(Credential(user="b", secret="dup", valid_on=["10.0.0.6:smb"]))
    md = brief.render(eng)
    assert "## 提醒" in md and "密碼重用" in md


def test_brief_lists_privileged_accounts():
    from foothold import brief, store
    eng = store.Engagement(name="b", scope=["10.0.0.0/24"], domain="lab.htb")
    eng.users += [{"user": "jdoe", "tags": []}, {"user": "sqladmin", "tags": ["admincount"]},
                  {"user": "old", "tags": ["admincount", "disabled"]}]
    md = brief.render(eng)
    assert "特權帳號(admincount,高價值目標):sqladmin" in md
    assert "old" not in md.split("特權帳號")[1].split("\n")[0]


def test_snapshot_lists_privileged_users():
    from foothold import brief, store
    eng = store.Engagement(name="b", scope=["10.0.0.0/24"], domain="lab.htb")
    eng.users += [{"user": "jdoe", "tags": []}, {"user": "sqladmin", "tags": ["admincount"]},
                  {"user": "old", "tags": ["admincount", "disabled"]}]
    assert brief.snapshot(eng)["users"]["privileged"] == ["sqladmin"]
