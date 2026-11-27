"""Cross-credential analytics (fictional secrets, all masked at display)."""

from foothold import analysis, brief, store
from foothold.store import Credential


def _eng():
    eng = store.Engagement(name="a", scope=["10.0.0.0/24"])
    eng.add_cred(Credential(user="alice", secret="Fict-Reuse-1", kind="password"))
    eng.add_cred(Credential(user="bob", secret="Fict-Reuse-1", kind="password"))
    eng.add_cred(Credential(user="carol", secret="Fict-Unique", kind="password"))
    svc = Credential(user="svc", secret="aad3b435:5f4dcc3b5aa765d61d8327deb882cf99", kind="hash",
                     valid_on=["10.0.0.5:smb", "10.0.0.6:smb"])
    eng.add_cred(svc)
    return eng


def test_shared_secrets():
    rows = analysis.shared_secrets(_eng())
    assert len(rows) == 1
    assert rows[0]["count"] == 2
    assert rows[0]["users"] == ["alice", "bob"]


def test_shared_ignores_same_account():
    eng = store.Engagement(name="a", scope=["10.0.0.0/24"])
    eng.add_cred(Credential(user="alice", secret="dup", valid_on=["10.0.0.5:smb"]))
    eng.add_cred(Credential(user="ALICE", secret="dup", valid_on=["10.0.0.6:smb"]))
    assert analysis.shared_secrets(eng) == []


def test_multi_host():
    rows = analysis.multi_host_creds(_eng())
    assert len(rows) == 1
    assert rows[0]["hosts"] == ["10.0.0.5", "10.0.0.6"]


def test_brief_section_masks_secret():
    out = brief.render(_eng())
    assert "密碼重用/橫向" in out
    assert "Fict-Reuse-1" not in out
    assert "2 個帳號共用" in out


def test_board_shows_reuse_masked():
    from foothold import board
    eng = _eng()
    eng.host("10.0.0.5", create=True)
    out = board.render(eng)
    assert "密碼重用" in out
    assert "Fict-Reuse-1" not in out
    assert "2 帳號" in out


def test_reports_include_reuse_masked():
    from foothold import html_report, report
    eng = _eng()
    md = report.render(eng)
    assert "密碼重用與橫向" in md and "Fict-Reuse-1" not in md
    html = html_report.render(eng)
    assert "密碼重用與橫向" in html and "Fict-Reuse-1" not in html
    # reveal shows the matrix host but still a masked analysis sample? reveal shows plaintext in creds table only


def test_headline_and_domain_owned():
    from foothold import store, summary
    from foothold.store import Credential
    eng = store.Engagement(name="h", scope=["10.0.0.0/24"], domain="lab.htb")
    eng.host("10.0.0.5", create=True)
    eng.users.append({"user": "admin", "tags": ["admincount"]})
    eng.add_cred(Credential(user="admin", domain="lab.htb", secret="x", valid_on=["10.0.0.5:smb"]))
    assert summary.domain_owned(eng)
    assert "網域已淪陷" in summary.headline(eng) and "已拿下 1" in summary.headline(eng)
    eng2 = store.Engagement(name="h2", scope=["10.0.0.0/24"], domain="lab.htb")
    assert "網域未淪陷" in summary.headline(eng2)
