from foothold import nmap, writeup
from foothold.cli import main
from foothold.observe import SIMPLE_RULES
from foothold.store import Credential, Engagement, Finding

from .conftest import NMAP_XML


def _eng():
    eng = Engagement(name="AS-REPRoasting from Linux", platform="HTB Academy / Kerberos Attacks", scope=["10.10.10.0/24"])
    nmap.merge(eng, nmap.parse_xml(NMAP_XML))
    eng.add_cred(Credential(user="htb-student", secret="Academy1", domain="INLANEFREIGHT", source="given"))
    eng.add_finding(Finding(title="SMB 簽章未強制", host="10.10.10.5", severity="medium"))
    eng.log("取得 amber.smith 的 AS-REP hash", kind="milestone")
    eng.log("flag q1", kind="flag")
    eng.flags["q1 — Amber 的密碼"] = "teddybear"
    return eng


def test_structure_matches_house_style():
    md = writeup.render(_eng())
    heads = [l for l in md.splitlines() if l.startswith("#")]
    assert heads[0] == "# AS-REPRoasting from Linux — Writeup"
    for h in ("## 答案", "## 0. 背景", "## 1. 偵察", "## 2. 取得 amber.smith 的 AS-REP hash", "## 3. 回答 q1",
              "## 攻擊鏈總結", "## 學習重點", "## 防禦"):
        assert h in heads, h
    assert "> 授權帳號:`INLANEFREIGHT\\htb-student : A••••••1`" in md
    assert "teddybear" not in md and "t•••••••r" in md
    assert "強制 SMB signing" in md


def test_reveal():
    assert "teddybear" in writeup.render(_eng(), reveal=True)


def test_every_proposable_finding_has_remediation():
    titles = {"SMB 簽章未強制", "FTP 允許匿名登入", "網站暴露 .git 目錄"} | {r[2] for r in SIMPLE_RULES}
    assert titles <= set(writeup.REMEDIATION)


def test_cli_refuses_overwrite(home, tmp_path, capsys):
    main(["new", "X", "--scope", "10.10.10.0/24"])
    out = tmp_path / "w.md"
    assert main(["writeup", "--out", str(out)]) == 0
    out.write_text("my edits", encoding="utf-8")
    assert main(["writeup", "--out", str(out)]) == 1
    assert out.read_text(encoding="utf-8") == "my edits"
    assert main(["writeup", "--out", str(out), "--force"]) == 0


def test_learning_section_lists_used_clues_and_cracked(home):
    from foothold import local, writeup
    from foothold.store import Credential, Engagement
    eng = Engagement(name="W", scope=["10.0.0.0/24"])
    h = eng.host("10.0.0.5", create=True)
    h.local = [c.as_dict() for c in local.parse("uid=1(x) groups=998(docker),4(adm)")]
    eng.done["10.0.0.5|local|group:docker"] = "x"
    eng.add_cred(Credential(user="svc_sql", secret="Welcome1", source="cracked (kerberoast)"))
    md = writeup.render(eng)
    learn = md.split("## 學習重點")[1].split("## 防禦")[0]
    assert "docker 群組成員" in learn and "adm" not in learn
    assert "`svc_sql`" in learn and "kerberoast" in learn and "Welcome1" not in md


def test_findings_are_not_attack_steps(home):
    from foothold import store, summary, writeup
    from foothold.cli import main
    main(["new", "F", "--scope", "10.0.0.0/24"])
    main(["finding", "Weak thing", "--severity", "low"])
    eng = store.load("F")
    eng.log("finding #9 [low] legacy entry", kind="milestone")     # pre-0.5 data
    eng.log("拿到 shell", kind="milestone")
    md = writeup.render(eng)
    assert "## 2. 拿到 shell" in md and "## 3." not in md.split("## Findings")[0]
    assert summary.executive(eng)["path"] == ["拿到 shell"]


def test_learning_lists_notes_of_done_checks():
    from foothold import store, writeup
    eng = store.Engagement(name="n", scope=["10.0.0.0/24"])
    h = store.Host(ip="10.0.0.5")
    h.services += [store.Service(port=445, name="microsoft-ds"), store.Service(port=80, name="http")]
    eng.hosts.append(h)
    eng.done["10.0.0.5|445/tcp|smb-shares"] = "t"
    eng.done["10.0.0.5|80/tcp|http-cms"] = "t"
    eng.done["10.0.0.9|22/tcp|ssh-login"] = "t"        # host gone: ignored
    learn = writeup.render(eng).split("## 學習重點", 1)[1].split("\n## ", 1)[0]
    line = [ln for ln in learn.splitlines() if ln.startswith("- 用到的筆記")][0]
    assert "`02-Web/CMS/README.md`" in line and line.index("SMB") < line.index("CMS")


def test_writeup_notes_password_reuse(home):
    from foothold import store, writeup
    from foothold.store import Credential
    eng = store.Engagement(name="w", scope=["10.0.0.0/24"])
    eng.add_cred(Credential(user="a", secret="Fict-Reuse", valid_on=["10.0.0.5:smb"]))
    eng.add_cred(Credential(user="b", secret="Fict-Reuse", valid_on=["10.0.0.6:smb"]))
    out = writeup.render(eng)
    assert "密碼重用:" in out and "Fict-Reuse" not in out
    assert "LAPS" in out


def test_writeup_header_shows_result_headline(home):
    from foothold import store, writeup
    from foothold.store import Credential, Host
    eng = store.Engagement(name="w", scope=["10.0.0.0/24"], domain="lab.htb")
    eng.hosts.append(Host(ip="10.0.0.5"))
    eng.users.append({"user": "admin", "tags": ["admincount"]})
    eng.add_cred(Credential(user="admin", domain="lab.htb", secret="x", valid_on=["10.0.0.5:smb"]))
    out = writeup.render(eng)
    assert "> 結果:" in out and "網域已淪陷" in out
