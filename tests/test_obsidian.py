import re

from foothold import nmap, obsidian, web
from foothold.store import Credential, Engagement, Finding

from .conftest import NMAP_XML


def _eng():
    eng = Engagement(name="Obs Box", scope=["10.10.10.0/24"], domain="inlanefreight.local", platform="HTB")
    nmap.merge(eng, nmap.parse_xml(NMAP_XML))
    c = eng.add_cred(Credential(user="svc", secret="Secret99"))
    c.valid_on.append("10.10.10.5:smb")
    eng.add_finding(Finding(title="anon share", host="10.10.10.5", severity="medium"))
    eng.done["10.10.10.5|445/tcp|smb-shares"] = "t"
    web.merge(eng, [web.Hit("http://10.10.10.5/.git", 301)])
    eng.flags["user"] = "HTB{x}"
    eng.log("start")
    return eng


def test_export_layout(tmp_path):
    files = obsidian.export(_eng(), tmp_path)
    names = {str(p.relative_to(tmp_path)) for p in files}
    assert names == {"obs-box/README.md", "obs-box/creds.md", "obs-box/timeline.md", "obs-box/hosts/10.10.10.5.md"}


def test_host_note_content(tmp_path):
    obsidian.export(_eng(), tmp_path)
    host = (tmp_path / "obs-box/hosts/10.10.10.5.md").read_text(encoding="utf-8")
    assert "> [!info] At a glance" in host
    assert "- [x] 可讀/可寫 share 列舉與翻檔" in host     # done topic is ticked
    assert "[[03-Services/SMB|" in host                    # wikilink into Pentest-Note
    assert "[[03-Services/SMB\\|SMB]]" in host             # escaped pipe inside table
    assert "Git-Exposure" in host                          # web hint
    assert "Secret99" not in host and "S••••••9" in host   # masked


def test_tables_not_broken_by_wikilinks(tmp_path):
    obsidian.export(_eng(), tmp_path)
    for f in (tmp_path / "obs-box").rglob("*.md"):
        for line in f.read_text(encoding="utf-8").splitlines():
            if line.startswith("|") and "[[" in line:
                assert re.search(r"\[\[[^\]]*(?<!\\)\|[^\]]*\]\]", line) is None, (f, line)


def test_reveal_and_stale_host_cleanup(tmp_path):
    eng = _eng()
    obsidian.export(eng, tmp_path, reveal=True)
    assert "Secret99" in (tmp_path / "obs-box/creds.md").read_text(encoding="utf-8")
    (tmp_path / "obs-box/hosts/my-own-note.md").write_text("keep me", encoding="utf-8")
    eng.hosts = []
    obsidian.export(eng, tmp_path)
    assert not (tmp_path / "obs-box/hosts/10.10.10.5.md").exists()
    assert (tmp_path / "obs-box/hosts/my-own-note.md").exists()  # never touch user files


def test_cli_export(home, tmp_path, capsys):
    from foothold.cli import main
    main(["new", "E", "--scope", "10.10.10.0/24"])
    assert main(["export", str(tmp_path / "vault")]) == 0
    assert (tmp_path / "vault/e/README.md").exists()


def test_timeline_page_lists_users_and_masked_commands(home, tmp_path):
    from foothold import demo, obsidian
    eng = demo.build()
    obsidian.export(eng, tmp_path)
    text = (tmp_path / "demo-lab" / "timeline.md").read_text()
    assert "## 帳號名稱" in text and "`sbrown`" in text
    assert "--shares" in text and "Pass123" not in text


def test_obsidian_creds_shows_reuse_masked(tmp_path):
    from foothold import obsidian, store
    from foothold.store import Credential
    eng = store.Engagement(name="reuse", scope=["10.0.0.0/24"])
    eng.add_cred(Credential(user="a", secret="Fict-Reuse", valid_on=["10.0.0.5:smb"]))
    eng.add_cred(Credential(user="b", secret="Fict-Reuse", valid_on=["10.0.0.6:smb"]))
    paths = obsidian.export(eng, tmp_path)
    creds = next(p for p in paths if p.name == "creds.md")
    txt = creds.read_text(encoding="utf-8")
    assert "密碼重用與橫向" in txt and "Fict-Reuse" not in txt
