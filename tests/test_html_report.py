from foothold import html_report, nmap
from foothold.store import Credential, Engagement, Finding

from .conftest import NMAP_XML


def _eng():
    eng = Engagement(name="H", scope=["10.10.10.0/24"], platform="HTB")
    nmap.merge(eng, nmap.parse_xml(NMAP_XML))
    return eng


def test_html_escapes_untrusted_target_data():
    eng = _eng()
    svc = eng.host("10.10.10.5").service(80)
    svc.product = "<script>alert(1)</script>"
    eng.host("10.10.10.5").hostnames.append('"><img src=x onerror=alert(2)>')
    eng.add_finding(Finding(title="<b>x</b>", detail="<iframe>", host="10.10.10.5"))
    out = html_report.render(eng)
    assert "<script>alert" not in out
    assert "<img src=x" not in out
    assert "<iframe>" not in out
    assert "&lt;script&gt;" in out


def test_html_is_self_contained():
    out = html_report.render(_eng())
    assert "http://" not in out and "https://" not in out
    assert "<script" not in out
    assert "Content-Security-Policy" in out


def test_html_masks_by_default():
    eng = _eng()
    eng.add_cred(Credential(user="u", secret="SuperSecret1"))
    eng.flags["root"] = "HTB{flagvalue}"
    out = html_report.render(eng)
    assert "SuperSecret1" not in out and "HTB{flagvalue}" not in out
    out = html_report.render(eng, reveal=True)
    assert "SuperSecret1" in out and "HTB{flagvalue}" in out


def test_cli_picks_html_from_extension(home, tmp_path, capsys):
    from foothold.cli import main
    main(["new", "X", "--scope", "10.10.10.0/24"])
    out = tmp_path / "r.html"
    assert main(["report", "--out", str(out)]) == 0
    assert out.read_text(encoding="utf-8").startswith("<!doctype html>")


def test_reports_show_shares_and_local_clues_escaped(home):
    from foothold import demo, html_report, local, report
    eng = demo.build()
    h = eng.host("10.10.10.5")
    h.local = [c.as_dict() for c in local.parse("uid=1(x) groups=998(docker)")]
    h.service(445).scripts["nxc-shares"] += "\n<script>x</script>|\tREAD\tjjones"
    md, page = report.render(eng), html_report.render(eng)
    assert "Department" in md and "docker 群組成員" in md and "帳號 5" in md
    assert "Department" in page and "docker 群組成員" in page
    assert "<script>x" not in page and "\\|" in md


def test_executive_summary(home):
    from foothold import demo, html_report, report
    from foothold.store import Finding
    eng = demo.build()
    eng.add_finding(Finding(title="<b>SMB 簽章未強制</b>", host="10.10.10.5", severity="medium"))
    eng.add_finding(Finding(title="Kerberoastable 服務帳號", host="10.10.10.5", severity="high"))
    md = report.render(eng)
    summary = md.split("## 摘要")[1].split("\n## ")[0]
    assert "高 1、中 1" in summary and "Kerberoastable" in summary.split("\n")[3]   # highest first
    assert "攻擊路徑:" in summary and "題目:2/3" in summary
    page = html_report.render(eng)
    assert "<h2>摘要</h2>" in page and "<b><b>" not in page and "&lt;b&gt;SMB" in page


def test_user_tag_line_in_reports():
    from foothold import html_report, report, store
    eng = store.Engagement(name="t", scope=["10.0.0.0/24"])
    eng.users = [{"user": "mmorgan", "source": "x", "tags": ["asrep"]}, {"user": "old", "source": "x", "tags": ["asrep", "disabled"]},
                 {"user": "svc_backup", "source": "x", "tags": ["desc-pw"]}]
    line = report.user_tag_line(eng)
    assert "不需預驗證 1(mmorgan)" in line and "old" not in line and "描述疑似含密碼 1(svc_backup)" in line
    assert "帳號標記" in report.render(eng) and "mmorgan" in html_report.render(eng)


def test_html_report_shows_headline():
    from foothold import html_report, store
    from foothold.store import Credential
    eng = store.Engagement(name="h", scope=["10.0.0.0/24"], domain="lab.htb")
    eng.host("10.0.0.5", create=True)
    eng.users.append({"user": "admin", "tags": ["admincount"]})
    eng.add_cred(Credential(user="admin", domain="lab.htb", secret="x", valid_on=["10.0.0.5:smb"]))
    assert "網域已淪陷" in html_report.render(eng)


def test_html_dashboard_overview_and_static_filters():
    from foothold import demo, html_report
    eng = demo.build_preview()
    page = html_report.render(eng)
    assert "測試範圍與資產" in page and "主要發現" in page and "測試進度" in page
    assert "依主機與嚴重度篩選" in page
    assert "id='fh-all'" in page and "id='fs-critical'" in page
    assert "<script" not in page
    assert "http://" not in page and "https://" not in page
    # Fictional preview secrets & flags must remain masked by default
    assert "Meridian!2026" not in page
    assert "FLAG{meridian_dc01_preview_2026}" not in page


def test_html_server_mode_host_and_severity_filtering():
    from foothold import demo, html_report
    eng = demo.build_preview()
    # Filter by host 10.20.10.14 + severity high
    page = html_report.render(eng, host_filter="10.20.10.14", severity_filter="high", server_mode=True)
    findings_sec = page.split("id='findings'")[1].split("</section>")[0]
    hosts_sec = page.split("id='hosts'")[1].split("</section>")[0]
    assert "Web 主機暴露 .git 目錄與備份壓縮檔" in findings_sec
    assert "特權服務帳號 sql_admin" not in findings_sec
    assert "跨主機與多帳號共用部署密碼" not in findings_sec
    assert "10.20.10.14" in hosts_sec and "10.20.20.10" not in hosts_sec
    assert "清除篩選" in page
    # Filter combination with zero matching findings renders clean empty state
    empty = html_report.render(eng, host_filter="10.20.20.35", severity_filter="critical", server_mode=True)
    assert "沒有符合的 Finding" in empty
    assert "顯示全部 Findings" in empty

