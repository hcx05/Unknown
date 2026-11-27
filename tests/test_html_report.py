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
