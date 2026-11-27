"""WhatWeb brief output import (fictional hosts)."""

from foothold import advisor, ingest, store, whatweb

OUT = (
    "http://10.0.0.30 [200 OK] Apache[2.4.41], Country[RESERVED][ZZ], HTTPServer[Ubuntu Linux][Apache/2.4.41 (Ubuntu)], "
    "IP[10.0.0.30], JQuery[3.5.1], MetaGenerator[WordPress 5.8], Title[Blog &#8211; Lab], WordPress[5.8]\n"
    "http://10.0.0.30:8080/ [302 Found] Cookies[JSESSIONID], RedirectLocation[/login], Jenkins[2.289.1]\n"
    "http://10.0.0.99 [200 OK] nginx[1.18.0]\n"
    "http://10.9.9.9 [200 OK] nginx[1.18.0]\n"
)


def _eng():
    eng = store.Engagement(name="ww", scope=["10.0.0.0/24"])
    h = store.Host(ip="10.0.0.30")
    h.services += [store.Service(port=80, name="http"), store.Service(port=8080, name="http-proxy")]
    eng.hosts.append(h)
    return eng


def test_parse_drops_free_text():
    rows = whatweb.parse(OUT)
    names = [n for n, _ in rows[0]["tech"]]
    assert "Title" not in names and "IP" not in names and "Country" not in names
    assert ("HTTPServer", "Apache/2.4.41 (Ubuntu)") in rows[0]["tech"]


def test_ingest_and_hints():
    eng = _eng()
    assert ingest.detect(OUT) == "whatweb"
    line = ingest.ingest_text(eng, OUT, "ww.txt")
    assert "2 個網站指紋" in line and "WordPress" in line and "Jenkins" in line
    assert "10.0.0.99:80" in line and "scope 外 1" in line
    sugs = {(s.service.split()[0], s.topic_id): s for s in advisor.suggest(eng)}
    assert "Apache 2.4.41" in sugs[("80/tcp", "http-tech")].text
    assert sugs[("80/tcp", "http-cms")].note == "02-Web/CMS/WordPress.md"
    assert sugs[("8080/tcp", "http-cms")].note == "02-Web/CMS/README.md"
    # re-import does not duplicate
    ingest.ingest_text(eng, OUT, "ww.txt")
    assert eng.host("10.0.0.30").service(80).scripts["whatweb"].count("Apache 2.4.41") == 1


def test_reports_show_fingerprint():
    from foothold import html_report, report
    eng = _eng()
    eng.host("10.0.0.30").service(80).scripts["whatweb"] = "Apache 2.4.41\nX<script>alert(1)</script>"
    md = report.render(eng)
    assert "**網站指紋**" in md and "Apache 2.4.41" in md
    page = html_report.render(eng)
    assert "Apache 2.4.41" in page and "<script>alert" not in page


def test_obsidian_host_page_fingerprint():
    from foothold import obsidian
    eng = _eng()
    eng.host("10.0.0.30").service(80).scripts["whatweb"] = "Apache 2.4.41"
    page = obsidian._host(eng, eng.host("10.0.0.30"), reveal=False)
    assert "## 網站指紋" in page and "Apache 2.4.41" in page


def test_writeup_recon_lists_fingerprint():
    from foothold import writeup
    eng = _eng()
    eng.host("10.0.0.30").service(80).scripts["wpscan"] = "core 5.8 (insecure)\nplugin mail-masta 1.0"
    text = writeup.render(eng)
    recon = text.split("## 1. 偵察", 1)[1].split("\n## ", 1)[0]
    assert "WPScan:core 5.8 (insecure)、plugin mail-masta 1.0" in recon
