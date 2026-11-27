"""WPScan import (fictional site and credentials)."""

import json

from foothold import advisor, ingest, observe, store, wpscan, writeup

TEXT = """
_______________________________________________________________
         __          _______   _____
         \\ \\        / /  __ \\ / ____|
         WordPress Security Scanner by the WPScan Team
_______________________________________________________________

[+] URL: http://blog.lab.htb/ [10.0.0.20]
[+] Started: Sat Nov 28 07:00:00 2026

Interesting Finding(s):

[+] XML-RPC seems to be enabled: http://blog.lab.htb/xmlrpc.php
 | Found By: Direct Access (Aggressive Detection)

[+] Upload directory has listing enabled: http://blog.lab.htb/wp-content/uploads/
 | Found By: Direct Access (Aggressive Detection)

[+] WordPress version 5.8 identified (Insecure, released on 2021-07-20).
 | Found By: Rss Generator (Passive Detection)

[+] WordPress theme in use: twentytwenty
 | Location: http://blog.lab.htb/wp-content/themes/twentytwenty/
 | Version: 1.7 (80% confidence)

[+] Enumerating All Plugins (via Passive Methods)
[+] Checking Plugin Versions (via Passive and Aggressive Methods)

[i] Plugin(s) Identified:

[+] mail-masta
 | Location: http://blog.lab.htb/wp-content/plugins/mail-masta/
 | Latest Version: 1.0 (up to date)
 |
 | [!] 2 vulnerabilities identified:
 |
 | Version: 1.0 (80% confidence)

[+] wp-sitemap-page
 | Location: http://blog.lab.htb/wp-content/plugins/wp-sitemap-page/
 | Version: 1.6.4 (80% confidence)

[i] User(s) Identified:

[+] admin
 | Found By: Author Posts - Author Pattern (Passive Detection)

[+] roger
 | Found By: Author Id Brute Forcing - Author Pattern (Aggressive Detection)

[+] Performing password attack on Xmlrpc against 2 user/s
[SUCCESS] - roger / Fict-lab-7
Trying admin / zzzz Time: 00:00:05

[!] Valid Combinations Found:
 | Username: roger, Password: Fict-lab-7

[+] Finished: Sat Nov 28 07:01:00 2026
"""

JSON = json.dumps({
    "target_url": "http://blog.lab.htb/", "target_ip": "10.0.0.20",
    "interesting_findings": [{"to_s": "Upload directory has listing enabled: http://blog.lab.htb/wp-content/uploads/"}],
    "version": {"number": "6.1", "status": "latest", "vulnerabilities": []},
    "main_theme": {"slug": "twentytwentythree", "version": {"number": "1.0"}},
    "plugins": {"contact-form-7": {"slug": "contact-form-7", "version": {"number": "5.4"}, "vulnerabilities": [{"title": "x"}]},
                "bad slug\x1b[31m": {}},
    "users": {"editor": {"id": 2}, "bad|user": {}},
})


def _eng():
    eng = store.Engagement(name="w", scope=["10.0.0.0/24"])
    h = store.Host(ip="10.0.0.20", hostnames=["blog.lab.htb"])
    h.services.append(store.Service(port=80, name="http"))
    eng.hosts.append(h)
    return eng


def test_text():
    p = wpscan.parse(TEXT)
    assert p["core"] == "5.8" and p["core_status"] == "insecure"
    assert p["plugins"] == {"mail-masta": {"version": "1.0", "vulns": 2}, "wp-sitemap-page": {"version": "1.6.4", "vulns": 0}}
    assert p["users"] == ["admin", "roger"]
    assert p["combos"] == [("roger", "Fict-lab-7")]
    assert p["listing"] and p["xmlrpc"]


def test_ingest_text():
    eng = _eng()
    assert ingest.detect(TEXT) == "wpscan"
    line = ingest.ingest_text(eng, TEXT, "wp.txt")
    assert "WordPress 5.8" in line and "外掛 2" in line and "新憑證 1" in line
    svc = eng.host("10.0.0.20").service(80)
    assert "plugin mail-masta 1.0 [2 known vulns]" in svc.scripts["wpscan"]
    assert eng.creds[0].valid_on == ["10.0.0.20:wordpress"]
    obs = {o.title: o for o in observe.observe(eng)}
    assert "mail-masta" in obs["WordPress 元件有已知弱點版本"].detail and "core 5.8" in obs["WordPress 元件有已知弱點版本"].detail
    titles = set(obs)
    assert {"WordPress 上傳目錄可列表", "WordPress 元件有已知弱點版本"} <= titles
    assert {"WordPress 上傳目錄可列表", "WordPress 元件有已知弱點版本"} <= set(writeup.REMEDIATION)
    cms = [s for s in advisor.suggest(eng) if s.topic_id == "http-cms"][0]
    assert "2 個外掛" in cms.text


def test_json_validates():
    eng = _eng()
    assert ingest.detect(JSON) == "wpscan"
    ingest.ingest_text(eng, JSON, "wp.json")
    s = eng.host("10.0.0.20").service(80).scripts["wpscan"]
    assert "core 6.1 (latest)" in s and "plugin contact-form-7 5.4 [1 known vulns]" in s
    assert "bad" not in s and "\x1b" not in s
    assert [u["user"] for u in eng.users] == ["editor"]


def test_out_of_scope():
    eng = store.Engagement(name="o", scope=["10.9.9.0/24"])
    assert "不在 scope" in ingest.ingest_text(eng, TEXT, "wp.txt")
    assert not eng.users and not eng.creds


def test_json_url_with_control_chars_is_ignored():
    eng = _eng()
    bad = json.dumps({"target_url": "http://blog.lab.htb\x1b]0;pwn\x07/", "users": {"x": {}}, "version": {"number": "1"}})
    line = ingest.ingest_text(eng, bad, "wp.json")
    assert line == "wpscan:看不出目標網址,未匯入" and not eng.users
