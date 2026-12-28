"""dig axfr import (fictional zone)."""

from foothold import dns, ingest, nmap, observe, store

AXFR = """
; <<>> DiG 9.18.1 <<>> axfr lab.htb @10.0.0.2
;; global options: +cmd
lab.htb.		604800	IN	SOA	lab.htb. root.lab.htb. 2 604800 86400 2419200 604800
lab.htb.		604800	IN	NS	ns.lab.htb.
app.lab.htb.		604800	IN	A	10.0.0.15
internal.lab.htb.	604800	IN	A	10.0.0.16
mail1.lab.htb.		604800	IN	A	10.9.9.201
ns.lab.htb.		604800	IN	A	127.0.0.1
lab.htb.		604800	IN	SOA	lab.htb. root.lab.htb. 2 604800 86400 2419200 604800
;; Query time: 4 msec
;; SERVER: 10.0.0.2#53(10.0.0.2) (TCP)
;; XFR size: 7 records (messages 1, bytes 520)
"""


def test_axfr():
    p = dns.parse(AXFR)
    assert p["server"] == "10.0.0.2" and p["zone"] == "lab.htb" and p["records"] == 7
    eng = store.Engagement(name="d", scope=["10.0.0.0/24"])
    nmap.merge(eng, nmap.parse_normal("Nmap scan report for 10.0.0.2\nPORT STATE SERVICE\n53/tcp open domain\n\n"
                                      "Nmap scan report for 10.0.0.15\nPORT STATE SERVICE\n80/tcp open http\n"))
    assert ingest.detect(AXFR) == "axfr"
    line = ingest.ingest_text(eng, AXFR, "axfr.txt")
    assert "新主機名 1" in line and "10.0.0.16" in line and "scope 外位址 1" in line
    assert "app.lab.htb" in eng.host("10.0.0.15").hostnames and eng.host("10.0.0.16") is None
    obs = [o for o in observe.observe(eng) if o.title == "DNS 允許 zone transfer"]
    assert obs and obs[0].detail == "53/tcp:dig AXFR lab.htb: 7 records (SOA/NS/A …)"   # not "nmap … 有回應"
    assert ingest.detect("; Transfer failed.\n") is None


def test_axfr_non_standard_port():
    """dig -p 5353 的結果掛到 5353/tcp,不另外長出 53/tcp(本機 BIND 9.18 實測的 SERVER 行格式)。"""
    text = AXFR.replace("10.0.0.2#53(10.0.0.2)", "10.0.0.2#5353(10.0.0.2)")
    assert dns.parse(text)["port"] == 5353
    eng = store.Engagement(name="d", scope=["10.0.0.0/24"])
    nmap.merge(eng, nmap.parse_normal("Nmap scan report for 10.0.0.2\nPORT STATE SERVICE\n5353/tcp open domain\n"))
    ingest.ingest_text(eng, text, "axfr.txt")
    h = eng.host("10.0.0.2")
    assert [s.port for s in h.services] == [5353] and "dns-zone-transfer" in h.service(5353).scripts


def test_nmap_zone_transfer_wording_unchanged():
    eng = store.Engagement(name="d", scope=["10.0.0.0/24"])
    h = store.Host(ip="10.0.0.2")
    h.services.append(store.Service(port=53, name="domain", scripts={"dns-zone-transfer": "\nlab.htb SOA ns.lab.htb\nlab.htb NS ns.lab.htb"}))
    eng.hosts.append(h)
    obs = [o for o in observe.observe(eng) if o.title == "DNS 允許 zone transfer"]
    assert obs[0].detail == "53/tcp:nmap dns-zone-transfer 有回應"


GB_DNS = (
    "===============================================================\n"
    "Gobuster v3.6\n"
    "[+] Domain:     inlanefreight.htb\n"
    "===============================================================\n"
    "Found: dev.inlanefreight.htb [10.129.2.5]\n"
    "Found: mail.inlanefreight.htb [10.129.2.9, dead:beef::1]\n"
    "Found: blog.inlanefreight.htb\n"
    "Found: cdn.inlanefreight.htb [203.0.113.7]\n"
)


def test_gobuster_dns():
    eng = store.Engagement(name="g", scope=["10.129.2.0/24"])
    eng.hosts.append(store.Host(ip="10.129.2.5"))
    assert ingest.detect(GB_DNS) == "gobuster-dns"
    line = ingest.ingest_text(eng, GB_DNS, "dns.txt")
    assert "新主機名 1" in line and "blog.inlanefreight.htb" in line
    assert "10.129.2.9" in line and "scope 外位址 1" in line
    assert eng.host("10.129.2.5").hostnames == ["dev.inlanefreight.htb"]
    assert len(eng.hosts) == 1


def test_gobuster_dns_rejects_vhost_lines():
    assert dns.parse_gobuster("Found: blog.academy.htb Status: 200 [Size: 7183]\n")["records"] == 0


DNSENUM = (
    "dnsenum VERSION:1.2.6\n\n"
    "-----   lab.htb   -----\n\n"
    "Host's addresses:\n__________________\n\n\n"
    "Name Servers:\n______________\n\n"
    "ns.lab.htb.                              604800   IN    A        10.0.0.2\n\n"
    "Brute forcing with /opt/wordlists/subdomains.txt:\n"
    "___________________________________________________\n\n"
    "dev.lab.htb.                             604800   IN    A        10.0.0.15\n"
    "mail.lab.htb.                            604800   IN    A        10.0.0.99\n"
    "vpn.lab.htb.                             604800   IN    A        203.0.113.5\n"
)


def test_dnsenum():
    eng = store.Engagement(name="d", scope=["10.0.0.0/24"])
    eng.hosts += [store.Host(ip="10.0.0.2"), store.Host(ip="10.0.0.15")]
    eng.host("10.0.0.2").services.append(store.Service(port=53, name="domain"))
    assert ingest.detect(DNSENUM) == "dnsenum"
    line = ingest.ingest_text(eng, DNSENUM, "dnsenum.txt")
    assert "找到 4 個名稱" in line and "新主機名 2" in line and "10.0.0.99" in line and "scope 外位址 1" in line
    assert eng.host("10.0.0.15").hostnames == ["dev.lab.htb"]
    # no zone-transfer marker from dnsenum
    assert "dns-zone-transfer" not in eng.host("10.0.0.2").service(53).scripts
