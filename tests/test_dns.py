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
    assert any(o.title == "DNS 允許 zone transfer" for o in observe.observe(eng))
    assert ingest.detect("; Transfer failed.\n") is None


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
