from foothold import ingest, nmap
from foothold.observe import observe
from foothold.store import Engagement

NORMAL = """\
# Nmap 7.94 scan initiated as: nmap -sC -sV -oN scan.nmap 10.10.10.5
Nmap scan report for dc01.inlanefreight.local (10.10.10.5)
Host is up (0.020s latency).
Not shown: 995 closed tcp ports (reset)
PORT     STATE SERVICE       VERSION
21/tcp   open  ftp           vsftpd 3.0.3
| ftp-anon: Anonymous FTP login allowed (FTP code 230)
|_-rw-r--r--    1 0        0              33 Nov 20 10:00 note.txt
80/tcp   open  http          nginx 1.18.0
|_http-title: Did not follow redirect to http://blog.inlanefreight.local/
88/tcp   open  kerberos-sec  Microsoft Windows Kerberos
443/tcp  open  ssl/http      Apache httpd 2.4.41
| ssl-cert: Subject: commonName=web.inlanefreight.local
| Subject Alternative Name: DNS:web.inlanefreight.local, DNS:dev.inlanefreight.local
| Not valid before: 2026-01-01T00:00:00
|_Not valid after:  2027-01-01T00:00:00
445/tcp  open  microsoft-ds?
Service Info: OS: Windows; CPE: cpe:/o:microsoft:windows

Host script results:
| smb2-security-mode:
|   3:1:1:
|_    Message signing enabled but not required
| smb-os-discovery:
|   OS: Windows Server 2019
|_  Domain name: inlanefreight.local

Nmap scan report for 10.10.10.6
Host is up.
PORT   STATE SERVICE VERSION
22/tcp open  ssh     OpenSSH 8.2p1 Ubuntu
"""


def test_parse_normal():
    hosts = nmap.parse_normal(NORMAL)
    assert [h.ip for h in hosts] == ["10.10.10.5", "10.10.10.6"]
    h = hosts[0]
    assert h.hostnames == ["dc01.inlanefreight.local"]
    assert h.os == "Windows"
    assert {s.port for s in h.services} == {21, 80, 88, 443, 445}
    assert h.service(443).name == "https"
    assert h.service(21).product == "vsftpd 3.0.3"
    assert "Anonymous FTP login allowed" in h.service(21).scripts["ftp-anon"]
    assert "dev.inlanefreight.local" in h.service(443).scripts["ssl-cert"]
    assert "not required" in h.service(445).scripts["smb2-security-mode"]
    assert "Domain name: inlanefreight.local" in h.service(445).scripts["smb-os-discovery"]


def test_normal_feeds_observe_and_ingest():
    eng = Engagement(name="x", scope=["10.10.10.0/24"])
    assert ingest.detect(NORMAL) == "nmap"
    ingest.ingest_text(eng, NORMAL, "scan.nmap")
    titles = {o.title for o in observe(eng)}
    assert "SMB 簽章未強制" in titles and "FTP 允許匿名登入" in titles
    assert any("dev.inlanefreight.local" in t for t in titles)
    assert any("inlanefreight.local" in t and "網域" in t for t in titles)


# 同一次 nmap -oA 的三種輸出（照 nmap 7.94 實際產生的格式，IP 改成實驗網段）
OA_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap">
  <host><status state="up"/><address addr="10.10.10.7" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="21"><state state="open"/>
        <service name="ftp" product="vsftpd" version="3.0.3" ostype="Unix"/></port>
      <port protocol="tcp" portid="22"><state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.9p1 Ubuntu 3ubuntu0.10"
                 extrainfo="Ubuntu Linux; protocol 2.0"/></port>
      <port protocol="tcp" portid="8080"><state state="open"/>
        <service name="http" product="SimpleHTTPServer" version="0.6" extrainfo="Python 3.13.18"/></port>
    </ports></host>
</nmaprun>
"""
OA_NORMAL = """\
Nmap scan report for 10.10.10.7
Host is up (0.000053s latency).
PORT     STATE SERVICE VERSION
21/tcp   open  ftp     vsftpd 3.0.3
22/tcp   open  ssh     OpenSSH 8.9p1 Ubuntu 3ubuntu0.10 (Ubuntu Linux; protocol 2.0)
8080/tcp open  http    SimpleHTTPServer 0.6 (Python 3.13.18)
"""
OA_GREP = (
    "Host: 10.10.10.7 ()\tPorts: 21/open/tcp//ftp//vsftpd 3.0.3/, "
    "22/open/tcp//ssh//OpenSSH 8.9p1 Ubuntu 3ubuntu0.10 (Ubuntu Linux; protocol 2.0)/, "
    "8080/open/tcp//http//SimpleHTTPServer 0.6 (Python 3.13.18)/\n"
)


def _labels(eng):
    return {s.port: s.label() for s in eng.host("10.10.10.7").services}


def test_oA_outputs_in_any_order_keep_structured_version():
    """-oA 的三種檔不論匯入順序，-oX 拆好的 product/version 不會被文字欄位疊成「vsftpd 3.0.3 3.0.3」。"""
    import itertools
    parse = {"xml": nmap.parse_xml, "normal": nmap.parse_normal, "grep": nmap.parse_greppable}
    text = {"xml": OA_XML, "normal": OA_NORMAL, "grep": OA_GREP}
    want = {21: "ftp vsftpd 3.0.3",
            22: "ssh OpenSSH 8.9p1 Ubuntu 3ubuntu0.10 Ubuntu Linux; protocol 2.0",
            8080: "http SimpleHTTPServer 0.6 Python 3.13.18"}
    for order in itertools.permutations(parse):
        eng = Engagement(name="x", scope=["10.10.10.0/24"])
        for k in order:
            nmap.merge(eng, parse[k](text[k]))
        assert _labels(eng) == want, order


def test_text_only_import_still_shows_version():
    """只匯入文字格式時，整個 VERSION 欄照樣保留在 product。"""
    eng = Engagement(name="x", scope=["10.10.10.0/24"])
    nmap.merge(eng, nmap.parse_normal(OA_NORMAL))
    assert eng.host("10.10.10.7").service(21).label() == "ftp vsftpd 3.0.3"


def test_newer_text_version_still_updates():
    """文字格式回報的是不同的版本（服務升級後重掃），會更新，而且不留下舊的 version。"""
    eng = Engagement(name="x", scope=["10.10.10.0/24"])
    nmap.merge(eng, nmap.parse_xml(OA_XML))
    nmap.merge(eng, nmap.parse_normal(OA_NORMAL.replace("vsftpd 3.0.3", "vsftpd 3.0.5")))
    assert eng.host("10.10.10.7").service(21).label() == "ftp vsftpd 3.0.5"


def test_reimport_counts_no_updates():
    """同一份輸出再匯入一次，「更新」是 0；之前腳本輸出相同也會被算成更新，和「沒有新資料」的提示互相矛盾。"""
    eng = Engagement(name="x", scope=["10.10.10.0/24"])
    nmap.merge(eng, nmap.parse_normal(NORMAL))
    assert nmap.merge(eng, nmap.parse_normal(NORMAL))["services_updated"] == 0
    assert nmap.merge(eng, nmap.parse_normal(NORMAL.replace("Domain name: inlanefreight.local",
                                                            "Domain name: corp.local")))["services_updated"] == 1
