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
