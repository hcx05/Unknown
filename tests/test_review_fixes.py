"""Regression tests for defects found in an independent review (all data fictional)."""

import io
import tarfile

from foothold import analysis, ingest, manage, mdsafe, nmap, potfile, report, search, smbmap, store, summary
from foothold.store import Credential, Engagement


def _eng(scope=("10.0.0.0/24",), domain=""):
    e = Engagement(name="t", scope=list(scope))
    e.domain = domain
    return e


def test_potfile_strips_terminal_escapes():
    line = "$krb5asrep$23$jjones@LAB\x1b]0;X\x07\x1b[2J:" + "a1" * 8 + "$" + "b2" * 18 + ":Summer2024\n"
    hexed = "$krb5tgs$23$*svc$LAB$LAB/svc*$aa$bb:$HEX[1b5b324a50617373]\n"
    rows = potfile.parse(line + hexed)
    assert all("\x1b" not in "".join(r) for r in rows)
    assert "\x1b" not in report.mask("\x1b[2JPass") and "\x9b" not in report.mask("\x9bPass")


def test_markdown_cannot_inject_links_or_images():
    out = mdsafe.cell("![x](http://203.0.113.9/b.png) [c](javascript:x) `t`")
    assert "![x](" not in out and "[c](" not in out and "`t`" not in out


def test_nmap_rejects_non_ip_addresses_and_markup_hostnames():
    eng = _eng(scope=("*.htb", "10.0.0.0/24"))
    xml = ('<?xml version="1.0"?><nmaprun><host><status state="up"/>'
           '<address addr="../../evil host.htb" addrtype="ipv4"/><ports><port protocol="tcp" portid="80">'
           '<state state="open"/><service name="http"/></port></ports></host></nmaprun>')
    st = nmap.merge(eng, nmap.parse_xml(xml))
    assert st["bad_address"] == 1 and not eng.hosts
    normal = "Nmap scan report for ![x](http://203.0.113.9/b.png) (10.0.0.5)\nPORT STATE SERVICE\n80/tcp open http\n"
    nmap.merge(eng, nmap.parse_normal(normal))
    assert eng.host("10.0.0.5").hostnames == []


def test_ipv6_valid_on_counts_as_owned():
    eng = _eng(scope=("dead:beef::/64",))
    text = ("SMB         dead:beef::5    445    DC01   [+] lab.local\\bob:Passw0rd! (Pwn3d!)\n"
            "WINRM       dead:beef::6    5985   WS01   [+] lab.local\\bob:Passw0rd!\n")
    ingest.ingest_text(eng, text, "nxc.log")
    assert "已拿下 2" in summary.headline(eng)
    assert analysis.multi_host_creds(eng)
    assert smbmap.target_from("ssh://[dead::beef]:22") == "dead::beef"
    assert smbmap.target_from("smb://10.0.0.5:445") == "10.0.0.5"


def test_local_admin_does_not_mean_domain_owned():
    eng = _eng(domain="lab.local")
    eng.users.append({"user": "Administrator", "tags": ["admincount"], "source": "bh"})
    eng.creds.append(Credential(id=1, user="Administrator", secret="LocalPass1", domain="WS01", valid_on=["10.0.0.20:smb"]))
    assert not summary.domain_owned(eng)
    eng.creds.append(Credential(id=2, user="administrator", secret="DomPass1", domain="LAB", valid_on=["10.0.0.5:smb"]))
    assert summary.domain_owned(eng)


def test_same_account_two_spellings_is_not_reuse():
    eng = _eng(domain="inlanefreight.local")
    eng.creds += [Credential(id=1, user="bob", secret="Welcome1", domain="inlanefreight.local"),
                  Credential(id=2, user="bob", secret="Welcome1", domain="INLANEFREIGHT")]
    assert analysis.shared_secrets(eng) == []


def test_command_masking_covers_flags_and_password_options():
    eng = _eng()
    eng.flags["root"] = "HTB{s3cret_flag_value}"
    for cmd, secret in (("curl -d answer=HTB{s3cret_flag_value} http://10.0.0.5/", "s3cret_flag"),
                        ("sshpass -p NotRecorded1 ssh dev@10.0.0.5", "NotRecorded1"),
                        ("nxc smb 10.0.0.5 -u a -H 'aabbccddeeff00112233445566778899'", "bccddeeff0011"),
                        ("xfreerdp /v:10.0.0.5 /u:a /p:Winter2024", "Winter2024"),
                        ("tool --password=Hunter22 x", "Hunter22")):
        assert secret not in report.mask_cmd(eng, cmd), cmd
    assert report.mask_cmd(eng, "nmap -p 22,80 10.0.0.5") == "nmap -p 22,80 10.0.0.5"
    eng.shell.append({"at": "2026-11-28T00:00:00", "host": "", "cmd": "curl -d answer=HTB{s3cret_flag_value} x"})
    assert not search.search(eng, "s3cret")


def test_search_masks_snmp_communities():
    eng = _eng()
    ingest.ingest_text(eng, "Nmap scan report for 10.0.0.5\nPORT STATE SERVICE\n22/tcp open ssh\n", "a.nmap")
    ingest.ingest_text(eng, "10.0.0.5 [backupR3adOnly] Linux box\n", "snmp.txt")
    assert not search.search(eng, "backupR3adOnly")


def test_save_survives_lone_surrogate(tmp_path):
    eng = _eng()
    eng.platform = "x \ud800 y"
    store.save(eng, tmp_path)
    assert "y" in store.load("t", tmp_path).platform


def test_ldapdomaindump_domain_hint_is_fast_and_correct():
    import time
    slow = '[{"attributes": {}, "dn": "' + "DC=a," * 20000 + 'X"}]'
    t = time.time()
    ingest.domain_hint("ldapdomaindump", slow)
    assert time.time() - t < 1
    ok = '[{"dn": "CN=bob,CN=Users,DC=inlanefreight,DC=local"}]'
    assert ingest.domain_hint("ldapdomaindump", ok) == "inlanefreight.local"


def test_unarchive_refuses_non_engagement_tarballs(tmp_path):
    for top, name in ((".current", ".current"), ("Demo", "Demo/engagement.json")):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            data = b"{}"
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        p = tmp_path / f"{top.strip('.')}.tar.gz"
        p.write_bytes(buf.getvalue())
        try:
            manage.unarchive(p, tmp_path / "root")
            raise AssertionError("should refuse")
        except ValueError:
            pass
