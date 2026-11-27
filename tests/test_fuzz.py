"""Every parser must survive arbitrary text: either return data or raise
ValueError (reported to the user), never crash with anything else."""

import random

import pytest

from foothold import bloodhound, dns, e4l, hashdump, ingest, ipmi, ldif, mimikatz, msf, odat, local, nfs, nmap, nuclei, nxc, potfile, responder, roast, shell, smbmap, snmp, sshaudit, users, web, whatweb, wpscan
from foothold.store import Engagement

from .conftest import NMAP_GREP, NMAP_XML

SEEDS = [NMAP_XML, NMAP_GREP, "Nmap scan report for 10.0.0.1\n80/tcp open http\n| x: y\n|_ z",
         "SMB 10.0.0.1 445 DC [+] a\\b:c (Pwn3d!)\nSMB 10.0.0.1 445 DC Share READ,WRITE",
         ": 1700000000:0;nmap 10.0.0.1\n#1700000000\nls", "200 GET 1l 1w 1c http://10.0.0.1/a",
         "/a (Status: 200) [Size: 1]", '{"results": [{"url": "http://10.0.0.1:99999/", "status": "x"}]}',
         "uid=0(root) groups=0(root),998(docker)\nSeDebugPrivilege x Enabled",
         "$krb5tgs$23$*svc$LAB.LOCAL$LAB.LOCAL/svc*$" + "a1" * 8 + "$" + "b2" * 20 + "\n$krb5asrep$23$u@LAB:" + "c3" * 8 + "$" + "d4" * 20]
ALPHABET = "abc ABC 0123456789 .:/\\|()[]{}<>=,;'\"`\t\n-_+*#!$%&?@~^\x00\x1bé中"


def _mutate(rng: random.Random, s: str) -> str:
    chars = list(s)
    for _ in range(rng.randint(1, 40)):
        op = rng.random()
        pos = rng.randint(0, len(chars))
        if op < 0.4:
            chars.insert(pos, rng.choice(ALPHABET))
        elif op < 0.7 and chars:
            del chars[min(pos, len(chars) - 1)]
        elif chars:
            chars[min(pos, len(chars) - 1)] = rng.choice(ALPHABET)
    return "".join(chars)


def _cases():
    rng = random.Random(1234)
    for i in range(400):
        base = SEEDS[i % len(SEEDS)]
        yield _mutate(rng, base) if i % 5 else "".join(rng.choice(ALPHABET) for _ in range(rng.randint(0, 300)))


PARSERS = [
    nmap.parse_normal, nmap.parse_greppable, nxc.parse, users.parse_nxc, users.parse_kerbrute,
    shell.parse, local.parse, ingest.detect, web.parse_ferox, lambda t: web.parse(t, base="http://10.0.0.1"),
    nmap.parse_xml, users.parse_bloodhound, e4l.parse, bloodhound.parse_computers, nuclei.parse,
]


@pytest.mark.parametrize("parser", PARSERS)
def test_parsers_survive_garbage(parser):
    for text in _cases():
        try:
            parser(text)
        except (ValueError, SyntaxError):  # ParseError subclasses SyntaxError
            pass


def test_ingest_survives_garbage():
    for text in _cases():
        eng = Engagement(name="fuzz", scope=["10.0.0.0/24"])
        eng.host("10.0.0.1", create=True)
        try:
            ingest.ingest_text(eng, text, "fuzz.txt", base_url="http://10.0.0.1")
        except (ValueError, SyntaxError):
            pass


LINE_PARSERS = [nxc.parse_policy, nmap.parse_normal, nmap.parse_greppable, nxc.parse, users.parse_nxc, users.parse_kerbrute,
                shell.parse, local.parse, web.parse_ferox, lambda t: web.parse_gobuster(t, "http://10.0.0.1"),
                potfile.parse, responder.parse, hashdump.parse, roast.parse, smbmap.parse, snmp.parse, nfs.parse, dns.parse, ipmi.parse, msf.parse, msf.parse_hydra, dns.parse_gobuster, dns.parse_dnsenum, wpscan.parse, whatweb.parse, smbmap.parse_smbclient, snmp.parse_walk, odat.parse, sshaudit.parse, mimikatz.parse, lambda t: web.parse_gobuster_vhosts(t, "http://10.0.0.1"), web.parse_ffuf_vhosts, roast.parse_tables, users.parse_netuser, users.parse_ridbrute, users.parse_getadusers, users.parse_kerbrute_logins, users.parse_ldapdomaindump, users.parse_smtp_enum, users.parse_rpcclient, users.parse_nxc_tagged, users.parse_nxc_loggedon, ldif.parse]


@pytest.mark.parametrize("parser", LINE_PARSERS)
def test_line_parsers_never_raise(parser):
    """One bad line must not lose the rest of the file."""
    for text in _cases():
        parser(text)


def test_bad_records_are_skipped_not_fatal():
    assert len(nmap.parse_greppable("Host: 10.0.0.1 ()\tPorts: 99x/open/tcp//http///, 22/open/tcp//ssh///\n")[0].services) == 1
    hits = web.parse_ffuf_json('{"results": [{"url": "http://10.0.0.1/a", "status": "x"}, {"url": "http://10.0.0.1/b", "status": 200}]}')
    assert [h.url for h in hits] == ["http://10.0.0.1/b"]


def test_xml_bad_port_skipped():
    xml = ('<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/>'
           '<ports><port protocol="tcp" portid="abc"><state state="open"/></port>'
           '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port></ports></host></nmaprun>')
    assert [s.port for s in nmap.parse_xml(xml)[0].services] == [22]


def test_nmap_merge_strips_escapes():
    from foothold import nmap
    text = ("Nmap scan report for evil\x1b[2J.lab.local (10.0.0.1)\nPORT   STATE SERVICE VERSION\n"
            "80/tcp open  http    nginx\x1b]0;pwned\x07 1.0\n| http-title: hi\x1b[31mred\x07\n")
    eng = Engagement(name="x", scope=["10.0.0.0/24"])
    nmap.merge(eng, nmap.parse_normal(text))
    h = eng.host("10.0.0.1")
    blob = repr(h.hostnames) + h.services[0].product + h.services[0].version + "".join(h.services[0].scripts.values())
    assert "\x1b" not in blob and "\x07" not in blob


def test_web_paths_with_control_chars_skipped():
    from foothold import nmap, web
    eng = Engagement(name="w", scope=["10.0.0.0/24"])
    nmap.merge(eng, nmap.parse_normal("Nmap scan report for 10.0.0.1\nPORT STATE SERVICE\n80/tcp open http\n"))
    st = web.merge(eng, web.parse_ferox("200 GET 1l 1w 1c http://10.0.0.1/ok\n200 GET 1l 1w 1c http://10.0.0.1/a\x1b[2Jb\n"))
    assert st["added"] == 1
