import pytest

from foothold import nmap
from foothold.advisor import gaps, suggest
from foothold.store import Credential, Engagement

from .conftest import NMAP_GREP, NMAP_XML


def test_parse_xml_basic():
    hosts = nmap.parse_xml(NMAP_XML)
    assert len(hosts) == 1  # the 'down' host is dropped
    h = hosts[0]
    assert h.ip == "10.10.10.5"
    assert "dc01.inlanefreight.local" in h.hostnames
    assert {s.port for s in h.services} == {80, 88, 445}
    smb = h.service(445)
    assert smb.product == "Samba"
    assert "smb-os-discovery" in smb.scripts


def test_parse_greppable():
    hosts = nmap.parse_greppable(NMAP_GREP)
    assert hosts[0].ip == "10.10.10.5"
    assert {s.port for s in hosts[0].services} == {22, 445}


def test_xml_entity_rejected():
    bad = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><nmaprun></nmaprun>'
    with pytest.raises(ValueError):
        nmap.parse_xml(bad)


def test_merge_respects_scope():
    eng = Engagement(name="x", scope=["10.10.10.0/24"])
    hosts = nmap.parse_xml(NMAP_XML)
    # inject an out-of-scope host
    from foothold.store import Host
    hosts.append(Host(ip="192.168.1.1"))
    stats = nmap.merge(eng, hosts)
    assert stats["hosts_new"] == 1
    assert "192.168.1.1" in stats["out_of_scope"]
    assert eng.host("192.168.1.1") is None


def test_merge_updates_not_duplicates():
    eng = Engagement(name="x", scope=["10.10.10.0/24"])
    nmap.merge(eng, nmap.parse_xml(NMAP_XML))
    before = len(eng.host("10.10.10.5").services)
    nmap.merge(eng, nmap.parse_xml(NMAP_XML))
    assert len(eng.host("10.10.10.5").services) == before


def test_suggest_blocks_auth_without_creds():
    eng = Engagement(name="x", scope=["10.10.10.0/24"])
    nmap.merge(eng, nmap.parse_xml(NMAP_XML))
    ids = {s.topic_id for s in suggest(eng)}
    assert "smb-shares" in ids           # enum, always available
    assert "smb-auth" not in ids         # needs creds
    assert "krb-asrep" not in ids        # needs domain


def test_suggest_unlocks_with_creds_and_domain():
    eng = Engagement(name="x", scope=["10.10.10.0/24"], domain="inlanefreight.local")
    nmap.merge(eng, nmap.parse_xml(NMAP_XML))
    eng.add_cred(Credential(user="u", secret="p"))
    ids = {s.topic_id for s in suggest(eng)}
    assert "smb-auth" in ids
    assert "krb-asrep" in ids


def test_done_hides_suggestion():
    eng = Engagement(name="x", scope=["10.10.10.0/24"])
    nmap.merge(eng, nmap.parse_xml(NMAP_XML))
    assert any(s.topic_id == "smb-shares" for s in suggest(eng))
    eng.done["10.10.10.5|445/tcp|smb-shares"] = "now"
    assert not any(s.topic_id == "smb-shares" for s in suggest(eng))


def test_gaps_flag_domain_needed():
    eng = Engagement(name="x", scope=["10.10.10.0/24"])
    nmap.merge(eng, nmap.parse_xml(NMAP_XML))
    joined = " ".join(gaps(eng))
    assert "網域" in joined  # AD ports present but no domain set


def test_suggestions_point_to_notes():
    eng = Engagement(name="x", scope=["10.10.10.0/24"])
    nmap.merge(eng, nmap.parse_xml(NMAP_XML))
    smb = next(s for s in suggest(eng) if s.topic_id == "smb-shares")
    assert smb.note == "03-Services/SMB.md"


def test_topic_note_overrides_playbook_note():
    eng = Engagement(name="x", scope=["10.10.10.0/24"])
    nmap.merge(eng, nmap.parse_xml(NMAP_XML))
    vhost = next(s for s in suggest(eng) if s.topic_id == "http-vhost")
    assert vhost.note == "02-Web/Fundamentals/Virtual-Hosts.md"


def test_empty_scope_imports_nothing():
    eng = Engagement(name="x")
    st = nmap.merge(eng, nmap.parse_xml(NMAP_XML))
    assert eng.hosts == [] and st["out_of_scope"] == ["10.10.10.5"]


def test_no_suggestions_for_hosts_removed_from_scope():
    eng = Engagement(name="x", scope=["10.10.10.0/24"])
    nmap.merge(eng, nmap.parse_xml(NMAP_XML))
    assert suggest(eng)
    eng.scope = ["10.20.0.0/24"]
    assert suggest(eng) == []
