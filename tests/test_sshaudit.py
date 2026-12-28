"""ssh-audit import (fictional host)."""

from foothold import ingest, observe, sshaudit, store, writeup

OUT = (
    "# general\n"
    "(gen) banner: SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.3\n"
    "(gen) software: OpenSSH 8.2p1\n"
    "(gen) compatibility: OpenSSH 7.4+, Dropbear SSH 2018.76+\n\n"
    "# security\n"
    "(cve) CVE-2021-41617                 -- (CVSSv2: 7.0) privilege escalation via supplemental groups\n\n"
    "# key exchange algorithms\n"
    "(kex) curve25519-sha256              -- [info] available since OpenSSH 7.4\n"
    "(kex) diffie-hellman-group1-sha1     -- [fail] removed (in server) since OpenSSH 6.7, unsafe algorithm\n"
    "(kex) ecdh-sha2-nistp256             -- [fail] using weak elliptic curves\n"
    "(mac) hmac-sha1                      -- [warn] using weak hashing algorithm\n"
)


def test_sshaudit():
    eng = store.Engagement(name="s", scope=["10.0.0.0/24"])
    h = store.Host(ip="10.0.0.70")
    h.services.append(store.Service(port=22, name="ssh"))
    eng.hosts.append(h)
    p = sshaudit.parse(OUT)
    assert p["fail"] == ["kex diffie-hellman-group1-sha1", "kex ecdh-sha2-nistp256"] and p["cves"] == ["CVE-2021-41617"]
    assert ingest.detect(OUT) == "ssh-audit"
    line = ingest.ingest_text(eng, OUT, "ssh-audit_10.0.0.70.txt")
    assert line == "ssh-audit:10.0.0.70 OpenSSH 8.2p1 ｜ 不安全演算法 2 ｜ CVE 1"
    obs = {o.title: o for o in observe.observe(eng)}
    assert "diffie-hellman-group1-sha1" in obs["SSH 支援不安全的演算法"].detail
    assert "SSH 支援不安全的演算法" in writeup.REMEDIATION


def _eng_with_ssh_on(port):
    eng = store.Engagement(name="s", scope=["10.0.0.0/24"])
    h = store.Host(ip="10.0.0.70")
    h.services.append(store.Service(port=port, name="ssh"))
    eng.hosts.append(h)
    return eng


def test_url_port_used_when_output_has_no_target_line():
    """ssh-audit 3.1 實際的一般輸出沒有 target 行；`--url ssh://IP:2222` 的埠要用上，不能另外長出 22/tcp。"""
    eng = _eng_with_ssh_on(2222)
    ingest.ingest_text(eng, OUT, "audit.txt", base_url="ssh://10.0.0.70:2222")
    h = eng.host("10.0.0.70")
    assert [s.port for s in h.services] == [2222]
    assert "failing algorithms" in h.service(2222).scripts["ssh-audit"]


def test_target_line_in_output_wins_over_url():
    eng = _eng_with_ssh_on(2200)
    out = "(gen) target: 10.0.0.70:2200\n" + OUT
    ingest.ingest_text(eng, out, "audit.txt", base_url="ssh://10.0.0.70:2222")
    assert [s.port for s in eng.host("10.0.0.70").services] == [2200]


def test_url_without_port_keeps_22():
    eng = _eng_with_ssh_on(22)
    ingest.ingest_text(eng, OUT, "audit.txt", base_url="ssh://10.0.0.70")
    assert [s.port for s in eng.host("10.0.0.70").services] == [22]


def test_port_from():
    from foothold import smbmap
    assert smbmap.port_from("ssh://10.0.0.5:2222") == 2222
    assert smbmap.port_from("10.0.0.5:2222") == 2222
    assert smbmap.port_from("ssh://[dead::beef]:2222") == 2222
    assert smbmap.port_from("ssh://10.0.0.5") is None
    assert smbmap.port_from("ssh://dead::beef") is None
    assert smbmap.port_from("ssh://10.0.0.5:0") is None
    assert smbmap.port_from(None) is None
