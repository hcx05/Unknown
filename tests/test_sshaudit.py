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
