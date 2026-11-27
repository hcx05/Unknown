"""Metasploit *_login successes (fictional credentials)."""

from foothold import ingest, msf, store

OUT = (
    "[*] 10.0.0.5:445 - 10.0.0.5:445 - Starting SMB login bruteforce\n"
    "[-] 10.0.0.5:445 - 10.0.0.5:445 - Failed: '.\\admin:wrong',\n"
    "[+] 10.0.0.5:445 - 10.0.0.5:445 - Success: '.\\Administrator:Fict1onal!'\n"
    "[+] 10.0.0.6:22 - Success: 'htb-student:Fict2' 'uid=1000(htb-student) gid=1000(htb-student) groups=1000(htb-student)'\n"
    "[+] 10.0.0.7:21 - 10.0.0.7:21 - Login Successful: ftpuser:Fict3\n"
    "[+] 10.9.9.9:22 - Success: 'x:y' ''\n"
    "[*] Scanned 1 of 1 hosts (100% complete)\n"
)


def test_msf_logins():
    rows = msf.parse(OUT)
    assert [(r["user"], r["service"], r["secret"]) for r in rows][:3] == [
        ("Administrator", "smb", "Fict1onal!"), ("htb-student", "ssh", "Fict2"), ("ftpuser", "ftp", "Fict3")]
    eng = store.Engagement(name="m", scope=["10.0.0.0/24"])
    assert ingest.detect(OUT) == "msf-login"
    line = ingest.ingest_text(eng, OUT, "msf.txt")
    assert line == "metasploit login:新憑證 3 ｜ 可用標記 3 ｜ 略過 scope 外 1"
    assert eng.creds[0].valid_on == ["10.0.0.5:smb"]


HYDRA = (
    "Hydra v9.5 (c) 2023 by van Hauser/THC & David Maciejak\n"
    "[DATA] attacking ssh://10.0.0.6:22/\n"
    "[22][ssh] host: 10.0.0.6   login: harry   password: Fict4!\n"
    "[80][http-post-form] host: 10.0.0.8   login: admin   password: Fict5\n"
    "1 of 1 target successfully completed, 2 valid passwords found\n"
)


def test_hydra():
    eng = store.Engagement(name="h", scope=["10.0.0.0/24"])
    assert ingest.detect(HYDRA) == "hydra"
    assert ingest.ingest_text(eng, HYDRA, "hydra.txt") == "hydra:新憑證 2 ｜ 可用標記 2"
    assert {tuple(c.valid_on) for c in eng.creds} == {("10.0.0.6:ssh",), ("10.0.0.8:http",)}
    assert eng.creds[0].source == "hydra"
