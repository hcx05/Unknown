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
