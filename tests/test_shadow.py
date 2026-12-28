"""/etc/shadow / unshadow import and crypt potfile linking.

The hashes below were written by chpasswd (-c MD5 / SHA512 / YESCRYPT) on a
throwaway Ubuntu 24.04 lab container for lab-only accounts, then cracked there
with john 1.9 (--format=crypt) and hashcat 6.2.6 (-m 500 / 1800); the pot lines
are those tools' own output.
"""

import os

from foothold import advisor, ingest, potfile, shadow, store
from foothold.cli import main

MD5 = "$1$hVdOn6id$F8LImTCCGa9TZZRZ4H8yX."
SHA512 = ("$6$IJvZWqmAGPUwibOl$xhSwWiJrtUReEcBysWC/lH6mXnsdYVTWXFiBPqL149kl1aZhmQcJMwcGqBqHMVIMEQDHMHm7aZozUBizwx/GN/")
YES = "$y$j9T$taDJdWEOt/tzWED1..i/W/$a6RTtmnovkZxcIvagDFmlVk3E2itY2tFlOq72A9WYfA"

SHADOW = f"""\
root:*:20806:0:99999:7:::
daemon:*:20806:0:99999:7:::
labmd5:{MD5}:20815:0:99999:7:::
lab512:{SHA512}:20815:0:99999:7:::
labyes:{YES}:20815:0:99999:7:::
labsvc:!:20815:0:99999:7:::
oldadm:!{SHA512}:20815:0:99999:7:::
nopass::20815:0:99999:7:::
"""
UNSHADOW = f"""\
root:*:0:0:root:/root:/bin/bash
labmd5:{MD5}:30035:30036:Lab labmd5:/home/labmd5:/bin/bash
lab512:{SHA512}:30037:30038:Lab lab512:/home/lab512:/bin/bash
labyes:{YES}:30038:30039:Lab labyes:/home/labyes:/bin/bash
labsvc:!:30040:30041::/home/labsvc:/usr/sbin/nologin
"""
JOHN_POT = f"{MD5}:sunshine\n{YES}:monkey\n{SHA512}:letmein\n"
HASHCAT_POT = f"{MD5}:sunshine\n{SHA512}:letmein\n"


def _eng():
    return store.Engagement(name="s", scope=["10.0.0.0/24"])


def test_parse_shadow_and_unshadow():
    for text in (SHADOW, UNSHADOW):
        p = shadow.parse(text)
        assert [h["user"] for h in p["hashes"]] == ["labmd5", "lab512", "labyes"]
        assert "labsvc" in p["locked"] and "root" in p["locked"]
    p = shadow.parse(SHADOW)
    assert "oldadm" in p["locked"]          # passwd -l keeps the hash behind '!': not crackable as is
    assert p["empty"] == ["nopass"]


def test_detect_does_not_steal_other_formats():
    assert ingest.detect(SHADOW) == "shadow"
    assert ingest.detect(UNSHADOW) == "shadow"
    assert ingest.detect(JOHN_POT) == "potfile"
    assert ingest.detect(HASHCAT_POT) == "potfile"
    passwd_only = "root:x:0:0:root:/root:/bin/bash\nbob:x:1000:1000::/home/bob:/bin/bash\n"
    assert ingest.detect(passwd_only) != "shadow"
    secretsdump = "Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c1:::\n"
    assert ingest.detect(secretsdump) == "hashdump"


def test_algo_and_crack_hint():
    assert shadow.algo(MD5) == ("md5crypt", "hashcat -m 500")
    assert shadow.algo(SHA512) == ("sha512crypt", "hashcat -m 1800")
    assert shadow.algo("$5$rounds=5000$abcdefgh$xyz") == ("sha256crypt", "hashcat -m 7400")
    assert shadow.algo("$2b$12$" + "a" * 53) == ("bcrypt", "hashcat -m 3200")
    assert shadow.algo(YES) == ("yescrypt", "john --format=crypt")


def test_import_then_john_pot_links_back():
    eng = _eng()
    line = ingest.ingest_text(eng, SHADOW, "shadow_10.0.0.5.txt")
    assert line.startswith("shadow:新雜湊 3(md5crypt 1、sha512crypt 1、yescrypt 1) ｜ 鎖定 4 ｜ 沒有密碼(可直接 su):nopass")
    crypt = [c for c in eng.creds if c.kind == "crypt"]
    assert {c.user for c in crypt} == {"labmd5", "lab512", "labyes"} and crypt[0].source == "shadow (10.0.0.5)"
    gaps = [g for g in advisor.gaps(eng) if "還沒破解" in g]
    assert gaps and "3 個帳號的 shadow 雜湊" in gaps[0] and shadow.NOTE in gaps[0]

    line = ingest.ingest_text(eng, JOHN_POT, "john.pot")
    assert line.startswith("破解結果:新密碼 3")
    pw = {c.user: c.secret for c in eng.creds if c.kind == "password"}
    assert pw == {"labmd5": "sunshine", "labyes": "monkey", "lab512": "letmein"}
    assert not [g for g in advisor.gaps(eng) if "還沒破解" in g]
    # the same import again adds nothing
    assert ingest.ingest_text(eng, JOHN_POT, "john.pot").startswith("破解結果:新密碼 0")


def test_pot_hash_must_match_exactly():
    eng = _eng()
    ingest.ingest_text(eng, SHADOW, "shadow.txt")
    other = SHA512[:-2] + "Ab"                       # crypt hashes are case-sensitive
    st = potfile.merge(eng, potfile.parse(f"{other}:letmein\n{SHA512.lower()}:letmein\n"))
    assert st["new"] == 0 and st["unmatched"] == 2


def test_out_of_scope_source_is_refused():
    eng = _eng()
    assert ingest.ingest_text(eng, SHADOW, "shadow.txt", base_url="ssh://192.168.9.9") == "shadow:192.168.9.9 不在 scope,未匯入"
    assert not eng.creds


def test_export_splits_by_algorithm(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.delenv("FOOTHOLD_HOME", raising=False)
    (tmp_path / "shadow").write_text(SHADOW)
    main(["new", "sh", "--scope", "10.0.0.0/24"])
    main(["import", str(tmp_path / "shadow")])
    capsys.readouterr()
    out = tmp_path / "h"
    assert main(["creds", "--uncracked", "--export", str(out)]) == 0
    printed = capsys.readouterr().out
    assert (out / "crypt-sha512crypt.txt").read_text() == SHA512 + "\n"
    assert (out / "crypt-md5crypt.txt").read_text() == MD5 + "\n"
    assert (out / "crypt-yescrypt.txt").read_text() == YES + "\n"
    assert oct(os.stat(out / "crypt-yescrypt.txt").st_mode & 0o777) == "0o600"
    assert "hashcat -m 1800" in printed and "john --format=crypt" in printed
    main(["creds", "--kind", "crypt"])
    listed = capsys.readouterr().out
    assert "[sha512crypt・hashcat -m 1800]" in listed and SHA512 not in listed   # masked by default


DES = "0omXH./1V/RPE"   # chpasswd -c DES on the same lab container; hashcat -m 1500 pot line below


def test_descrypt_and_odd_salt_chars():
    text = SHADOW + f"labdes:{DES}:20815:0:99999:7:::\nodd:$1$a%b&c$F8LImTCCGa9TZZRZ4H8yX.:20815::::::\n"
    p = shadow.parse(text)
    assert [h["user"] for h in p["hashes"]][-2:] == ["labdes", "odd"]   # crypt(5) allows any printable salt char
    assert shadow.algo(DES) == ("descrypt", "hashcat -m 1500")
    assert not shadow.is_crypt("$6$ab;cd$" + "a" * 86) and not shadow.is_crypt("x")
    eng = _eng()
    ingest.ingest_text(eng, text, "shadow.txt")
    st = potfile.merge(eng, potfile.parse(f"{DES}:qwerty\n"))
    assert st["new"] == 1 and {c.user: c.secret for c in eng.creds if c.kind == "password"} == {"labdes": "qwerty"}


# john 1.9 `john --show --format=crypt` on the same lab files (unshadow and shadow input)
JOHN_SHOW_UNSHADOW = ("labuser:Winter2026!:30034:30035::/home/labuser:/bin/sh\n"
                      "labyes:monkey:30038:30039:Lab labyes:/home/labyes:/bin/bash\n"
                      "\n2 password hashes cracked, 3 left\n")
JOHN_SHOW_SHADOW = ("labuser:Winter2026!:20815:0:99999:7:::\n"
                    "labyes:monkey:20815:0:99999:7:::\n"
                    "\n2 password hashes cracked, 3 left\n")


def test_john_show_both_forms():
    assert shadow.parse_john_show(JOHN_SHOW_UNSHADOW) == [("labuser", "Winter2026!"), ("labyes", "monkey")]
    assert shadow.parse_john_show(JOHN_SHOW_SHADOW) == [("labuser", "Winter2026!"), ("labyes", "monkey")]
    assert ingest.detect(JOHN_SHOW_UNSHADOW) == "john-show" and ingest.detect(JOHN_SHOW_SHADOW) == "john-show"
    assert ingest.detect(SHADOW) == "shadow"             # a shadow file has no summary line
    colon = "svc:pa:ss:w0rd:1001:1001::/home/svc:/bin/sh\n1 password hash cracked, 0 left\n"
    assert shadow.parse_john_show(colon) == [("svc", "pa:ss:w0rd")]


def test_john_show_import_and_ambiguous_root():
    eng = _eng()
    ingest.ingest_text(eng, SHADOW.replace("labyes:", "root2:"), "a.txt")
    line = ingest.ingest_text(eng, JOHN_SHOW_SHADOW, "show.txt")
    assert line.startswith("john --show:新密碼 2(labuser, labyes)")
    assert {c.user: c.secret for c in eng.creds if c.kind == "password"} == {"labuser": "Winter2026!", "labyes": "monkey"}
    # root on two hosts with different hashes: a name alone cannot say which one cracked
    eng2 = _eng()
    ingest.ingest_text(eng2, f"root:{MD5}:20815:0:99999:7:::\n", "shadow_10.0.0.5.txt")
    ingest.ingest_text(eng2, f"root:{SHA512}:20815:0:99999:7:::\n", "shadow_10.0.0.6.txt")
    line = ingest.ingest_text(eng2, "root:toor:20815:0:99999:7:::\n\n1 password hash cracked, 0 left\n", "s.txt")
    assert "對不到是哪一筆:root" in line and "沒解析出任何新資料" not in line
    assert not [c for c in eng2.creds if c.kind == "password"]
