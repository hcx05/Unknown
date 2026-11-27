from foothold import nxc, observe, store
from foothold.cli import main

LOG = """\
SMB         10.0.0.5        445    DC01             [*] Windows Server 2019 x64 (name:DC01) (domain:lab.local) (signing:True) (SMBv1:False)
SMB         10.0.0.5        445    DC01             [+] lab.local\\:
SMB         10.0.0.5        445    DC01             [*] Enumerated shares
SMB         10.0.0.5        445    DC01             Share           Permissions     Remark
SMB         10.0.0.5        445    DC01             -----           -----------     ------
SMB         10.0.0.5        445    DC01             ADMIN$                          Remote Admin
SMB         10.0.0.5        445    DC01             IPC$            READ            Remote IPC
SMB         10.0.0.5        445    DC01             Public Docs     READ            Team files
SMB         10.0.0.5        445    DC01             [+] lab.local\\jdoe:Summer2024!
SMB         10.0.0.5        445    DC01             [*] Enumerated shares
SMB         10.0.0.5        445    DC01             Share           Permissions     Remark
SMB         10.0.0.5        445    DC01             Dev             READ,WRITE
SMB         10.0.0.5        445    DC01             SYSVOL          READ            Logon server share
SMB         10.9.9.9        445    OTHER            Loot            READ,WRITE
SMB         10.0.0.5        445    DC01             Evil|Share\x1b[31m  READ
"""


def test_shares_parsed_and_attributed(home):
    main(["new", "Shares", "--scope", "10.0.0.0/24"])
    eng = store.load("Shares")
    st = nxc.merge(eng, nxc.parse(LOG))
    svc = eng.host("10.0.0.5").service(445)
    got = nxc.shares(svc)
    assert ("Public Docs", "READ", "(匿名)") in got
    assert ("IPC$", "READ", "(匿名)") in got
    assert ("Dev", "READ,WRITE", "jdoe") in got
    assert ("SYSVOL", "READ", "jdoe") in got
    assert not any(n == "ADMIN$" for n, _, _ in got)          # no permission -> not stored
    assert eng.host("10.9.9.9") is None                       # out of scope
    assert st["shares"] == len(got)
    # re-import is idempotent
    nxc.merge(eng, nxc.parse(LOG))
    assert nxc.shares(eng.host("10.0.0.5").service(445)) == got

    titles = {o.title: o for o in observe.observe(eng)}
    assert "Dev(jdoe)" in titles["SMB share 可寫"].detail
    anon = titles["SMB 匿名可讀 share"].detail
    assert "Public Docs" in anon and "IPC$" not in anon


def test_share_name_with_markup_is_kept_as_text(home):
    from foothold import report
    main(["new", "S2", "--scope", "10.0.0.0/24"])
    eng = store.load("S2")
    nxc.merge(eng, nxc.parse(LOG))
    names = [n for n, _, _ in nxc.shares(eng.host("10.0.0.5").service(445))]
    assert "Evil|Share" in names                     # ANSI stripped, stored as plain text
    store.save(eng)
    assert main(["observe", "--accept", "all"]) == 0
    md = report.render(store.load("S2"))
    assert "Evil|Share" not in md.replace("Evil\\|Share", "")   # pipe escaped wherever it appears


def test_show_lists_shares(home, tmp_path, capsys):
    main(["new", "S3", "--scope", "10.0.0.0/24"])
    f = tmp_path / "nxc.txt"; f.write_text(LOG)
    assert main(["import", str(f)]) == 0
    capsys.readouterr()
    main(["show", "10.0.0.5"])
    out = capsys.readouterr().out
    assert "share Dev" in out and "jdoe" in out and "[nxc-shares]" not in out


def test_next_mentions_imported_shares_and_tags_once(home):
    from foothold import advisor
    main(["new", "S4", "--scope", "10.0.0.0/24"])
    eng = store.load("S4")
    nxc.merge(eng, nxc.parse(LOG))
    eng.questions = ["Q1 哪個 share 可寫?"]
    sug = [s for s in advisor.suggest(eng, include_blocked=True) if s.host == "10.0.0.5"]
    assert any("已匯入" in s.text and s.topic_id == "smb-shares" for s in sug)
    assert sum("〔題目" in s.text for s in sug) == 1


def test_user_description_with_read_is_not_a_share(home):
    log = (
        "SMB 10.0.0.5 445 DC01 [+] lab.local\\jjones:x\n"
        "SMB 10.0.0.5 445 DC01 -Username-   -Last PW Set-   -BadPW- -Description-\n"
        "SMB 10.0.0.5 445 DC01 svc_ro       2026-01-01 10:00:00 0   READ only account\n"
        "SMB 10.0.0.5 445 DC01 Lonely READ\n"
    )
    assert not [r for r in nxc.parse(log) if r["mark"] == "S"]
