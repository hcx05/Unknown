from foothold import store, writeup
from foothold.cli import main


def test_questions_flow(home, capsys):
    main(["new", "Academy", "--scope", "10.0.0.0/24", "--platform", "HTB Academy"])
    assert main(["question", "add", "q1 使用者數", "q2 Amber 的密碼", "q3 flag"]) == 0
    main(["question", "add", "q1 使用者數"])            # no duplicates
    assert len(store.load("Academy").questions) == 3
    main(["flag", "q2 Amber 的密碼", "teddybear"])
    capsys.readouterr()
    main(["question"])
    out = capsys.readouterr().out
    assert "題目 1/3" in out and "✓ q2" in out and "teddybear" not in out
    main(["board"])
    assert "題目 1/3" in capsys.readouterr().out
    md = writeup.render(store.load("Academy"))
    rows = [l for l in md.splitlines() if l.startswith("| q")]
    assert [r.split("|")[1].strip() for r in rows] == ["q1 使用者數", "q2 Amber 的密碼", "q3 flag"]  # registered order
    assert "未作答" in rows[0] and "t•••••••r" in rows[1] and "teddybear" not in md
    main(["question", "rm", "q3 flag"])
    assert store.load("Academy").questions == ["q1 使用者數", "q2 Amber 的密碼"]


def test_questions_in_outputs(home, tmp_path, capsys):
    from foothold import html_report, obsidian, report
    main(["new", "Acad2", "--scope", "10.0.0.0/24"])
    main(["question", "add", "q1", "q2"])
    main(["flag", "q1", "secretanswer"])
    main(["flag", "root", "HTB{x}"])
    eng = store.load("Acad2")
    assert eng.answers() == [("q1", "secretanswer"), ("q2", None), ("root", "HTB{x}")]
    md = report.render(eng)
    assert "題目與 Flags(2/3)" in md and "(未作答)" in md and "secretanswer" not in md
    h = html_report.render(eng)
    assert "(未作答)" in h and "secretanswer" not in h
    obsidian.export(eng, tmp_path / "vault")
    readme = "".join(p.read_text() for p in (tmp_path / "vault").rglob("*.md"))
    assert "- [ ] **q2**" in readme and "- [x] **q1**" in readme
    capsys.readouterr()
    main(["stats"])
    out = capsys.readouterr().out
    assert "題目 1/2" in out


def test_next_prioritises_services_named_in_questions(home):
    from foothold import advisor
    from foothold.store import Service
    main(["new", "Acad3", "--scope", "10.0.0.0/24"])
    eng = store.load("Acad3")
    h = eng.host("10.0.0.5", create=True)
    h.services += [Service(port=80, name="http"), Service(port=2049, name="nfs")]
    base = advisor.suggest(eng)
    assert base[0].service.endswith("HTTP/HTTPS")              # http outranks nfs by default
    eng.questions = ["Q1 What is the name of the NFS export?", "Q2 web title"]
    eng.flags["Q2 web title"] = "done"                          # answered -> no boost
    ranked = advisor.suggest(eng)
    assert "NFS" in ranked[0].service and "題目:Q1" in ranked[0].text
    assert not any("題目:Q2" in s.text for s in ranked)


def test_question_words_need_word_start():
    from foothold import advisor
    from foothold.store import Engagement
    eng = Engagement(name="x", questions=["What amount of users exist?", "列出 SMB 共享名稱", "Which SPN?"])
    f = advisor.question_focus(eng)
    assert "nfs" not in f and "smb" in f and "kerberos" in f


PASTE = """Questions
Answer the question(s) below to complete this Section and earn cubes!

Target(s): Click here to spawn the target system!

+ 1 Enumerate the server carefully and find the flag.txt file. Submit the contents of this file as the answer.
Submit your answer here...
Submit
Hint
+ 1 Which version of the FTP server is running on the target system? Submit the entire banner as the answer.
Submit your answer here...
Submit
"""


def test_question_import_and_short_labels(home, tmp_path, capsys):
    from foothold import store
    from foothold.cli import main, parse_questions
    assert len(parse_questions(PASTE)) == 2
    assert parse_questions("first?\nSubmit\nsecond?\n") == ["first?", "second?"]
    main(["new", "QI", "--scope", "10.0.0.0/24"])
    f = tmp_path / "q.txt"
    f.write_text(PASTE)
    main(["question", "import", str(f)])
    eng = store.load("QI")
    assert len(eng.questions) == 2 and eng.questions[0].startswith("Q1 Enumerate the server") and eng.questions[0].endswith("…")
    main(["question", "import", str(f)])  # idempotent
    assert len(store.load("QI").questions) == 2
    main(["flag", "q2", "vsFTPd 3.0.3"])
    eng = store.load("QI")
    assert eng.flags[eng.questions[1]] == "vsFTPd 3.0.3"


def test_question_focus_new_services():
    from foothold import advisor, store
    eng = store.Engagement(name="f", questions=["Q1 What is in the admin's IMAP inbox?", "Q2 Which rsync module is open?",
                                                "Q3 Find the IPMI hash", "Q4 Telnet banner"])
    focus = advisor.question_focus(eng)
    assert {"mail", "rsync", "ipmi", "telnet"} <= set(focus)


def test_question_import_target_hint(home, tmp_path, capsys):
    from foothold.cli import main
    main(["new", "QT", "--scope", "10.129.42.0/24"])
    f = tmp_path / "q.txt"
    f.write_text("Target(s): 10.129.42.195 (ACADEMY-LAB)\n+ 1 What is the flag?\n")
    capsys.readouterr()
    main(["question", "import", str(f)])
    assert "scope add" not in capsys.readouterr().out
    f.write_text("Target(s): 10.129.99.9 (ACADEMY-LAB)\n+ 1 Another?\n")
    main(["question", "import", str(f)])
    assert "foothold scope add 10.129.99.9" in capsys.readouterr().out
