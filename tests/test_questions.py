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
