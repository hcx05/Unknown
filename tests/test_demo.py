from foothold import demo
from foothold.cli import main
from foothold.observe import observe
from foothold.store import load


def test_demo_exercises_every_importer(home, capsys):
    assert main(["demo"]) == 0
    eng = load(demo.DEMO_NAME)
    assert eng.host("10.10.10.5").service(80).paths            # web
    assert any(c.source == "netexec" for c in eng.creds)        # nxc
    assert eng.host("10.10.10.5").service(445).scripts           # nmap -oN scripts
    assert observe(eng)                                         # something to observe
    assert any(o.title == "SMB share 可寫" for o in observe(eng))
    assert {"jjones", "sbrown"} <= {u["user"] for u in eng.users}
    assert len(eng.shell) == 3 and eng.questions                # ls -la is not about a target
    assert main(["demo"]) == 1                                  # no silent overwrite
    assert main(["demo", "--force"]) == 0
    for cmd in (["board"], ["next"], ["observe"], ["report"], ["writeup"], ["pivot"], ["hosts"], ["users"], ["cmds"], ["question"], ["show", "10.10.10.5"]):
        assert main(cmd) == 0, cmd


def test_search_covers_users_and_cmds_without_leaking(home, capsys):
    from foothold.search import search
    main(["demo"])
    eng = load(demo.DEMO_NAME)
    assert any(w.startswith("帳號") for w, _ in search(eng, "sbrown"))
    hits = search(eng, "--shares")
    assert hits and all("Pass123" not in t for _, t in hits)
    assert any("Pass123" in t for _, t in search(eng, "--shares", include_secrets=True))
