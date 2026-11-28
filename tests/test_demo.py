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


def test_demo_has_local_and_roast():
    from foothold import demo
    from foothold.responder import uncracked
    eng = demo.build()
    h = eng.host("10.10.10.6")
    keys = {x["key"] for x in h.local}
    assert "group:docker" in keys and "suid:/opt/backup/run-backup" in keys
    assert "svc_sql" not in uncracked(eng)  # svc_sql already has a password in the demo
    assert any(c.kind == "krb5tgs" for c in eng.creds)


def test_demo_cms_step_points_at_wordpress_note():
    from foothold import advisor, demo
    eng = demo.build()
    cms = [s for s in advisor.suggest(eng, host_ip="10.10.10.5") if s.topic_id == "http-cms" and s.service.startswith("80/")]
    assert cms and cms[0].note == "02-Web/CMS/WordPress.md"


def test_demo_showcases_password_reuse():
    from foothold import analysis, demo
    eng = demo.build()
    shared = analysis.shared_secrets(eng)
    assert any(g["count"] >= 2 for g in shared)  # svc_sql / svc_backup share a password
    multi = analysis.multi_host_creds(eng)
    assert any(len(m["hosts"]) >= 2 for m in multi)  # svc_sql valid on two hosts


def test_demo_has_privileged_account_highlighted():
    from foothold import brief, demo
    eng = demo.build()
    svc = next(u for u in eng.users if u["user"] == "svc_sql")
    assert "admincount" in svc["tags"] and "spn" in svc["tags"]
    assert "特權帳號(admincount,高價值目標):svc_sql" in brief.render(eng)
