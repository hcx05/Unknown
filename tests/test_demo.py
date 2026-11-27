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
    assert main(["demo"]) == 1                                  # no silent overwrite
    assert main(["demo", "--force"]) == 0
    for cmd in (["board"], ["next"], ["observe"], ["report"], ["writeup"], ["pivot"], ["hosts"]):
        assert main(cmd) == 0, cmd
