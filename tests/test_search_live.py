from foothold import nmap
from foothold.cli import main
from foothold.search import search
from foothold.store import Credential, Engagement, Finding

from .conftest import NMAP_XML


def _eng():
    eng = Engagement(name="s", scope=["10.10.10.0/24"])
    nmap.merge(eng, nmap.parse_xml(NMAP_XML))
    eng.add_cred(Credential(user="svc_sql", secret="Samba123"))
    eng.add_finding(Finding(title="Samba share readable"))
    eng.flags["user"] = "HTB{samba}"
    return eng


def test_search_finds_across_fields_and_hides_secrets():
    hits = search(_eng(), "samba")
    wheres = [w for w, _ in hits]
    assert any(w.startswith("10.10.10.5 445/tcp") for w in wheres)
    assert any(w.startswith("finding #1") for w in wheres)
    assert not any("內容" in w or w.startswith("flag user") for w in wheres)
    with_secrets = [w for w, _ in search(_eng(), "samba", include_secrets=True)]
    assert "cred #1 內容" in with_secrets and "flag user" in with_secrets


def test_search_cli_exit_codes(home, capsys):
    main(["new", "Q", "--scope", "10.0.0.0/24"])
    assert main(["search", "nothing-here"]) == 1
    assert main(["search", "engagement"]) == 0  # timeline "engagement 建立"


def test_board_live_frames(home, capsys):
    main(["new", "L", "--scope", "10.0.0.0/24"])
    capsys.readouterr()
    assert main(["board", "--live", "--interval", "0.01", "--frames", "2"]) == 0
    out = capsys.readouterr().out
    assert out.count("Ctrl-C 結束") == 2
