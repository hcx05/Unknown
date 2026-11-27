from foothold import store
from foothold.cli import _bad_scope, main
from foothold.store import Credential, Service

from .conftest import NMAP_XML


def test_new_refuses_duplicate_slug(home, capsys):
    assert main(["new", "Box", "--scope", "10.0.0.0/24"]) == 0
    main(["note", "important"])
    assert main(["new", "Box"]) == 1
    assert main(["new", "box"]) == 1
    assert any(e.text == "important" for e in store.load("box").timeline)  # not overwritten


def test_use_accepts_display_name(home, capsys):
    main(["new", "HTB Blog", "--scope", "10.0.0.0/24"])
    main(["new", "Other", "--scope", "10.0.0.0/24"])
    assert main(["use", "HTB Blog"]) == 0
    assert store.get_current() == "htb-blog"


def test_scope_validation(home, capsys):
    assert _bad_scope(["10.0.0.0/24", "10.0.0.5", "dc01.corp.local", "*.corp.local", "fe80::/64", "example"]) == []
    assert _bad_scope(["10.10.10.0/33", "300.1.1.1", "bad host!", "10.0.0"]) == ["10.10.10.0/33", "300.1.1.1", "bad host!", "10.0.0"]
    assert main(["new", "S", "--scope", "10.0.0.0/33"]) == 1
    main(["new", "S2", "--scope", "10.0.0.0/24"])
    assert main(["scope", "add", "10.0.1.0/24", "oops/99"]) == 1
    assert store.load("S2").scope == ["10.0.0.0/24"]   # nothing partially added


def test_done_validates(home, tmp_path, capsys):
    main(["new", "D", "--scope", "10.10.10.0/24"])
    f = tmp_path / "s.xml"; f.write_text(NMAP_XML, encoding="utf-8")
    main(["import", str(f)])
    capsys.readouterr()
    assert main(["done", "10.10.10.99", "445/tcp", "smb-shares"]) == 1
    assert main(["done", "10.10.10.5", "4455/tcp", "smb-shares"]) == 1
    assert main(["done", "10.10.10.5", "445/tcp", "smb-typo"]) == 1
    assert "smb-shares" in capsys.readouterr().err
    assert main(["done", "10.10.10.5", "445", "smb-shares"]) == 0   # /tcp optional
    assert "10.10.10.5|445/tcp|smb-shares" in store.load("D").done


def test_cred_valid_normalises_hostname(home, capsys):
    main(["new", "R", "--scope", "10.0.0.0/24"])
    eng = store.load("R")
    h = eng.host("10.0.0.5", create=True); h.hostnames.append("dc01.corp.local")
    h.services.append(Service(port=445, name="microsoft-ds"))
    eng.add_cred(Credential(user="u", secret="p"))
    store.save(eng)
    assert main(["cred-valid", "1", "dc01.corp.local", "smb"]) == 0
    assert store.load("R").creds[0].valid_on == ["10.0.0.5:smb"]


def test_corrupt_json_is_friendly(home, capsys):
    main(["new", "C", "--scope", "10.0.0.0/24"])
    main(["note", "x"])
    (home / "c" / "engagement.json").write_text("{broken", encoding="utf-8")
    capsys.readouterr()
    assert main(["status"]) == 1
    assert "undo" in capsys.readouterr().err
    assert main(["undo"]) == 0
    assert main(["status"]) == 0
