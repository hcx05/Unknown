from pathlib import Path

from foothold import store
from foothold.store import Credential, Engagement, Finding


def test_save_load_roundtrip(home):
    eng = Engagement(name="Box Lab", scope=["10.10.10.0/24"], domain="corp.local")
    h = eng.host("10.10.10.5", create=True)
    h.hostnames.append("dc01")
    eng.add_cred(Credential(user="svc", secret="pw", kind="password"))
    eng.add_finding(Finding(title="anon smb", severity="medium", host="10.10.10.5"))
    store.save(eng)

    got = store.load("Box Lab")
    assert got.name == "Box Lab"
    assert got.domain == "corp.local"
    assert got.host("10.10.10.5").hostnames == ["dc01"]
    assert got.creds[0].user == "svc"
    assert got.findings[0].severity == "medium"


def test_slug_and_listing(home):
    store.save(Engagement(name="HTB — Blog!"))
    store.save(Engagement(name="Second"))
    assert store.list_names() == ["htb-blog", "second"]


def test_current_prefers_env(home, monkeypatch):
    store.save(Engagement(name="a"))
    store.set_current("a")
    assert store.get_current() == "a"
    monkeypatch.setenv("FOOTHOLD_ENGAGEMENT", "Other One")
    assert store.get_current() == "other-one"


def test_dedup_credentials(home):
    eng = Engagement(name="x")
    a = eng.add_cred(Credential(user="u", secret="p"))
    b = eng.add_cred(Credential(user="u", secret="p"))
    assert a.id == b.id == 1
    assert len(eng.creds) == 1
    c = eng.add_cred(Credential(user="u", secret="p", kind="hash"))
    assert c.id == 2


def test_in_scope():
    eng = Engagement(name="x", scope=["10.10.10.0/24", "*.corp.local", "example.com"])
    assert eng.in_scope("10.10.10.5")
    assert not eng.in_scope("10.10.11.5")
    assert eng.in_scope("web.corp.local")
    assert eng.in_scope("example.com")
    assert not eng.in_scope("evil.com")


def test_empty_scope_denies():
    assert not Engagement(name="x").in_scope("10.0.0.1")


def test_hostname_in_scope_via_known_host():
    eng = Engagement(name="x", scope=["10.10.10.0/24"])
    h = eng.host("10.10.10.5", create=True)
    h.hostnames.append("dc01.corp.local")
    assert eng.in_scope("dc01.corp.local")


def test_home_resolution(tmp_path, monkeypatch):
    monkeypatch.delenv("FOOTHOLD_HOME", raising=False)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    monkeypatch.chdir(tmp_path)
    assert store.home() == tmp_path / "xdg" / "foothold"
    (tmp_path / "engagements" / "a").mkdir(parents=True)
    (tmp_path / "engagements" / "a" / "engagement.json").write_text("{}")
    assert store.home() == Path("engagements")
    monkeypatch.setenv("FOOTHOLD_HOME", str(tmp_path / "explicit"))
    assert store.home() == tmp_path / "explicit"


def test_backup_and_undo(home):
    eng = Engagement(name="u", scope=["10.0.0.0/24"])
    store.save(eng)
    assert store.history("u") == []          # first save: nothing to back up
    store.save(eng)
    assert store.history("u") == []          # unchanged: no snapshot
    eng.domain = "a.local"; store.save(eng)
    eng.domain = "b.local"; store.save(eng)
    assert len(store.history("u")) == 2
    store.undo("u")
    assert store.load("u").domain == "a.local"
    store.undo("u")
    assert store.load("u").domain == ""
    import pytest
    with pytest.raises(FileNotFoundError):
        store.undo("u")


def test_history_is_capped(home, monkeypatch):
    monkeypatch.setattr(store, "HISTORY_KEEP", 3)
    eng = Engagement(name="cap")
    for i in range(8):
        eng.domain = f"d{i}.local"
        store.save(eng)
    assert len(store.history("cap")) == 3


def test_hostname_of_out_of_scope_host_is_not_in_scope():
    # A hostname we noted on a host is only in scope when that host's IP is.
    # Guards against resolving the hostname and then allowing it unconditionally.
    eng = Engagement(name="x", scope=["10.10.10.0/24"])
    h = eng.host("10.10.20.5", create=True)
    h.hostnames.append("db.corp.local")
    assert not eng.in_scope("db.corp.local")


def test_exact_hostname_scope_does_not_match_substrings():
    # "example.com" in scope authorises that name only, not names that contain it.
    eng = Engagement(name="x", scope=["example.com"])
    assert eng.in_scope("example.com")
    assert eng.in_scope("EXAMPLE.com")
    assert not eng.in_scope("notexample.com")
    assert not eng.in_scope("example.com.evil.net")
    assert not eng.in_scope("www.example.com")


def test_ip_sort_key_mixed_versions():
    ips = ["fd00::5", "10.10.10.20", "10.10.10.5", "::1"]
    assert sorted(ips, key=store.ip_sort_key) == ["10.10.10.5", "10.10.10.20", "::1", "fd00::5"]
