from foothold import e4l, ingest, nxc, observe, store
from foothold.cli import main

E4L = """{
  "target": {"host": "10.0.0.5", "workgroup": "LAB"},
  "credentials": {"auth_method": "user", "user": "", "password": ""},
  "users": {"1000": {"username": "jjones", "name": "J Jones", "acb": "0x00000210"},
            "1001": {"username": "bad name"}, "1002": "junk"},
  "shares": {"IPC$": {"type": "IPC", "access": {"mapping": "ok", "listing": "not supported"}},
             "Public": {"type": "Disk", "comment": "x", "access": {"mapping": "ok", "listing": "ok"}},
             "Private": {"type": "Disk", "access": {"mapping": "denied", "listing": "n/a"}}},
  "policy": {"Domain password information": {"Password history length": 24, "Minimum password length": 7,
                                              "domain_password_complex": false},
             "Domain lockout information": {"Lockout observation window": "30 minutes",
                                            "Lockout duration": "30 minutes", "Lockout threshold": "None"}}
}"""


def test_parse_and_merge(home):
    main(["new", "E4L", "--scope", "10.0.0.0/24"])
    eng = store.load("E4L")
    eng.host("10.0.0.5", create=True)
    assert ingest.detect(E4L) == "enum4linux-ng"
    line = ingest.ingest_text(eng, E4L, "e4l.json")
    assert "新帳號 1" in line and "share 1" in line and "無鎖定" in line
    assert [u["user"] for u in eng.users] == ["jjones"]
    assert nxc.shares(eng.host("10.0.0.5").service(445)) == [("Public", "READ", "(匿名)")]
    assert eng.policy == {"min_length": 7, "lockout_threshold": 0, "lockout_reset": "30 minutes",
                          "lockout_duration": "30 minutes", "complexity": False}
    assert any(o.title == "SMB 匿名可讀 share" for o in observe.observe(eng))
    ingest.ingest_text(eng, E4L, "again")
    assert len(nxc.shares(eng.host("10.0.0.5").service(445))) == 1


def test_out_of_scope_target_ignored(home):
    main(["new", "E2", "--scope", "10.9.0.0/24"])
    eng = store.load("E2")
    assert "略過" in ingest.ingest_text(eng, E4L, "x.json")
    assert not eng.users and not eng.policy


def test_garbage_json_is_value_error():
    import pytest
    with pytest.raises(ValueError):
        e4l.parse("[1, 2]")


def test_description_password_tag():
    text = E4L.replace('"acb": "0x00000210"}', '"acb": "0x00000210", "description": "Password: Fict1onal"}')
    parsed = e4l.parse(text)
    assert parsed["users"][0] == ("jjones", ["desc-pw"])


def test_privileged_group_members_tagged_admincount():
    import json

    from foothold import e4l, store
    data = {
        "target": {"host": "10.0.0.5"},
        "users": {"1000": {"username": "jdoe", "description": ""}},
        "groups": {
            "512": {"groupname": "Domain Admins", "members": ["LAB\\Administrator", "jdoe", "WS01$"]},
            "513": {"groupname": "Domain Users", "members": ["alice"]},
        },
    }
    eng = store.Engagement(name="e", scope=["10.0.0.0/24"])
    e4l.merge(eng, e4l.parse(json.dumps(data)))
    by = {u["user"].lower(): u for u in eng.users}
    assert "admincount" in by["jdoe"]["tags"]
    assert "admincount" in by["administrator"]["tags"]
    assert "ws01$" not in by and "alice" not in by
