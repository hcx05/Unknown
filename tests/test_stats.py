from datetime import datetime, timedelta, timezone

from foothold import stats, store
from foothold.cli import main
from foothold.store import Engagement, Event, Finding, Host, Service

T0 = datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)


def _eng(name, cred_min, flag_min, platform="HTB"):
    e = Engagement(name=name, platform=platform, created=T0.isoformat())
    e.hosts.append(Host(ip="10.0.0.1", services=[Service(port=445, name="microsoft-ds"), Service(port=80, name="http")]))
    e.timeline = [
        Event(text="憑證 #1 u (password)", kind="milestone", at=(T0 + timedelta(minutes=cred_min)).isoformat()),
        Event(text="flag user", kind="flag", at=(T0 + timedelta(minutes=flag_min)).isoformat()),
    ]
    e.flags["user"] = "x"
    e.findings.append(Finding(title="SMB 簽章未強制"))
    return e


def test_metrics_and_summary():
    m = stats.metrics(_eng("a", 30, 90))
    assert stats.fmt(m.to_first_cred) == "30m" and stats.fmt(m.to_first_flag) == "1h30m"
    assert m.to_admin is None
    s = stats.summary([_eng("a", 30, 90), _eng("b", 60, 150), _eng("c", 90, 210)])
    assert s["engagements"] == 3 and s["with_flag"] == 3
    assert stats.fmt(s["median_first_cred"]) == "1h00m"
    assert s["top_services"][0][1] == 3
    assert s["top_findings"] == [("SMB 簽章未強制", 3)]


def test_cli(home, capsys):
    store.save(_eng("box-a", 20, 40))
    store.save(_eng("lab-b", 10, 50, platform="THM"))
    assert main(["stats"]) == 0
    out = capsys.readouterr().out
    assert "engagement 2 場" in out and "box-a" in out and "lab-b" in out
    main(["stats", "--platform", "htb"])
    out = capsys.readouterr().out
    assert "box-a" in out and "lab-b" not in out


def test_bad_created_does_not_crash():
    e = _eng("x", 1, 2); e.created = "garbage"
    s = stats.summary([e, _eng("y", 1, 2)])
    assert [m.name for m in s["rows"]] == ["y", "x"]
