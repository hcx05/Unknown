import pytest

from foothold import topology
from foothold.advisor import gaps
from foothold.cli import main
from foothold.store import Credential, Engagement, Service, load


def _eng():
    eng = Engagement(name="t", scope=["10.10.10.0/24", "172.16.5.0/24"])
    dmz = eng.host("10.10.10.5", create=True)
    dmz.services += [Service(port=445, name="microsoft-ds"), Service(port=22, name="ssh")]
    other = eng.host("10.10.10.6", create=True)
    other.services += [Service(port=445, name="microsoft-ds")]
    return eng


def test_pivot_requires_scope_and_known_host():
    eng = _eng()
    with pytest.raises(ValueError):
        topology.add_pivot(eng, "10.10.10.5", "192.168.0.0/24")   # network outside scope
    with pytest.raises(ValueError):
        topology.add_pivot(eng, "10.10.10.5", "172.16.0.0/16")    # wider than scope
    with pytest.raises(ValueError):
        topology.add_pivot(eng, "10.10.10.99", "172.16.5.0/24")   # unknown host
    p = topology.add_pivot(eng, "10.10.10.5", "172.16.5.0/24", "chisel")
    assert p["via"] == "chisel"
    assert topology.add_pivot(eng, "10.10.10.5", "172.16.5.0/24") is p  # idempotent


def test_segments_and_reach():
    eng = _eng()
    eng.host("172.16.5.20", create=True)
    topology.add_pivot(eng, "10.10.10.5", "172.16.5.0/24", "ssh -D")
    segs = {s.network: s for s in topology.segments(eng)}
    assert segs["10.10.10.0/24"].hosts == ["10.10.10.5", "10.10.10.6"]
    assert segs["172.16.5.0/24"].hosts == ["172.16.5.20"]
    assert "10.10.10.5" in segs["172.16.5.0/24"].reach


def test_gap_for_empty_internal_network():
    eng = _eng()
    assert any("172.16.5.0/24" in g for g in gaps(eng))
    eng.host("172.16.5.20", create=True)
    assert not any("172.16.5.0/24" in g for g in gaps(eng))


def test_reuse_candidates_and_failed_marks():
    eng = _eng()
    c = eng.add_cred(Credential(user="svc", secret="x"))
    c.valid_on.append("10.10.10.5:smb")
    cands = topology.reuse_candidates(eng)
    assert (c.id, "svc", "10.10.10.6", "smb") in cands
    assert all(x[3] == "smb" for x in cands)  # ssh not proven, not proposed
    c.invalid_on.append("10.10.10.6:smb")
    assert topology.reuse_candidates(eng) == []


def test_cli_pivot_and_reuse(home, capsys):
    main(["new", "P", "--scope", "10.10.10.0/24", "172.16.5.0/24"])
    from foothold import store
    eng = load("P")
    for ip in ("10.10.10.5", "10.10.10.6"):
        eng.host(ip, create=True).services.append(Service(port=445, name="microsoft-ds"))
    store.save(eng)
    main(["cred", "svc", "pw"])
    main(["cred-valid", "1", "10.10.10.5", "smb"])
    capsys.readouterr()
    main(["next"])
    out = capsys.readouterr().out
    assert "憑證重用" in out and "10.10.10.6" in out and "172.16.5.0/24" in out
    assert main(["pivot", "add", "10.10.10.5", "172.16.5.0/24", "--via", "chisel"]) == 0
    assert main(["pivot", "add", "10.10.10.5", "8.8.8.0/24"]) == 1
    capsys.readouterr()
    main(["pivot"])
    assert "經 10.10.10.5(chisel)" in capsys.readouterr().out
    main(["cred-valid", "1", "10.10.10.6", "smb", "--failed"])
    capsys.readouterr()
    main(["next"])
    assert "憑證重用" not in capsys.readouterr().out
    main(["board"])
    assert "網段" in capsys.readouterr().out


def test_reports_include_topology(tmp_path):
    from foothold import html_report, obsidian
    from foothold.report import render
    eng = _eng()
    eng.host("172.16.5.20", create=True)
    topology.add_pivot(eng, "10.10.10.5", "172.16.5.0/24", "chisel")
    c = eng.add_cred(Credential(user="svc", secret="x")); c.valid_on.append("10.10.10.5:smb")
    assert "網段與樞紐" in render(eng)
    assert "網段與樞紐" in html_report.render(eng)
    obsidian.export(eng, tmp_path)
    readme = (tmp_path / "t/README.md").read_text(encoding="utf-8")
    assert "## 網段" in readme and "憑證重用" in readme and "Credential-Reuse" in readme


def test_segments_with_ipv4_and_ipv6_hosts():
    eng = Engagement(name="t", scope=["10.10.10.0/24", "fd00::/64"])
    eng.host("fd00::5", create=True)
    eng.host("10.10.10.5", create=True)
    segs = {s.network: s for s in topology.segments(eng)}
    assert segs["10.10.10.0/24"].hosts == ["10.10.10.5"]
    assert segs["fd00::/64"].hosts == ["fd00::5"]
