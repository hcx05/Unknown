import json

import pytest

from foothold import cptsvault
from foothold.cli import main
from foothold.store import Credential, Engagement, Event, Finding, Service, load, save

# Frontmatter keys of the cpts-prep-vault templates (Templates/Target.md and
# Templates/Finding.md). The vault's Bases views read these as columns.
TARGET_KEYS = ["ip", "hostname", "os", "domain", "is_dc", "subnet", "status", "access", "flags", "tags"]
FINDING_KEYS = ["host", "severity", "cvss", "cvss_vector", "cwe", "status", "evidence", "in_report", "tags"]


def _vault(tmp_path):
    v = tmp_path / "vault"
    (v / "Exam" / "Targets").mkdir(parents=True)
    (v / "Exam" / "Findings").mkdir(parents=True)
    (v / "Exam" / "Targets" / "Target 1.md").write_text("template\n", encoding="utf-8")
    return v


def _eng():
    eng = Engagement(name="t", scope=["10.10.10.0/24", "172.16.5.0/24"], domain="corp.local", attacker_ip="10.10.14.2")
    dc = eng.host("10.10.10.5", create=True)
    dc.hostnames.append("dc01.corp.local")
    dc.services += [Service(port=88, name="kerberos-sec"), Service(port=389, name="ldap"), Service(port=445, name="microsoft-ds")]
    web = eng.host("10.10.10.20", create=True)
    web.services.append(Service(port=80, name="http"))
    eng.host("172.16.5.30", create=True)
    c = eng.add_cred(Credential(user="svc_sql", secret="Winter2026!", domain="corp.local", source="netexec"))
    c.valid_on.append("10.10.10.5:smb")
    c.invalid_on.append("10.10.10.20:http")
    eng.findings.append(Finding(title="SMB signing not required", host="10.10.10.5", severity="medium",
                                detail="relay possible", evidence="nxc smb 10.10.10.5", id=1))
    eng.flags["DC root flag"] = "0123456789abcdef0123456789abcdef"
    eng.timeline.append(Event(text="DC root flag found", kind="flag", host="10.10.10.5"))
    eng.timeline.append(Event(text="本機管理員權限:svc_sql@10.10.10.5:smb(NetExec Pwn3d!)", kind="milestone"))
    eng.pivots.append({"host": "10.10.10.5", "network": "172.16.5.0/24", "via": "ligolo"})
    return eng


def _frontmatter_keys(text):
    lines = text.split("\n")
    assert lines[0] == "---"
    end = lines.index("---", 1)
    return [ln.split(":", 1)[0] for ln in lines[1:end]]


def test_target_and_finding_notes_match_vault_templates(tmp_path):
    v = _vault(tmp_path)
    cptsvault.export(_eng(), v)
    dc = (v / "Exam/Targets/10.10.10.5.md").read_text(encoding="utf-8")
    assert _frontmatter_keys(dc) == TARGET_KEYS
    assert 'ip: "10.10.10.5"' in dc and "is_dc: true" in dc and 'domain: "corp.local"' in dc
    assert 'subnet: "10.10.10.0/24"' in dc and 'access: "admin"' in dc and 'status: "root"' in dc and "flags: 1" in dc
    web = (v / "Exam/Targets/10.10.10.20.md").read_text(encoding="utf-8")
    assert 'access: "none"' in web and 'status: "enumerating"' in web and "is_dc: false" in web
    f = (v / "Exam/Findings/F1 SMB signing not required.md").read_text(encoding="utf-8")
    assert _frontmatter_keys(f) == FINDING_KEYS
    assert 'host: "[[10.10.10.5]]"' in f and 'severity: "Medium"' in f and "evidence: true" in f
    assert (v / "Exam/Targets/Target 1.md").read_text(encoding="utf-8") == "template\n"


def test_secrets_masked_unless_reveal(tmp_path):
    v = _vault(tmp_path)
    cptsvault.export(_eng(), v)
    every = "".join(p.read_text(encoding="utf-8") for p in (v / "Exam").rglob("*") if p.is_file())
    assert "Winter2026!" not in every
    assert "0123456789abcdef0123456789abcdef" not in every
    v2 = _vault(tmp_path / "r")
    cptsvault.export(_eng(), v2, reveal=True)
    assert "Winter2026!" in (v2 / "Exam/Foothold/Credentials.md").read_text(encoding="utf-8")
    assert "0123456789abcdef0123456789abcdef" in (v2 / "Exam/Foothold/Flags.md").read_text(encoding="utf-8")


def test_reuse_matrix_marks(tmp_path):
    v = _vault(tmp_path)
    cptsvault.export(_eng(), v)
    creds = (v / "Exam/Foothold/Credentials.md").read_text(encoding="utf-8")
    row = next(ln for ln in creds.splitlines() if ln.startswith("| corp.local") and "✓" in ln)
    # columns: 10.10.10.5, 10.10.10.20, 172.16.5.30
    assert row.split("|")[2:5] == [" ✓ ", " ✗ ", " ? "]


def test_edited_notes_are_never_overwritten_and_stale_ones_removed(tmp_path):
    v = _vault(tmp_path)
    eng = _eng()
    cptsvault.export(eng, v)
    edited = v / "Exam/Targets/10.10.10.5.md"
    mine = edited.read_text(encoding="utf-8") + "\nmy own notes\n"
    edited.write_text(mine, encoding="utf-8")
    own = v / "Exam/Targets/10.10.10.99.md"   # the user's note at a path we would use
    own.write_text("hand written\n", encoding="utf-8")
    eng.host("10.10.10.99", create=True)
    eng.hosts = [h for h in eng.hosts if h.ip != "10.10.10.20"]   # host gone
    eng.host("10.10.10.5").services.append(Service(port=5985, name="winrm"))
    res = cptsvault.export(eng, v)
    assert edited.read_text(encoding="utf-8") == mine
    assert own.read_text(encoding="utf-8") == "hand written\n"
    assert edited in res["kept"] and own in res["kept"]
    assert not (v / "Exam/Targets/10.10.10.20.md").exists()
    assert (v / "Exam/Targets/10.10.10.20.md") in res["removed"]
    # an edited note stays protected on later runs too, and is never deleted as ours
    eng.hosts = [h for h in eng.hosts if h.ip != "10.10.10.5"]
    cptsvault.export(eng, v)
    assert edited.read_text(encoding="utf-8") == mine
    # an untouched note is refreshed
    eng.host("172.16.5.30").services.append(Service(port=22, name="ssh"))
    cptsvault.export(eng, v)
    assert "22/tcp" in (v / "Exam/Targets/172.16.5.30.md").read_text(encoding="utf-8")


def test_canvas_groups_targets_and_draws_pivots(tmp_path):
    v = _vault(tmp_path)
    cptsvault.export(_eng(), v)
    canvas = json.loads((v / "Exam/Foothold/Network Map.canvas").read_text(encoding="utf-8"))
    files = [n["file"] for n in canvas["nodes"] if n["type"] == "file"]
    assert sorted(files) == sorted(f"Exam/Targets/{ip}.md" for ip in ("10.10.10.5", "10.10.10.20", "172.16.5.30"))
    for f in files:
        assert (v / f).is_file()
    groups = {n["label"] for n in canvas["nodes"] if n["type"] == "group"}
    assert {"10.10.10.0/24", "172.16.5.0/24"} <= groups
    ids = {n["id"]: n for n in canvas["nodes"]}
    (edge,) = canvas["edges"]
    assert ids[edge["fromNode"]]["file"].endswith("10.10.10.5.md")
    assert ids[edge["toNode"]]["file"].endswith("172.16.5.30.md")
    assert edge["label"] == "ligolo"


def test_mixed_ipv4_ipv6_and_hostile_strings(tmp_path):
    v = _vault(tmp_path)
    eng = _eng()
    eng.scope.append("fd00::/64")
    h = eng.host("fd00::5", create=True)
    h.hostnames.append('evil"\nstatus: done')
    h.os = "Linux: 5.x"
    cptsvault.export(eng, v)
    note = v / "Exam/Targets/fd00--5.md"
    text = note.read_text(encoding="utf-8")
    keys = _frontmatter_keys(text)
    assert keys == TARGET_KEYS   # the newline in the hostname did not add a key
    assert 'subnet: "fd00::/64"' in text


def test_cli_vault(tmp_path, home, capsys):
    v = _vault(tmp_path)
    save(_eng())
    assert main(["-e", "t", "vault", str(v)]) == 0
    assert "寫入" in capsys.readouterr().out
    assert (v / "Exam/Targets/10.10.10.5.md").is_file()
    assert main(["-e", "t", "vault", str(tmp_path / "nowhere")]) == 1
    assert "Exam/" in capsys.readouterr().err
    assert load("t").name == "t"   # export does not change the engagement
