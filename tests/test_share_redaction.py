"""A known secret typed anywhere (note, finding, command, flag) never reaches a
default (non --reveal) output. Searches every output in full."""

import io
import json

from foothold import board, brief, html_report, obsidian, report, writeup
from foothold.store import Credential, Engagement, Finding

PW = "Fict-Sh4redPass!"
FLAG = "HTB{fict_redaction_flag}"


def _eng():
    eng = Engagement(name="leak", scope=["10.0.0.0/24"], domain="lab.local")
    h = eng.host("10.0.0.5", create=True)
    from foothold.store import Service
    h.services.append(Service(port=445, name="microsoft-ds"))
    eng.creds.append(Credential(id=1, user="bob", secret=PW, domain="lab.local", valid_on=["10.0.0.5:smb"]))
    eng.flags["user"] = FLAG
    eng.questions = ["user"]
    eng.log(f"bob 的密碼是 {PW},flag 是 {FLAG}", kind="note", host="10.0.0.5")
    eng.findings.append(Finding(title=f"弱密碼 {PW}", host="10.0.0.5", severity="high",
                                detail=f"在 share 找到 {PW}", evidence=f"cat x -> {FLAG}", id=1))
    eng.shell.append({"at": "2026-11-28T01:00:00+08:00", "host": "10.0.0.5", "cmd": f"nxc smb 10.0.0.5 -u bob -p '{PW}'"})
    return eng


def _outputs(eng, tmp_path):
    yield "brief", brief.render(eng)
    yield "brief-json", json.dumps(brief.snapshot(eng), ensure_ascii=False)
    yield "report", report.render(eng)
    yield "html", html_report.render(eng)
    yield "writeup", writeup.render(eng)
    buf = io.StringIO()
    yield "board", board.render(eng, stream=buf) or buf.getvalue()
    for p in obsidian.export(eng, tmp_path):
        yield f"obsidian:{p.name}", p.read_text(encoding="utf-8")


def test_known_secrets_never_in_default_outputs(tmp_path):
    leaks = [name for name, text in _outputs(_eng(), tmp_path) if PW in text or FLAG in text]
    assert leaks == []


def test_reveal_still_shows_them(tmp_path):
    eng = _eng()
    assert PW in report.render(eng, reveal=True)
