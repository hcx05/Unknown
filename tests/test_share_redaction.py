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


SHORT = "Q7z"  # fictional 3-character password


def _short_eng():
    eng = Engagement(name="short", scope=["10.0.0.0/24"])
    eng.host("10.0.0.5", create=True)
    eng.creds.append(Credential(id=1, user="amy", secret=SHORT, valid_on=["10.0.0.5:ssh"]))
    eng.flags["count"] = "3"
    eng.log(f"amy 的密碼是 {SHORT},試過可登入", kind="note")
    eng.log("匯入 scan(nmap):+3 主機", kind="cmd")
    eng.findings.append(Finding(title="弱密碼", host="10.0.0.5", severity="high", detail=f"密碼 {SHORT} 太短",
                                evidence=f"login ok ({SHORT})", id=1))
    return eng


def test_short_secret_masked_everywhere(tmp_path):
    import re
    token = re.compile(rf"(?<![A-Za-z0-9]){SHORT}(?![A-Za-z0-9])")
    eng = _short_eng()
    leaks = [name for name, text in _outputs(eng, tmp_path) if token.search(text)]
    assert leaks == []
    assert "+3 主機" in report.render(eng)  # a short quiz answer does not mangle counts


def test_no_free_text_drops_notes_findings_detail_and_commands(tmp_path):
    eng = _eng()
    eng.log("unregistered secret Fict-Unlisted9", kind="note")
    md = report.render(eng, omit_free_text=True)
    html = html_report.render(eng, omit_free_text=True)
    files = obsidian.export(eng, tmp_path, omit_free_text=True)
    blob = md + html + "".join(p.read_text(encoding="utf-8") for p in files)
    assert "Fict-Unlisted9" not in blob and "在 share 找到" not in blob
