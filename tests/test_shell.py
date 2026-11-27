from datetime import datetime, timezone

from foothold import shell, store, writeup
from foothold.cli import main


def _ep(h, m):
    return int(datetime(2026, 11, 28, h, m, tzinfo=timezone.utc).timestamp())


ZSH = f""": {_ep(1, 0)}:0;ls -la
: {_ep(1, 1)}:0;sudo nmap -sC -sV -oA scans/initial 10.0.0.5
: {_ep(1, 5)}:0;curl http://dc01.lab.local/ \\
  -H 'X: y'
: {_ep(1, 6)}:0;ping 8.8.8.8
: {_ep(1, 7)}:0;nxc smb 10.0.0.5 -u jdoe -p 'Winter2026!'
: {_ep(1, 30)}:0;evil-winrm -i 10.0.0.5 -u jdoe -p 'Winter2026!' # ```oops
: {_ep(2, 0)}:0;nmap 10.9.9.9
"""

BASH = f"""#{_ep(1, 2)}
nmap 10.0.0.6
cd /tmp
#{_ep(1, 3)}
cat notes.txt
nc 10.0.0.5 4444
"""

FISH = f"""- cmd: nmap 10.0.0.7
  when: {_ep(1, 4)}
- cmd: echo hi
  when: {_ep(1, 4)}
"""


def test_parsers():
    z = shell.parse(ZSH)
    assert z[2] == (_ep(1, 5), "curl http://dc01.lab.local/ \\\n  -H 'X: y'")
    assert len(z) == 7
    b = shell.parse(BASH)
    assert b == [(_ep(1, 2), "nmap 10.0.0.6"), (None, "cd /tmp"), (_ep(1, 3), "cat notes.txt"), (None, "nc 10.0.0.5 4444")]
    assert shell.parse(FISH)[0] == (_ep(1, 4), "nmap 10.0.0.7")


def _eng(home):
    main(["new", "Hist", "--scope", "10.0.0.0/24"])
    eng = store.load("Hist")
    h = eng.host("10.0.0.5", create=True)
    h.hostnames.append("dc01.lab.local")
    store.save(eng)
    return eng


def test_merge_keeps_only_in_scope_timed(home, tmp_path, capsys):
    _eng(home)
    f = tmp_path / ".zsh_history"; f.write_text(ZSH)
    assert main(["cmds", "import", str(f)]) == 0
    eng = store.load("Hist")
    cmds = [c["cmd"] for c in eng.shell]
    assert len(cmds) == 4 and not any("8.8.8.8" in c or "10.9.9.9" in c or c == "ls -la" for c in cmds)
    assert eng.shell[1]["host"] == "10.0.0.5"                    # matched by hostname
    main(["cmds", "import", str(f)])                             # idempotent
    assert len(store.load("Hist").shell) == 4
    b = tmp_path / "bash"; b.write_text(BASH)
    main(["cmds", "import", str(b)])
    out = capsys.readouterr().out
    assert "沒有時間戳" in out
    assert any(c["cmd"] == "nmap 10.0.0.6" and c["host"] == "" for c in store.load("Hist").shell)


def test_writeup_fills_blocks_and_masks(home, tmp_path, capsys):
    eng = _eng(home)
    shell.merge(eng, shell.parse(ZSH))
    from foothold.store import Credential
    eng.add_cred(Credential(user="jdoe", secret="Winter2026!"))
    ev = eng.log("取得 jdoe 憑證", kind="milestone"); ev.at = datetime.fromtimestamp(_ep(1, 10), timezone.utc).astimezone().isoformat()
    ev = eng.log("WinRM 登入", kind="milestone"); ev.at = datetime.fromtimestamp(_ep(1, 40), timezone.utc).astimezone().isoformat()
    md = writeup.render(eng)
    recon = md.split("## 1. 偵察")[1].split("## 2.")[0]
    step2 = md.split("## 2. ")[1].split("## 3.")[0]
    step3 = md.split("## 3. ")[1].split("## ")[0]
    assert "sudo nmap -sC -sV" in recon and "nmap" not in step2
    assert "curl http://dc01.lab.local/" in step2 and "nxc smb" in step2
    assert "evil-winrm" in step3
    assert "Winter2026!" not in md and "```oops" not in md
    assert "Winter2026!" in writeup.render(eng, reveal=True)
    store.save(eng)
    capsys.readouterr()
    main(["cmds", "--host", "10.0.0.5"])
    out = capsys.readouterr().out
    assert "evil-winrm" in out and "Winter2026!" not in out
