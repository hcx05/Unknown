import argparse
import contextlib
import io

import pytest

from foothold import cli


def _subcommands():
    p = cli.build_parser()
    for a in p._actions:
        if isinstance(a, argparse._SubParsersAction):
            return sorted(a.choices)
    return []


@pytest.mark.parametrize("cmd", _subcommands())
def test_every_subcommand_help_renders(cmd):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), pytest.raises(SystemExit) as e:
        cli.build_parser().parse_args([cmd, "--help"])
    assert e.value.code == 0 and cmd in buf.getvalue()


def test_top_level_help_lists_all():
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), pytest.raises(SystemExit):
        cli.build_parser().parse_args(["--help"])
    out = buf.getvalue()
    assert all(c in out for c in _subcommands())


def test_readme_documents_every_command():
    from pathlib import Path
    readme = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
    missing = [c for c in _subcommands() if f"`{c}" not in readme]
    assert not missing, f"README 沒寫到:{missing}"


def test_bare_command_prints_quickstart(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    assert cli.main([]) == 0
    assert "foothold new <名稱>" in capsys.readouterr().out
    cli.main(["new", "q", "--scope", "10.0.0.0/24"])
    capsys.readouterr()
    assert cli.main([]) == 0
    assert "目前 engagement:q" in capsys.readouterr().out


def test_doc_commands_parse():
    """Every `foothold …` line in the docs' shell blocks must be accepted by the parser."""
    import io
    import re
    import shlex
    from contextlib import redirect_stderr
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    parser = cli.build_parser()
    total = 0
    for doc in ("README.md", "docs/USAGE.md", "docs/WORKFLOWS.md", ".claude/skills/foothold/SKILL.md"):
        text = (root / doc).read_text(encoding="utf-8")
        for block in re.findall(r"```(?:bash|sh)?\n(.*?)```", text, re.S):
            for line in block.splitlines():
                line = re.sub(r"<[^>\n]*>", "x", line.split("#")[0])   # placeholders like <答案>
                for part in re.split(r"&&|\|", line):
                    part = part.split(">")[0].strip()
                    if not part.startswith("foothold "):
                        continue
                    total += 1
                    try:
                        with redirect_stderr(io.StringIO()):
                            parser.parse_args(shlex.split(part)[1:])
                    except SystemExit:
                        raise AssertionError(f"{doc} 裡的指令無法解析:{part}") from None
    assert total >= 60
